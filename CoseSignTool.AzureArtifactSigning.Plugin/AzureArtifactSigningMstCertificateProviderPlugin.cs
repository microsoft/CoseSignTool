// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSignTool.AzureArtifactSigning.Plugin;

using Azure.ArtifactSigning.MST;
using Azure.Core;
using Azure.Developer.ArtifactSigning.CryptoProvider.Interfaces;
using CoseSign1.Abstractions.Interfaces;
using CoseSign1.Interfaces;
using CoseSign1.Transparent;
using CoseSignTool.Abstractions;
using Microsoft.Extensions.Configuration;

/// <summary>
/// Extends Artifact Signing with MST registration and receipt embedding through the normal sign command.
/// </summary>
public class AzureArtifactSigningMstCertificateProviderPlugin : AzureArtifactSigningCertificateProviderPlugin
{
    private readonly Func<Uri, TokenCredential, TransparencyClient> transparencyClientFactory;

    /// <summary>
    /// Initializes the Artifact Signing and MST certificate provider.
    /// </summary>
    public AzureArtifactSigningMstCertificateProviderPlugin()
        : this((endpoint, credential) => new TransparencyClient(credential, endpoint))
    {
    }

    internal AzureArtifactSigningMstCertificateProviderPlugin(
        Func<Uri, TokenCredential, TransparencyClient> transparencyClientFactory)
    {
        this.transparencyClientFactory = transparencyClientFactory
            ?? throw new ArgumentNullException(nameof(transparencyClientFactory));
    }

    /// <inheritdoc/>
    public override string ProviderName => "azure-artifact-signing-mst";

    /// <inheritdoc/>
    public override string Description => "Azure Artifact Signing with MST registration and receipt embedding";

    /// <inheritdoc/>
    public override IDictionary<string, string> GetProviderOptions()
    {
        IDictionary<string, string> options = base.GetProviderOptions();
        options["--mst-instance-name"] = "mst-instance-name";
        options["--proxy-endpoint"] = "proxy-endpoint";
        options["--timeout"] = "timeout";
        options["--correlation-id"] = "correlation-id";
        options["--output"] = "output";
        options["--signature"] = "SignatureFile";
        options["--cbor-protected-headers"] = "CborProtectedHeaders";
        options["--cbor-unprotected-headers"] = "CborUnProtectedHeaders";
        return options;
    }

    /// <inheritdoc/>
    public override bool CanCreateProvider(IConfiguration configuration)
    {
        return base.CanCreateProvider(configuration)
            && !string.IsNullOrWhiteSpace(configuration["mst-instance-name"])
            && !string.IsNullOrWhiteSpace(configuration["proxy-endpoint"]);
    }

    /// <inheritdoc/>
    protected override ICoseSigningKeyProvider CreateSigningKeyProvider(
        ISignContext signContext,
        IConfiguration configuration,
        IPluginLogger? logger,
        TokenCredential credential)
    {
        GetHttpsEndpoint(configuration, "aas-endpoint");
        Uri proxyEndpoint = GetHttpsEndpoint(configuration, "proxy-endpoint");
        TransparencyClient client = this.transparencyClientFactory(proxyEndpoint, credential);
        return new AzureArtifactSigningMstSigningKeyProvider(signContext, client, configuration, logger);
    }

    /// <inheritdoc/>
    public override ICoseSign1MessageFactory CreateMessageFactory(ICoseSigningKeyProvider signingKeyProvider)
    {
        if (signingKeyProvider is not AzureArtifactSigningMstSigningKeyProvider provider)
        {
            throw new ArgumentException("The signing key provider must be created by this Artifact Signing MST plugin.", nameof(signingKeyProvider));
        }

        return new TransparentCoseSign1MessageFactory(provider.TransparencyService);
    }

    private static Uri GetHttpsEndpoint(IConfiguration configuration, string name)
    {
        if (!Uri.TryCreate(configuration[name], UriKind.Absolute, out Uri? endpoint)
            || endpoint.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException($"The --{name} option must be an absolute HTTPS URL.", nameof(configuration));
        }

        return endpoint;
    }

    /// <inheritdoc/>
    public override string GetUsageDocumentation()
    {
        return base.GetUsageDocumentation() + @"

Artifact Signing with MST Registration
=====================================
Select --cert-provider azure-artifact-signing-mst to sign and embed an MST receipt.
All normal sign options, aliases, CWT claims, headers, input and output behavior apply.

Additional required options:
  --mst-instance-name <name>       MST instance name.
  --proxy-endpoint <https-url>     Artifact Signing MST proxy endpoint.

Additional optional options:
  --timeout <seconds>              Registration timeout (default: 60); the normal sign timeout also applies.
  --correlation-id <id>            Correlation ID sent to the proxy.
  --output <path>                  Separate JSON registration result.

Example:
  CoseSignTool sign --cert-provider azure-artifact-signing-mst \
    --aas-endpoint https://myaccount.codesigning.azure.net \
    --aas-account-name MyAccount --aas-cert-profile-name MyProfile \
    --mst-instance-name MyMst --proxy-endpoint https://myproxy.example.com \
    --payload file.bin --sf file.cose --cwt-sub software.release

The payload is detached by default. Add --ep to embed it.
Registration failure fails signing without writing an intermediate signature.
";
    }
}