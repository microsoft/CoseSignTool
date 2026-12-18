// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSignTool.AzureArtifactSigning.Plugin;

using Azure.ArtifactSigning.MST;
using Azure.Developer.ArtifactSigning.CryptoProvider.Interfaces;
using CoseSign1.Certificates.AzureArtifactSigning;
using CoseSign1.Interfaces;
using CoseSign1.Transparent;
using CoseSignTool.Abstractions;
using Microsoft.Extensions.Configuration;

/// <summary>
/// Reuses Artifact Signing and supplies a transparency-aware message factory.
/// </summary>
internal class AzureArtifactSigningMstSigningKeyProvider :
    AzureArtifactSigningCoseSigningKeyProvider, ICoseSign1MessageFactoryProvider
{
    private readonly TransparencyService transparencyService;

    internal AzureArtifactSigningMstSigningKeyProvider(
        ISignContext signContext,
        TransparencyClient client,
        IConfiguration configuration,
        IPluginLogger? logger)
        : base(signContext)
    {
        this.transparencyService = new AzureArtifactSigningMstTransparencyService(client, configuration, logger);
    }

    /// <inheritdoc/>
    public ICoseSign1MessageFactory CreateMessageFactory()
    {
        return new TransparentCoseSign1MessageFactory(this.transparencyService);
    }
}