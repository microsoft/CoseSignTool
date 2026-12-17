// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Azure.Core 1.60.0 introduced its own AuthenticationFailedException, which collides with the
// Azure.Identity type. Alias Azure.Identity so the command catches the credential-chain exception.
extern alias IdentityAlias;

namespace CoseSignTool.AzureArtifactSigning.Plugin;

using System.Security.Cryptography.Cose;
using System.Text.Json;
using Azure;
using Azure.ArtifactSigning.MST;
using Azure.Core;
using CoseSign1.Abstractions.Exceptions;
using CoseSign1.Abstractions.Interfaces;
using CoseSign1.Transparent.Extensions;
using CoseSignTool.Abstractions;
using Microsoft.Extensions.Configuration;
using AuthenticationFailedException = IdentityAlias::Azure.Identity.AuthenticationFailedException;

/// <summary>
/// Signs a payload with Azure Artifact Signing and registers the generated COSE Sign1 statement
/// with Microsoft Signing Transparency through the Azure Artifact Signing proxy.
/// </summary>
public sealed class AzureArtifactSigningSignMstRegisterCommand : PluginCommandBase, ISigningCommand
{
    private static readonly JsonSerializerOptions ResultJsonOptions = new() { WriteIndented = true };

    private readonly Func<Uri, TokenCredential, TransparencyClient> transparencyClientFactory;
    private readonly SignCommandHandler? signAsync;

    /// <summary>
    /// Initializes a new instance of the <see cref="AzureArtifactSigningSignMstRegisterCommand"/> class.
    /// </summary>
    public AzureArtifactSigningSignMstRegisterCommand()
        : this(CreateTransparencyClient)
    {
    }

    internal AzureArtifactSigningSignMstRegisterCommand(
        Func<Uri, TokenCredential, TransparencyClient> transparencyClientFactory,
        SignCommandHandler? signAsync = null)
    {
        this.transparencyClientFactory = transparencyClientFactory
            ?? throw new ArgumentNullException(nameof(transparencyClientFactory));
        this.signAsync = signAsync;
    }

    /// <inheritdoc/>
    public override string Name => "aas_sign_mst_register";

    /// <inheritdoc/>
    public override string Description =>
        "Signs a payload with Azure Artifact Signing and registers the generated COSE statement with MST.";

    /// <inheritdoc/>
    public override string Usage =>
        "CoseSignTool aas_sign_mst_register --mst-instance-name <name> --proxy-endpoint <aas-proxy-url> " +
        "--aas-endpoint <aas-signing-url> --aas-account-name <name> --aas-cert-profile-name <name> " +
        "[all sign options] [--signature <statement-output-file>] [--output <result-file>] " +
        "[--timeout <seconds>] [--correlation-id <id>] [--aas-access-token <token>] [--aas-exclude-credentials <names>]. " +
        "Signing inputs and defaults are identical to sign; the final signature includes the MST receipt.";

    /// <inheritdoc/>
    public override IDictionary<string, string> Options
    {
        get
        {
            Dictionary<string, string> options = new(StringComparer.OrdinalIgnoreCase)
            {
                ["mst-instance-name"] = "Microsoft Signing Transparency instance name (required)",
                ["proxy-endpoint"] = "Azure Artifact Signing MST proxy endpoint URL (required)",
                ["aas-endpoint"] = "Azure Artifact Signing endpoint URL used to sign the payload (required)",
                ["aas-account-name"] = "Azure Artifact Signing account name (required)",
                ["aas-cert-profile-name"] = "Azure Artifact Signing certificate profile name (required)",
                ["signature"] = "Alias for sign's --SignatureFile; writes the final receipt-bearing signature",
                ["output"] = "Optional path for the JSON registration result",
                ["timeout"] = "Combined signing and MST registration timeout in seconds (default: 60)",
                ["correlation-id"] = "Optional correlation ID sent to Azure Artifact Signing",
                [AzureArtifactSigningCertificateProviderPlugin.AccessTokenKey] = "Optional already-acquired Artifact Signing bearer token (caller manages renewal)",
                ["aas-exclude-credentials"] = "Comma-separated DefaultAzureCredential implementations to exclude",
            };

            return options;
        }
    }

    /// <inheritdoc/>
    public override Task<PluginExitCode> ExecuteAsync(
        IConfiguration configuration,
        CancellationToken cancellationToken = default)
    {
        return this.ExecuteAsync(configuration, credential: null, this.signAsync, cancellationToken);
    }

    /// <inheritdoc/>
    public Task<PluginExitCode> ExecuteAsync(
        IConfiguration configuration,
        SignCommandHandler signAsync,
        CancellationToken cancellationToken = default)
    {
        return this.ExecuteAsync(configuration, credential: null, signAsync, cancellationToken);
    }

    /// <summary>
    /// Signs and registers a payload using a caller-supplied credential when available.
    /// </summary>
    /// <param name="configuration">The signing and MST registration configuration.</param>
    /// <param name="credential">
    /// An existing credential shared by the signing and MST clients. If null, uses the configured access token
    /// when supplied, otherwise creates one DefaultAzureCredential using the configured exclusions.
    /// Exclusions apply only to the default credential.
    /// SDK clients may still request tokens; token caching and refresh remain the credential's responsibility.
    /// </param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The command exit code.</returns>
    public Task<PluginExitCode> ExecuteAsync(
        IConfiguration configuration,
        TokenCredential? credential,
        CancellationToken cancellationToken = default)
    {
        return this.ExecuteAsync(configuration, credential, this.signAsync, cancellationToken);
    }

    private async Task<PluginExitCode> ExecuteAsync(
        IConfiguration configuration,
        TokenCredential? credential,
        SignCommandHandler? signAsync,
        CancellationToken cancellationToken)
    {
        try
        {
            string mstInstanceName = GetRequiredNonWhitespaceValue(configuration, "mst-instance-name");
            string proxyEndpoint = GetRequiredNonWhitespaceValue(configuration, "proxy-endpoint");
            string aasEndpoint = GetRequiredNonWhitespaceValue(configuration, "aas-endpoint");
            string accountName = GetRequiredNonWhitespaceValue(configuration, "aas-account-name");
            string certificateProfileName = GetRequiredNonWhitespaceValue(configuration, "aas-cert-profile-name");
            string? outputPath = GetOptionalValue(configuration, "output");
            string? correlationId = GetOptionalValue(configuration, "correlation-id");

            if (!TryCreateHttpsEndpoint(proxyEndpoint, out Uri? proxyEndpointUri))
            {
                Logger.LogError("The Azure Artifact Signing proxy endpoint must be an absolute HTTPS URL.");
                return PluginExitCode.InvalidArgumentValue;
            }

            if (!TryCreateHttpsEndpoint(aasEndpoint, out Uri? aasEndpointUri))
            {
                Logger.LogError("The Azure Artifact Signing endpoint must be an absolute HTTPS URL.");
                return PluginExitCode.InvalidArgumentValue;
            }

            if (!TryGetTimeout(configuration, out int timeoutSeconds))
            {
                Logger.LogError("Invalid timeout value. Must be a positive integer.");
                return PluginExitCode.InvalidArgumentValue;
            }

            // Validate authentication settings before signing; credential construction does not acquire a token.
            // Credential-chain behavior: https://learn.microsoft.com/en-us/dotnet/api/azure.identity.defaultazurecredential?view=azure-dotnet
            credential ??= AzureArtifactSigningCertificateProviderPlugin.CreateCredential(configuration, Logger);

            if (signAsync is null)
            {
                throw new InvalidOperationException("This operation requires the host's sign command pipeline.");
            }

            using CancellationTokenSource timeoutCts = new(TimeSpan.FromSeconds(timeoutSeconds));
            using CancellationTokenSource linkedCts =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

            TransparencyClient client = this.transparencyClientFactory(proxyEndpointUri!, credential);

            Logger.LogInformation("Signing payload and registering with MST through Azure Artifact Signing...");
            Logger.LogVerbose($"  Signing endpoint: {aasEndpointUri}");
            Logger.LogVerbose($"  Account: {accountName}");
            Logger.LogVerbose($"  Certificate profile: {certificateProfileName}");
            AzureArtifactSigningCertificateProviderPlugin providerPlugin = new();
            ICoseSigningKeyProvider signingKeyProvider = providerPlugin.CreateProvider(configuration, Logger, credential);
            byte[] receipt = Array.Empty<byte>();
            PluginExitCode exitCode = await signAsync(
                signingKeyProvider,
                async (statement, token) =>
                {
                    Logger.LogInformation("Registering the generated COSE statement with MST through Azure Artifact Signing...");
                    using Stream statementStream = BinaryData.FromBytes(statement).ToStream();
                    Response<Stream> response = await client.RegisterTransparencyAsync(
                        accountName,
                        certificateProfileName,
                        mstInstanceName,
                        statementStream,
                        correlationId,
                        token).ConfigureAwait(false);

                    await using (Stream receiptStream = response.Value)
                    {
                        if (receiptStream.CanSeek)
                        {
                            receipt = new byte[checked((int)(receiptStream.Length - receiptStream.Position))];
                            await receiptStream.ReadExactlyAsync(receipt, token).ConfigureAwait(false);
                        }
                        else
                        {
                            // The embedding API needs an exact byte[]; buffer only when the length is unknown.
                            using MemoryStream receiptBuffer = new();
                            await receiptStream.CopyToAsync(receiptBuffer, token).ConfigureAwait(false);
                            receipt = receiptBuffer.ToArray();
                        }
                    }

                    if (receipt.Length == 0)
                    {
                        throw new InvalidOperationException("Azure Artifact Signing returned an empty transparency receipt.");
                    }

                    CoseSign1Message transparentStatement = CoseMessage.DecodeSign1(statement.Span);
                    transparentStatement.AddReceipts(new List<byte[]> { receipt });
                    return transparentStatement.Encode();
                },
                linkedCts.Token).ConfigureAwait(false);
            if (exitCode != PluginExitCode.Success)
            {
                return exitCode;
            }

            Logger.LogInformation("Signing and registration through Azure Artifact Signing completed successfully.");

            if (!string.IsNullOrWhiteSpace(outputPath))
            {
                var result = new
                {
                    AccountName = accountName,
                    CertificateProfileName = certificateProfileName,
                    MstInstanceName = mstInstanceName,
                    PayloadPath = configuration["PayloadFile"],
                    SignaturePath = configuration["SignatureFile"],
                    RegistrationTime = DateTime.UtcNow,
                    TransparencyReceipt = receipt,
                };

                await using (FileStream resultStream = new(
                    outputPath,
                    new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Options = FileOptions.Asynchronous }))
                {
                    await JsonSerializer.SerializeAsync(resultStream, result, ResultJsonOptions, linkedCts.Token).ConfigureAwait(false);
                }

                Logger.LogInformation($"Result written to: {outputPath}");
            }

            return PluginExitCode.Success;
        }
        catch (ArgumentNullException ex)
        {
            Logger.LogError($"Missing required argument - {ex.ParamName}");
            return PluginExitCode.MissingRequiredOption;
        }
        catch (ArgumentException ex)
        {
            Logger.LogError(ex.Message);
            return PluginExitCode.InvalidArgumentValue;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Logger.LogError("Operation was cancelled.");
            return PluginExitCode.UnknownError;
        }
        catch (OperationCanceledException)
        {
            Logger.LogError($"Operation timed out after {GetOptionalValue(configuration, "timeout", "60")} seconds.");
            return PluginExitCode.UnknownError;
        }
        catch (RequestFailedException ex)
        {
            Logger.LogError($"Azure Artifact Signing operation failed: HTTP {ex.Status}, {ex.Message}");
            Logger.LogException(ex);
            return PluginExitCode.UnknownError;
        }
        catch (AuthenticationFailedException ex)
        {
            Logger.LogError($"Failed to authenticate to Azure Artifact Signing: {ex.Message}");
            Logger.LogException(ex);
            return PluginExitCode.UnknownError;
        }
        catch (InvalidOperationException ex)
        {
            Logger.LogError($"Azure Artifact Signing failed: {ex.Message}");
            Logger.LogException(ex);
            return PluginExitCode.UnknownError;
        }
        catch (CoseSign1Exception ex)
        {
            Logger.LogError($"Failed to create the COSE Sign1 statement: {ex.Message}");
            Logger.LogException(ex);
            return PluginExitCode.UnknownError;
        }
        catch (UnauthorizedAccessException ex)
        {
            Logger.LogError($"File access failed: {ex.Message}");
            Logger.LogException(ex);
            return PluginExitCode.UnknownError;
        }
        catch (IOException ex)
        {
            Logger.LogError($"File operation failed: {ex.Message}");
            Logger.LogException(ex);
            return PluginExitCode.UnknownError;
        }
    }

    internal static bool TryCreateHttpsEndpoint(string value, out Uri? endpoint)
    {
        return Uri.TryCreate(value, UriKind.Absolute, out endpoint)
            && string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
    }

    private static TransparencyClient CreateTransparencyClient(
        Uri endpoint,
        TokenCredential credential)
    {
        return new TransparencyClient(credential, endpoint);
    }

    private static string GetRequiredNonWhitespaceValue(IConfiguration configuration, string key)
    {
        string value = GetRequiredValue(configuration, key);
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException($"Required configuration value '{key}' cannot be empty.", key);
        }

        return value;
    }

    private static bool TryGetTimeout(IConfiguration configuration, out int timeoutSeconds)
    {
        return int.TryParse(GetOptionalValue(configuration, "timeout", "60"), out timeoutSeconds)
            && timeoutSeconds > 0;
    }

}