// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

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
/// Extends the shared signer with registration through the Artifact Signing MST proxy.
/// </summary>
public class AzureArtifactSigningSignMstRegisterCommand : SignCommandBase, IPluginCommand
{
    private static readonly JsonSerializerOptions ResultJsonOptions = new() { WriteIndented = true };
    private readonly Func<Uri, TokenCredential, TransparencyClient> transparencyClientFactory;
    private IConfiguration? configuration;
    private TokenCredential? credential;
    private TransparencyClient? transparencyClient;
    private byte[]? receipt;

    /// <summary>
    /// Initializes a combined signing and MST registration command.
    /// </summary>
    public AzureArtifactSigningSignMstRegisterCommand()
        : this(CreateTransparencyClient)
    {
    }

    internal AzureArtifactSigningSignMstRegisterCommand(
        Func<Uri, TokenCredential, TransparencyClient> transparencyClientFactory)
    {
        this.transparencyClientFactory = transparencyClientFactory
            ?? throw new ArgumentNullException(nameof(transparencyClientFactory));
    }

    /// <inheritdoc/>
    public string Name => "aas_sign_mst_register";

    /// <inheritdoc/>
    public string Description =>
        "Signs a payload with Azure Artifact Signing and registers the generated COSE statement with MST.";

    /// <inheritdoc/>
    public new string Usage =>
        "CoseSignTool aas_sign_mst_register --mst-instance-name <name> --proxy-endpoint <aas-proxy-url> " +
        "--aas-endpoint <aas-signing-url> --aas-account-name <name> --aas-cert-profile-name <name> " +
        "[all sign options] [--output <result-file>] [--timeout <seconds>] [--correlation-id <id>]" +
        Environment.NewLine + SignCommandBase.Usage;

    /// <inheritdoc/>
    public new IDictionary<string, string> Options
    {
        get
        {
            Dictionary<string, string> options = SignCommandBase.Options.ToDictionary(
                option => option.Key[2..],
                option => $"Signing option: {option.Value}",
                StringComparer.OrdinalIgnoreCase);
            AzureArtifactSigningCertificateProviderPlugin provider = new();
            foreach (KeyValuePair<string, string> option in provider.GetProviderOptions())
            {
                options.TryAdd(option.Key[2..], $"Artifact Signing option: {option.Value}");
            }

            options["mst-instance-name"] = "Microsoft Signing Transparency instance name (required)";
            options["proxy-endpoint"] = "Azure Artifact Signing MST proxy endpoint URL (required)";
            options["output"] = "Optional path for the JSON registration result";
            options["timeout"] = "Combined signing and MST registration timeout in seconds (default: 60)";
            options["correlation-id"] = "Optional correlation ID sent to Azure Artifact Signing";
            return options;
        }
    }

    /// <inheritdoc/>
    public IReadOnlyCollection<string> BooleanOptions => SigningBooleanOptions;

    /// <summary>
    /// Gets the command logger.
    /// </summary>
    protected IPluginLogger Logger { get; private set; } = new ConsolePluginLogger();

    /// <inheritdoc/>
    public void SetLogger(IPluginLogger logger)
    {
        this.Logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc/>
    public Task<PluginExitCode> ExecuteAsync(
        IConfiguration configuration,
        CancellationToken cancellationToken = default)
    {
        return this.ExecuteAsync(configuration, credential: null, cancellationToken);
    }

    /// <summary>
    /// Signs and registers a payload using a caller-supplied credential when available.
    /// </summary>
    /// <param name="configuration">Signing and registration options.</param>
    /// <param name="credential">Credential shared by Artifact Signing and MST, or null to use configured authentication.</param>
    /// <param name="cancellationToken">Token to cancel the combined operation.</param>
    /// <returns>The command exit code.</returns>
    public async Task<PluginExitCode> ExecuteAsync(
        IConfiguration configuration,
        TokenCredential? credential,
        CancellationToken cancellationToken = default)
    {
        try
        {
            try
            {
                this.ApplyConfiguration(configuration);
            }
            catch (InvalidOperationException ex)
            {
                this.Logger.LogError(ex.Message);
                return PluginExitCode.InvalidArgumentValue;
            }

            if (this.PipeOutput)
            {
                this.Logger = new ConsolePluginLogger(LogLevel.Quiet);
            }

            string mstInstanceName = GetRequiredNonWhitespaceValue(configuration, "mst-instance-name");
            string proxyEndpoint = GetRequiredNonWhitespaceValue(configuration, "proxy-endpoint");
            string aasEndpoint = GetRequiredNonWhitespaceValue(configuration, "aas-endpoint");
            string accountName = GetRequiredNonWhitespaceValue(configuration, "aas-account-name");
            string certificateProfileName = GetRequiredNonWhitespaceValue(configuration, "aas-cert-profile-name");
            string? outputPath = configuration["output"];
            if (!TryCreateHttpsEndpoint(proxyEndpoint, out Uri? proxyEndpointUri)
                || !TryCreateHttpsEndpoint(aasEndpoint, out _))
            {
                this.Logger.LogError("Artifact Signing and proxy endpoints must be absolute HTTPS URLs.");
                return PluginExitCode.InvalidArgumentValue;
            }

            if (!int.TryParse(configuration["timeout"] ?? "60", out int timeoutSeconds) || timeoutSeconds <= 0)
            {
                this.Logger.LogError("Invalid timeout value. Must be a positive integer.");
                return PluginExitCode.InvalidArgumentValue;
            }

            this.configuration = configuration;
            this.credential = credential ?? AzureArtifactSigningCertificateProviderPlugin.CreateCredential(configuration, this.Logger);
            this.transparencyClient = this.transparencyClientFactory(proxyEndpointUri!, this.credential);
            this.receipt = null;
            using CancellationTokenSource timeoutCts = new(TimeSpan.FromSeconds(timeoutSeconds));
            using CancellationTokenSource linkedCts =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

            PluginExitCode signingResult = this.RunAsPlugin(linkedCts.Token);
            if (signingResult != PluginExitCode.Success)
            {
                return signingResult;
            }

            if (!string.IsNullOrWhiteSpace(outputPath))
            {
                var result = new
                {
                    AccountName = accountName,
                    CertificateProfileName = certificateProfileName,
                    MstInstanceName = mstInstanceName,
                    PayloadPath = this.PayloadFile?.FullName,
                    SignaturePath = this.PipeOutput ? null : this.SignatureFile?.FullName,
                    RegistrationTime = DateTime.UtcNow,
                    TransparencyReceipt = this.receipt,
                };
                await using FileStream resultStream = new(
                    outputPath,
                    new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Options = FileOptions.Asynchronous });
                await JsonSerializer.SerializeAsync(resultStream, result, ResultJsonOptions, linkedCts.Token).ConfigureAwait(false);
                this.Logger.LogInformation($"Result written to: {outputPath}");
            }

            this.Logger.LogInformation("Signing and registration through Azure Artifact Signing completed successfully.");
            return PluginExitCode.Success;
        }
        catch (ArgumentNullException ex)
        {
            this.Logger.LogError($"Missing required argument - {ex.ParamName}");
            return PluginExitCode.MissingRequiredOption;
        }
        catch (ArgumentException ex)
        {
            this.Logger.LogException(ex);
            return PluginExitCode.InvalidArgumentValue;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            this.Logger.LogError("Operation was cancelled.");
            return PluginExitCode.UnknownError;
        }
        catch (OperationCanceledException)
        {
            this.Logger.LogError($"Operation timed out after {configuration["timeout"] ?? "60"} seconds.");
            return PluginExitCode.UnknownError;
        }
        catch (RequestFailedException ex)
        {
            this.Logger.LogException(ex, $"Azure Artifact Signing operation failed: HTTP {ex.Status}");
            return PluginExitCode.UnknownError;
        }
        catch (AuthenticationFailedException ex)
        {
            this.Logger.LogException(ex, "Failed to authenticate to Azure Artifact Signing.");
            return PluginExitCode.UnknownError;
        }
        catch (InvalidOperationException ex)
        {
            this.Logger.LogException(ex);
            return PluginExitCode.UnknownError;
        }
        catch (CoseSign1Exception ex)
        {
            this.Logger.LogException(ex);
            return PluginExitCode.UnknownError;
        }
        catch (FileNotFoundException ex)
        {
            this.Logger.LogException(ex);
            return PluginExitCode.UserSpecifiedFileNotFound;
        }
        catch (UnauthorizedAccessException ex)
        {
            this.Logger.LogException(ex);
            return PluginExitCode.UnknownError;
        }
        catch (IOException ex)
        {
            this.Logger.LogException(ex);
            return PluginExitCode.UnknownError;
        }
    }

    /// <inheritdoc/>
    protected override ICoseSigningKeyProvider LoadDefaultSigningKeyProvider()
    {
        if (!string.IsNullOrWhiteSpace(this.PfxCertificate)
            || !string.IsNullOrWhiteSpace(this.PemCertificate)
            || !string.IsNullOrWhiteSpace(this.Thumbprint))
        {
            return base.LoadDefaultSigningKeyProvider();
        }

        IConfiguration configuration = this.configuration
            ?? throw new InvalidOperationException("The signing command has not been configured.");
        AzureArtifactSigningCertificateProviderPlugin providerPlugin = new();
        return providerPlugin.CreateProvider(configuration, this.Logger, this.credential);
    }

    /// <inheritdoc/>
    protected override async Task<ReadOnlyMemory<byte>> ProcessSignatureAsync(
        ReadOnlyMemory<byte> statement,
        CancellationToken cancellationToken)
    {
        IConfiguration configuration = this.configuration
            ?? throw new InvalidOperationException("The signing command has not been configured.");
        TransparencyClient client = this.transparencyClient
            ?? throw new InvalidOperationException("The MST client has not been initialized.");
        this.Logger.LogInformation("Registering the generated COSE statement with MST through Azure Artifact Signing...");
        using Stream statementStream = BinaryData.FromBytes(statement).ToStream();
        Response<Stream> response = await client.RegisterTransparencyAsync(
            GetRequiredNonWhitespaceValue(configuration, "aas-account-name"),
            GetRequiredNonWhitespaceValue(configuration, "aas-cert-profile-name"),
            GetRequiredNonWhitespaceValue(configuration, "mst-instance-name"),
            statementStream,
            configuration["correlation-id"],
            cancellationToken).ConfigureAwait(false);

        byte[] receipt;
        await using (Stream receiptStream = response.Value)
        {
            if (receiptStream.CanSeek)
            {
                receipt = new byte[checked((int)(receiptStream.Length - receiptStream.Position))];
                await receiptStream.ReadExactlyAsync(receipt, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                using MemoryStream receiptBuffer = new();
                await receiptStream.CopyToAsync(receiptBuffer, cancellationToken).ConfigureAwait(false);
                receipt = receiptBuffer.ToArray();
            }
        }

        if (receipt.Length == 0)
        {
            throw new InvalidOperationException("Azure Artifact Signing returned an empty transparency receipt.");
        }

        this.receipt = receipt;
        CoseSign1Message transparentStatement = CoseMessage.DecodeSign1(statement.Span);
        transparentStatement.AddReceipts(new List<byte[]> { receipt });
        return transparentStatement.Encode();
    }

    /// <inheritdoc/>
    protected override ExitCode Fail(ExitCode errorCode, Exception? ex, string? message = null)
    {
        if (message is not null)
        {
            this.Logger.LogError(message);
        }

        if (ex is not null)
        {
            this.Logger.LogException(ex);
        }

        return errorCode;
    }

    internal static bool TryCreateHttpsEndpoint(string value, out Uri? endpoint)
    {
        return Uri.TryCreate(value, UriKind.Absolute, out endpoint)
            && string.Equals(endpoint.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
    }

    private static string GetRequiredNonWhitespaceValue(IConfiguration configuration, string key)
    {
        string value = configuration[key]
            ?? throw new ArgumentNullException(key, $"Required configuration value '{key}' is missing.");
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException($"Required configuration value '{key}' cannot be empty.", key);
        }

        return value;
    }

    private static TransparencyClient CreateTransparencyClient(Uri endpoint, TokenCredential credential)
    {
        return new TransparencyClient(credential, endpoint);
    }
}