// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Azure.Core 1.60.0 introduced its own AuthenticationFailedException, which collides with the
// Azure.Identity type. Alias Azure.Identity so the command catches the credential-chain exception.
extern alias IdentityAlias;

namespace CoseSignTool.AzureArtifactSigning.Plugin;

using System.Security.Cryptography;
using System.Security.Cryptography.Cose;
using Azure;
using Azure.ArtifactSigning.MST;
using Azure.Core;
using CoseSign1;
using CoseSign1.Abstractions.Exceptions;
using CoseSign1.Abstractions.Interfaces;
using CoseSign1.Headers;
using CoseSign1.Transparent.Extensions;
using CoseSignTool.Abstractions;
using CoseSignTool.Abstractions.Helpers;
using Microsoft.Extensions.Configuration;
using System.Text.Json;
using AuthenticationFailedException = IdentityAlias::Azure.Identity.AuthenticationFailedException;

/// <summary>
/// Signs a payload with Azure Artifact Signing and registers the generated COSE Sign1 statement
/// with Microsoft Signing Transparency through the Azure Artifact Signing proxy.
/// </summary>
public sealed class AzureArtifactSigningSignMstRegisterCommand : PluginCommandBase, ICertificateProviderPlugin
{
    private static readonly JsonSerializerOptions ResultJsonOptions = new() { WriteIndented = true };
    private static readonly Dictionary<string, string> SigningAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["PayloadFile"] = "payload",
        ["p"] = "payload",
        ["SignatureFile"] = "signature",
        ["sig"] = "signature",
        ["sf"] = "signature",
        ["cty"] = "ContentType",
        ["HashAlgorithm"] = "hash-algorithm",
        ["ha"] = "hash-algorithm",
        ["RsaSignaturePadding"] = "rsa-signature-padding",
        ["rsa-padding"] = "rsa-signature-padding",
        ["rsp"] = "rsa-signature-padding",
        ["CborProtectedHeaders"] = "cbor-protected-headers",
        ["cbph"] = "cbor-protected-headers",
        ["CborUnProtectedHeaders"] = "cbor-unprotected-headers",
        ["cbuh"] = "cbor-unprotected-headers",
        ["cwt-iss"] = "CwtIssuer",
        ["cwt-sub"] = "CwtSubject",
        ["cwt-aud"] = "CwtAudience",
        ["cwt"] = "CwtClaims",
        ["ep"] = "EmbedPayload",
        ["scitt"] = "EnableScittCompliance",
        ["MaxWaitTime"] = "timeout",
        ["wait"] = "timeout",
        ["cert-provider"] = "CertProvider",
        ["cp"] = "CertProvider",
    };

    private readonly Func<Uri, TokenCredential, TransparencyClient> transparencyClientFactory;
    private readonly Func<Stream> openStandardInput;
    private readonly Func<
        Stream,
        IConfiguration,
        IPluginLogger,
        TokenCredential,
        string,
        HashAlgorithmName,
        RSASignaturePadding,
        ICoseHeaderExtender?,
        CancellationToken,
        Task<ReadOnlyMemory<byte>>> signPayloadAsync;

    /// <summary>
    /// Initializes a new instance of the <see cref="AzureArtifactSigningSignMstRegisterCommand"/> class.
    /// </summary>
    public AzureArtifactSigningSignMstRegisterCommand()
        : this(CreateTransparencyClient, SignPayloadAsync)
    {
    }

    internal AzureArtifactSigningSignMstRegisterCommand(
        Func<Uri, TokenCredential, TransparencyClient> transparencyClientFactory,
        Func<
            Stream,
            IConfiguration,
            IPluginLogger,
            TokenCredential,
            string,
            HashAlgorithmName,
            RSASignaturePadding,
            ICoseHeaderExtender?,
            CancellationToken,
            Task<ReadOnlyMemory<byte>>>? signPayloadAsync = null,
        Func<Stream>? openStandardInput = null)
    {
        this.transparencyClientFactory = transparencyClientFactory
            ?? throw new ArgumentNullException(nameof(transparencyClientFactory));
        this.signPayloadAsync = signPayloadAsync ?? SignPayloadAsync;
        this.openStandardInput = openStandardInput ?? Console.OpenStandardInput;
    }

    /// <inheritdoc/>
    public override string Name => "aas_sign_mst_register";

    /// <inheritdoc/>
    public string ProviderName => "azure-artifact-signing-mst";

    /// <inheritdoc/>
    public override string Description =>
        "Signs a payload with Azure Artifact Signing and registers the generated COSE statement with MST.";

    /// <inheritdoc/>
    public override string Usage =>
        "CoseSignTool aas_sign_mst_register --mst-instance-name <name> --proxy-endpoint <aas-proxy-url> " +
        "--aas-endpoint <aas-signing-url> --aas-account-name <name> --aas-cert-profile-name <name> " +
        "[--payload <file|->] --signature <statement-output-file> [--output <result-file>] " +
        "[--ContentType <media-type>] " +
        "[--cwt-iss <issuer>] [--cwt-sub <subject>] [--cwt-aud <audience>] [--cwt <label:value>] " +
        "[--ep <true|false>] [--scitt <true|false>] " +
        "[--hash-algorithm <SHA256|SHA384|SHA512>] [--rsa-signature-padding <PSS|PKCS1>] " +
        "[--cbor-protected-headers <label=base64-cbor>] " +
        "[--timeout <seconds>] [--correlation-id <id>] [--aas-access-token <token>] [--aas-exclude-credentials <names>]";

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
                ["payload"] = "Path to the payload file to sign (omit or use - for standard input)",
                ["signature"] = "Path where the transparent COSE Sign1 statement is written (required)",
                ["output"] = "Optional path for the JSON registration result",
                ["timeout"] = "Combined signing and MST registration timeout in seconds (default: 60)",
                ["correlation-id"] = "Optional correlation ID sent to Azure Artifact Signing",
                [AzureArtifactSigningCertificateProviderPlugin.AccessTokenKey] = "Optional already-acquired Artifact Signing bearer token (caller manages renewal)",
                ["aas-exclude-credentials"] = "Comma-separated DefaultAzureCredential implementations to exclude",
                ["ContentType"] = "MIME type to set in the COSE protected header (default: application/cose)",
                ["cty"] = "Alias for --ContentType",
                ["hash-algorithm"] = "The hash algorithm to use (SHA256, SHA384, or SHA512; default: SHA256)",
                ["rsa-signature-padding"] = "The RSA signature padding to use (PSS or PKCS1; default: PSS)",
                ["CwtIssuer"] = "Override the CWT issuer claim",
                ["CwtSubject"] = "Override the CWT subject claim",
                ["CwtAudience"] = "Set the CWT audience claim",
                ["CwtClaims"] = "Custom CWT claim in label:value format; indexed configuration entries are also supported",
                ["EmbedPayload"] = "Embed the payload in the statement (default: true, preserving this command's behavior)",
                ["EnableScittCompliance"] = "Add automatic SCITT claims (default: true); explicit CWT claims still apply when false",
                ["CertProvider"] = "Select azure-artifact-signing-mst to run this plugin's complete signing workflow",
                ["cbor-protected-headers"] = CoseHeaderHelper.HeaderOptions["cbor-protected-headers"],
                ["cbor-unprotected-headers"] = CoseHeaderHelper.HeaderOptions["cbor-unprotected-headers"],
            };

            foreach (KeyValuePair<string, string> option in CoseHeaderHelper.HeaderOptions)
            {
                options[option.Key] = option.Value;
            }

            foreach (KeyValuePair<string, string> alias in SigningAliases)
            {
                options[alias.Key] = $"Alias for --{alias.Value}";
            }

            return options;
        }
    }

    /// <inheritdoc/>
    public override IReadOnlyCollection<string> BooleanOptions =>
        new[] { "EmbedPayload", "ep", "EnableScittCompliance", "scitt" };

    /// <inheritdoc/>
    public IDictionary<string, string> GetProviderOptions()
    {
        Dictionary<string, string> options = this.Options.Keys.ToDictionary(
            name => $"--{name}",
            name => SigningAliases.TryGetValue(name, out string? target) ? target : name);
        options["--quiet"] = "quiet";
        options["--verbose"] = "verbose";
        options["--verbosity"] = "verbosity";
        return options;
    }

    /// <summary>
    /// Returns false because this provider owns the complete command, not a key-only signing operation.
    /// </summary>
    /// <param name="configuration">The provider configuration.</param>
    /// <returns>False. Use the plugin command to sign and register.</returns>
    public bool CanCreateProvider(IConfiguration configuration) => false;

    /// <summary>
    /// Rejects key-only use so hosts without full-workflow routing cannot silently omit MST registration.
    /// </summary>
    /// <param name="configuration">The provider configuration.</param>
    /// <param name="logger">The optional plugin logger.</param>
    /// <returns>No signing key is returned.</returns>
    /// <exception cref="NotSupportedException">This provider must execute its complete signing command.</exception>
    public ICoseSigningKeyProvider CreateProvider(IConfiguration configuration, IPluginLogger? logger = null)
    {
        throw new NotSupportedException(
            "azure-artifact-signing-mst must execute its plugin signing command; key-only signing would omit MST registration. " +
            "Use aas_sign_mst_register or a host that supports full-workflow certificate plugins.");
    }

    /// <inheritdoc/>
    public string GetUsageDocumentation() =>
        $"CoseSignTool sign --cert-provider {this.ProviderName} <signing-and-MST-options>{Environment.NewLine}{this.Usage}";

    /// <inheritdoc/>
    public override Task<PluginExitCode> ExecuteAsync(
        IConfiguration configuration,
        CancellationToken cancellationToken = default)
    {
        return this.ExecuteAsync(configuration, credential: null, cancellationToken);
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
    public async Task<PluginExitCode> ExecuteAsync(
        IConfiguration configuration,
        TokenCredential? credential,
        CancellationToken cancellationToken = default)
    {
        try
        {
            using ConfigurationManager signingConfiguration = CreateSigningConfiguration(configuration);
            configuration = signingConfiguration;
            if (configuration["CertProvider"] is string selectedProvider
                && !selectedProvider.Equals(this.ProviderName, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException($"This command supports only certificate provider '{this.ProviderName}'.", nameof(configuration));
            }

            string mstInstanceName = GetRequiredNonWhitespaceValue(configuration, "mst-instance-name");
            string proxyEndpoint = GetRequiredNonWhitespaceValue(configuration, "proxy-endpoint");
            string aasEndpoint = GetRequiredNonWhitespaceValue(configuration, "aas-endpoint");
            string accountName = GetRequiredNonWhitespaceValue(configuration, "aas-account-name");
            string certificateProfileName = GetRequiredNonWhitespaceValue(configuration, "aas-cert-profile-name");
            string? payloadPath = GetOptionalValue(configuration, "payload");
            bool useStandardInput = string.IsNullOrWhiteSpace(payloadPath) || payloadPath == "-";
            string signaturePath = GetRequiredNonWhitespaceValue(configuration, "signature");
            string? outputPath = GetOptionalValue(configuration, "output");
            string? correlationId = GetOptionalValue(configuration, "correlation-id");
            string contentType = GetOptionalValue(
                configuration,
                "ContentType",
                GetOptionalValue(configuration, "cty", CoseSign1MessageFactory.DEFAULT_CONTENT_TYPE))
                ?? CoseSign1MessageFactory.DEFAULT_CONTENT_TYPE;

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

            if (!useStandardInput && !File.Exists(payloadPath))
            {
                Logger.LogError($"Payload file not found: {payloadPath}");
                return PluginExitCode.UserSpecifiedFileNotFound;
            }

            // Validate authentication settings before signing; credential construction does not acquire a token.
            // Credential-chain behavior: https://learn.microsoft.com/en-us/dotnet/api/azure.identity.defaultazurecredential?view=azure-dotnet
            credential ??= AzureArtifactSigningCertificateProviderPlugin.CreateCredential(configuration, Logger);

            HashAlgorithmName hashAlgorithm;
            RSASignaturePadding rsaSignaturePadding;
            try
            {
                hashAlgorithm = ParseHashAlgorithm(configuration["hash-algorithm"]);
                rsaSignaturePadding = ParseRsaSignaturePadding(configuration["rsa-signature-padding"]);
            }
            catch (InvalidOperationException ex)
            {
                Logger.LogError(ex.Message);
                return PluginExitCode.InvalidArgumentValue;
            }

            ICoseHeaderExtender? headerExtender = CreateSigningHeaders(configuration);

            using CancellationTokenSource timeoutCts = new(TimeSpan.FromSeconds(timeoutSeconds));
            using CancellationTokenSource linkedCts =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

            TransparencyClient client = this.transparencyClientFactory(proxyEndpointUri!, credential);

            Logger.LogInformation("Signing payload with Azure Artifact Signing...");
            Logger.LogVerbose($"  Signing endpoint: {aasEndpointUri}");
            Logger.LogVerbose($"  Account: {accountName}");
            Logger.LogVerbose($"  Certificate profile: {certificateProfileName}");
            Logger.LogVerbose($"  Payload: {(useStandardInput ? "standard input" : payloadPath)}");

            ReadOnlyMemory<byte> statement;
            await using (Stream payloadStream = useStandardInput ? this.openStandardInput() : File.OpenRead(payloadPath!))
            {
                statement = await this.signPayloadAsync(
                    payloadStream,
                    configuration,
                    Logger,
                    credential,
                    contentType,
                    hashAlgorithm,
                    rsaSignaturePadding,
                    headerExtender,
                    linkedCts.Token).ConfigureAwait(false);
            }

            Logger.LogInformation("Registering the generated COSE statement with MST through Azure Artifact Signing...");
            Logger.LogVerbose($"  MST instance: {mstInstanceName}");
            Logger.LogVerbose($"  Proxy endpoint: {proxyEndpointUri}");
            Logger.LogVerbose($"  Signature: {signaturePath} ({statement.Length} bytes)");

            using Stream statementStream = BinaryData.FromBytes(statement).ToStream();
            Response<Stream> response = await client.RegisterTransparencyAsync(
                accountName,
                certificateProfileName,
                mstInstanceName,
                statementStream,
                correlationId,
                linkedCts.Token).ConfigureAwait(false);

            byte[] receipt;
            await using (Stream receiptStream = response.Value)
            {
                if (receiptStream.CanSeek)
                {
                    receipt = new byte[checked((int)(receiptStream.Length - receiptStream.Position))];
                    await receiptStream.ReadExactlyAsync(receipt, linkedCts.Token).ConfigureAwait(false);
                }
                else
                {
                    // The embedding API needs an exact byte[]; buffer only when the length is unknown.
                    using MemoryStream receiptBuffer = new();
                    await receiptStream.CopyToAsync(receiptBuffer, linkedCts.Token).ConfigureAwait(false);
                    receipt = receiptBuffer.ToArray();
                }
            }

            if (receipt.Length == 0)
            {
                throw new InvalidOperationException("Azure Artifact Signing returned an empty transparency receipt.");
            }

            CoseSign1Message transparentStatement = CoseMessage.DecodeSign1(statement.Span);
            transparentStatement.AddReceipts(new List<byte[]> { receipt });
            byte[] transparentStatementBytes = transparentStatement.Encode();
            await File.WriteAllBytesAsync(signaturePath, transparentStatementBytes, linkedCts.Token).ConfigureAwait(false);

            Logger.LogInformation($"Transparent COSE statement written to: {signaturePath}");
            Logger.LogInformation("Signing and registration through Azure Artifact Signing completed successfully.");

            if (!string.IsNullOrWhiteSpace(outputPath))
            {
                var result = new
                {
                    AccountName = accountName,
                    CertificateProfileName = certificateProfileName,
                    MstInstanceName = mstInstanceName,
                    PayloadPath = payloadPath,
                    SignaturePath = signaturePath,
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

    private static async Task<ReadOnlyMemory<byte>> SignPayloadAsync(
        Stream payload,
        IConfiguration configuration,
        IPluginLogger logger,
        TokenCredential credential,
        string contentType,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding rsaSignaturePadding,
        ICoseHeaderExtender? headerExtender,
        CancellationToken cancellationToken)
    {
        AzureArtifactSigningCertificateProviderPlugin providerPlugin = new();
        ICoseSigningKeyProvider signingKeyProvider = providerPlugin.CreateProvider(configuration, logger, credential);
        if (signingKeyProvider is ISupportsScittCompliance scittProvider)
        {
            scittProvider.EnableScittCompliance = bool.Parse(configuration["EnableScittCompliance"]!);
        }

        CoseSign1MessageFactory messageFactory = new();
        CoseSign1MessageSigningOptions signingOptions = new()
        {
            HashAlgorithm = hashAlgorithm,
            RsaSignaturePadding = rsaSignaturePadding,
        };

        return await messageFactory.CreateCoseSign1MessageBytesAsync(
            payload,
            signingKeyProvider,
            embedPayload: bool.Parse(configuration["EmbedPayload"]!),
            contentType: contentType,
            headerExtender: headerExtender,
            cancellationToken: cancellationToken,
            signingOptions: signingOptions).ConfigureAwait(false);
    }

    private static ConfigurationManager CreateSigningConfiguration(IConfiguration configuration)
    {
        Dictionary<string, string?> values = new(StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<string, string> alias in SigningAliases)
        {
            if (configuration[alias.Value] is null && configuration[alias.Key] is string value)
            {
                values[alias.Value] = value;
            }
        }

        foreach (string name in new[] { "EmbedPayload", "EnableScittCompliance" })
        {
            string value = configuration[name] ?? values.GetValueOrDefault(name) ?? bool.TrueString;
            if (!bool.TryParse(value, out bool parsed))
            {
                throw new ArgumentException($"The --{name} option must be true or false.", nameof(configuration));
            }

            values[name] = parsed.ToString();
        }

        ConfigurationManager result = new();
        result.AddInMemoryCollection(configuration.AsEnumerable()).AddInMemoryCollection(values);
        return result;
    }

    private static ICoseHeaderExtender? CreateSigningHeaders(IConfiguration configuration)
    {
        ICoseHeaderExtender? headers = CoseHeaderHelper.CreateHeaderExtender(configuration);
        string? issuer = configuration["CwtIssuer"];
        string? subject = configuration["CwtSubject"];
        string? audience = configuration["CwtAudience"];
        List<string> claims = new();
        if (!string.IsNullOrWhiteSpace(configuration["CwtClaims"]))
        {
            claims.Add(configuration["CwtClaims"]!);
        }

        foreach (IConfigurationSection claim in configuration.GetSection("CwtClaims").GetChildren())
        {
            if (!string.IsNullOrWhiteSpace(claim.Value))
            {
                claims.Add(claim.Value);
            }
        }

        if (issuer is null && subject is null && audience is null && claims.Count == 0)
        {
            return headers;
        }

        CWTClaimsHeaderExtender cwt = new();
        if (issuer is not null)
        {
            cwt.SetIssuer(issuer);
        }

        if (subject is not null)
        {
            cwt.SetSubject(subject);
        }

        if (audience is not null)
        {
            cwt.SetAudience(audience);
        }

        foreach (string claim in claims)
        {
            string[] parts = claim.Split(':', 2);
            if (parts.Length != 2)
            {
                throw new ArgumentException($"Invalid CWT claim '{claim}'. Expected label:value.", nameof(configuration));
            }

            string label = parts[0].Trim();
            string value = parts[1];
            if (int.TryParse(label, out int numericLabel))
            {
                cwt.SetCustomClaim(numericLabel, long.TryParse(value, out long number) ? number : (object)value);
                continue;
            }

            switch (label.ToLowerInvariant())
            {
                case "iss":
                case "issuer":
                    cwt.SetIssuer(value);
                    break;
                case "sub":
                case "subject":
                    cwt.SetSubject(value);
                    break;
                case "aud":
                case "audience":
                    cwt.SetAudience(value);
                    break;
                case "exp":
                case "expirationtime":
                    cwt.SetExpirationTime(ParseCwtTime(value));
                    break;
                case "nbf":
                case "notbefore":
                    cwt.SetNotBefore(ParseCwtTime(value));
                    break;
                case "iat":
                case "issuedat":
                    cwt.SetIssuedAt(ParseCwtTime(value));
                    break;
                case "cti":
                case "cwtid":
                    cwt.SetCWTID(System.Text.Encoding.UTF8.GetBytes(value));
                    break;
                default:
                    throw new ArgumentException($"Unknown CWT claim '{label}'. Use an integer label or iss, sub, aud, exp, nbf, iat, cti.", nameof(configuration));
            }
        }

        return headers is null ? cwt : new ChainedCoseHeaderExtender(new[] { headers, cwt });
    }

    private static long ParseCwtTime(string value)
    {
        if (DateTimeOffset.TryParse(value, out DateTimeOffset date))
        {
            return date.ToUnixTimeSeconds();
        }

        if (long.TryParse(value, out long timestamp))
        {
            return timestamp;
        }

        throw new ArgumentException($"Invalid CWT time '{value}'. Expected a date/time or Unix timestamp.", nameof(value));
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

    private static HashAlgorithmName ParseHashAlgorithm(string? hashAlgorithm)
    {
        return (hashAlgorithm ?? HashAlgorithmName.SHA256.Name).ToUpperInvariant() switch
        {
            "SHA256" => HashAlgorithmName.SHA256,
            "SHA384" => HashAlgorithmName.SHA384,
            "SHA512" => HashAlgorithmName.SHA512,
            _ => throw new InvalidOperationException(
                $"Unsupported hash algorithm '{hashAlgorithm}'. Supported values are SHA256, SHA384, and SHA512."),
        };
    }

    private static RSASignaturePadding ParseRsaSignaturePadding(string? rsaSignaturePadding)
    {
        string normalizedPadding = (rsaSignaturePadding ?? "PSS").Replace("-", string.Empty).ToUpperInvariant();
        return normalizedPadding switch
        {
            "PSS" or "PS" => RSASignaturePadding.Pss,
            "PKCS1" or "PKCS1V15" or "RS" => RSASignaturePadding.Pkcs1,
            _ => throw new InvalidOperationException(
                $"Unsupported RSA signature padding '{rsaSignaturePadding}'. Supported values are PSS and PKCS1."),
        };
    }
}