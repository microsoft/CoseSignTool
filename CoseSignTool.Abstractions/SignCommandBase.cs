// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSignTool.Abstractions;

using System.Security.Cryptography.Cose;
using CoseSign1.Abstractions.Exceptions;
using CoseSign1.Abstractions.Interfaces;

/// <summary>
/// Signs a file with a COSE signature based on passed in command line arguments.
/// </summary>
public abstract class SignCommandBase : CoseCommand
{
    /// <summary>
    /// A map of command line options to their abbreviated aliases.
    /// All options use -- prefix. Single dash (-) and forward slash (/) are converted to -- for backward compatibility.
    /// </summary>
    private static readonly Dictionary<string, string> PrivateOptions = new()
    {
        ["--signature"] = "SignatureFile",
        ["--EmbedPayload"] = "EmbedPayload",
        ["--ep"] = "EmbedPayload",
        ["--PipeOutput"] = "PipeOutput",
        ["--po"] = "PipeOutput",
        ["--PfxCertificate"] = "PfxCertificate",
        ["--pfx"] = "PfxCertificate",
        ["--PemCertificate"] = "PemCertificate",
        ["--pem"] = "PemCertificate",
        ["--PemKey"] = "PemKey",
        ["--key"] = "PemKey",
        ["--Password"] = "Password",
        ["--pw"] = "Password",
        ["--PasswordEnvVar"] = "PasswordEnvVar",
        ["--pwenv"] = "PasswordEnvVar",
        ["--PasswordPrompt"] = "PasswordPrompt",
        ["--pwprompt"] = "PasswordPrompt",
        ["--Thumbprint"] = "Thumbprint",
        ["--th"] = "Thumbprint",
        ["--StoreName"] = "StoreName",
        ["--sn"] = "StoreName",
        ["--StoreLocation"] = "StoreLocation",
        ["--sl"] = "StoreLocation",
        ["--ContentType"] = "ContentType",
        ["--cty"] = "ContentType",
        ["--HashAlgorithm"] = "HashAlgorithm",
        ["--hash-algorithm"] = "HashAlgorithm",
        ["--ha"] = "HashAlgorithm",
        ["--RsaSignaturePadding"] = "RsaSignaturePadding",
        ["--rsa-signature-padding"] = "RsaSignaturePadding",
        ["--rsa-padding"] = "RsaSignaturePadding",
        ["--rsp"] = "RsaSignaturePadding",
        ["--IntHeaders"] = "IntHeaders",
        ["--ih"] = "IntHeaders",
        ["--StringHeaders"] = "StringHeaders",
        ["--sh"] = "StringHeaders",
        ["--IntProtectedHeaders"] = "IntProtectedHeaders",
        ["--iph"] = "IntProtectedHeaders",
        ["--StringProtectedHeaders"] = "StringProtectedHeaders",
        ["--sph"] = "StringProtectedHeaders",
        ["--IntUnProtectedHeaders"] = "IntUnProtectedHeaders",
        ["--iuh"] = "IntUnProtectedHeaders",
        ["--StringUnProtectedHeaders"] = "StringUnProtectedHeaders",
        ["--suh"] = "StringUnProtectedHeaders",
        ["--CborProtectedHeaders"] = "CborProtectedHeaders",
        ["--cbor-protected-headers"] = "CborProtectedHeaders",
        ["--cbph"] = "CborProtectedHeaders",
        ["--CborUnProtectedHeaders"] = "CborUnProtectedHeaders",
        ["--cbor-unprotected-headers"] = "CborUnProtectedHeaders",
        ["--cbuh"] = "CborUnProtectedHeaders",
        ["--CwtIssuer"] = "CwtIssuer",
        ["--cwt-iss"] = "CwtIssuer",
        ["--CwtSubject"] = "CwtSubject",
        ["--cwt-sub"] = "CwtSubject",
        ["--CwtAudience"] = "CwtAudience",
        ["--cwt-aud"] = "CwtAudience",
        ["--CwtClaims"] = "CwtClaims",
        ["--cwt"] = "CwtClaims",
        ["--EnableScittCompliance"] = "EnableScittCompliance",
        ["--scitt"] = "EnableScittCompliance",
        ["--CertProvider"] = "CertProvider",
        ["--cert-provider"] = "CertProvider",
        ["--cp"] = "CertProvider"
    };

    // Inherited default values
    private const string DefaultStoreName = "My";
    private const string DefaultStoreLocation = "CurrentUser";

    private IEnumerable<KeyValuePair<string, int>> ProtectedHeadersInteger { get; set; }

    private IEnumerable<KeyValuePair<string, int>> ProtectedHeadersString { get; set; }

    /// <summary>
    /// Maps all supported signing arguments and aliases to their configuration keys.
    /// </summary>
    public static new readonly Dictionary<string, string> Options =
        CoseCommand.Options.Concat(PrivateOptions).ToDictionary(k => k.Key, k => k.Value);

    /// <summary>
    /// Gets the aliases of signing options that accept boolean flags.
    /// </summary>
    public static IReadOnlyCollection<string> SigningBooleanOptions { get; } = Options
        .Where(option => option.Value is nameof(EmbedPayload) or nameof(PipeOutput) or nameof(PasswordPrompt)
            or nameof(EnableScittCompliance) or nameof(UseAdvancedStreamHandling) or nameof(FailFast))
        .Select(option => option.Key[2..])
        .ToArray();

    #region Public properties
    /// <summary>
    /// Optional. If true, encrypts and embeds the payload in the in COSE signature file.
    /// Default behavior is 'detached signing', where the signature is in a separate file from the payload.
    /// Note that embed-signed files are not readable by standard text editors.
    /// </summary>
    public bool EmbedPayload { get; set; }

    /// <summary>
    /// Optional. If true, writes signature output to the STDOUT channel so it can be piped to another program instead of writing to file.
    /// </summary>
    public bool PipeOutput { get; set; }

    /// <summary>
    /// Optional. Gets or sets the path to a .pfx file containing the private key certificate to sign with.
    /// </summary>
    public string? PfxCertificate { get; set; }

    /// <summary>
    /// Optional. Gets or sets the path to a PEM-encoded certificate file to sign with.
    /// Common on Linux/Unix systems. Use with --PemKey to specify the private key file.
    /// </summary>
    public string? PemCertificate { get; set; }

    /// <summary>
    /// Optional. Gets or sets the path to a PEM-encoded private key file.
    /// Used together with --PemCertificate for signing. The key may be encrypted (use --PasswordEnvVar or --PasswordPrompt to provide password).
    /// </summary>
    public string? PemKey { get; set; }

    /// <summary>
    /// Optional. Gets or sets the name of an environment variable containing the password for encrypted PEM private keys.
    /// For PEM files with encrypted private keys, use this or --PasswordPrompt to securely provide the password.
    /// Default environment variable is COSESIGNTOOL_PASSWORD.
    /// </summary>
    public string? PasswordEnvVar { get; set; }

    /// <summary>
    /// Optional. If set, prompts the user interactively to enter the password for encrypted PEM private keys.
    /// Cannot be used when input is piped or in non-interactive environments.
    /// </summary>
    public bool PasswordPrompt { get; set; }

    /// <summary>
    /// Optional. Gets or sets the password for the .pfx file.
    /// For PFX files, this can be provided directly on the command line.
    /// For PEM files with encrypted keys, prefer using --PasswordEnvVar or --PasswordPrompt for security.
    /// </summary>
    public string? Password { get; set; }

    /// <summary>
    /// The default environment variable name for password.
    /// </summary>
    public const string DefaultPasswordEnvVar = "COSESIGNTOOL_PASSWORD";

    /// <summary>
    /// Optional. Gets or sets the SHA1 thumbprint of a certificate in the Certificate Store to sign the file with.
    /// </summary>
    public string? Thumbprint { get; set; }

    /// <summary>
    /// Optional. Gets or sets the name of the Certificate Store to look for the signing certificate in.
    /// Default value is 'My'.
    /// </summary>
    public string? StoreName { get; set; }

    /// <summary>
    /// Optional. Gets or sets the location of the Certificate Store to look for the signing certificate in.
    /// Default value is StoreLocation.CurrentUser.
    /// </summary>
    public StoreLocation StoreLocation { get; set; }

    /// <summary>
    /// Optional. Gets or sets the content type of the payload to be set in protected header. Default value is "application/cose".
    /// </summary>
    public string? ContentType { get; set; }

    /// <summary>
    /// Optional. Gets or sets the hash algorithm used to create the COSE signature.
    /// Supported values are SHA256, SHA384, and SHA512. The default is SHA256.
    /// </summary>
    public HashAlgorithmName HashAlgorithm { get; set; } = HashAlgorithmName.SHA256;

    /// <summary>
    /// Optional. Gets or sets the padding used for RSA signatures. The default is PSS.
    /// </summary>
    public RSASignaturePadding RsaSignaturePadding { get; set; } = RSASignaturePadding.Pss;

    /// <summary>
    /// Optional. Gets or sets the headers with Int32 values.
    /// </summary>
    public List<CoseHeader<int>>? IntHeaders { get; set; }

    /// <summary>
    /// Optional. Gets or sets the headers with string values.
    /// </summary>
    public List<CoseHeader<string>>? StringHeaders { get; set; }

    /// <summary>
    /// Optional. Gets or sets protected headers whose values are base64-encoded CBOR data items.
    /// </summary>
    public string? CborProtectedHeaders { get; set; }

    /// <summary>
    /// Optional. Gets or sets unprotected headers whose values are base64-encoded CBOR data items.
    /// </summary>
    public string? CborUnProtectedHeaders { get; set; }

    /// <summary>
    /// Optional. Gets or sets the CWT issuer (iss) claim for SCITT compliance.
    /// If not specified and EnableScittCompliance is true, defaults to DID:x509 derived from the certificate.
    /// </summary>
    public string? CwtIssuer { get; set; }

    /// <summary>
    /// Optional. Gets or sets the CWT subject (sub) claim for SCITT compliance.
    /// If not specified and EnableScittCompliance is true, defaults to "unknown.intent".
    /// </summary>
    public string? CwtSubject { get; set; }

    /// <summary>
    /// Optional. Gets or sets the CWT audience (aud) claim for SCITT compliance.
    /// </summary>
    public string? CwtAudience { get; set; }

    /// <summary>
    /// Optional. Gets or sets additional custom CWT claims as a list of label:value pairs.
    /// Labels can be integers (e.g., "100:value") or RFC 8392 claim names (e.g., "cti:abc123").
    /// Multiple claims can be specified by repeating the argument.
    /// Example: -cwt "cti:abc123" -cwt "100:custom-value" -cwt "exp:1735689600"
    /// </summary>
    public List<string>? CwtClaims { get; set; }

    /// <summary>
    /// Optional. If true, automatically adds SCITT-compliant CWT claims (issuer and subject) to the signature.
    /// This is enabled by default for certificate-based signing.
    /// </summary>
    public bool EnableScittCompliance { get; set; } = true;

    /// <summary>
    /// Optional. Gets or sets the name of the certificate provider plugin to use for signing.
    /// If not specified, uses local certificate loading (PFX or thumbprint).
    /// </summary>
    public string? CertProvider { get; set; }

    #endregion

    /// <summary>
    /// Internal field to store the configuration provider for plugin access.
    /// </summary>
    private CommandLineConfigurationProvider? ConfigurationProvider;

    /// <summary>
    /// Internal field to store the plugin manager for certificate providers.
    /// </summary>
    private CertificateProviderPluginManager? PluginManager;

    /// <summary>
    /// Initializes a command whose configuration will be supplied by a derived command.
    /// </summary>
    protected SignCommandBase() { }

    /// <summary>
    /// Creates a SignCommand instance and sets its properties with a CommandLineConfigurationProvider.
    /// </summary>
    /// <param name="provider">A CommandLineConfigurationProvider that has loaded the command line arguments.</param>
    protected SignCommandBase(CommandLineConfigurationProvider provider)
    {
        ConfigurationProvider = provider;
        ApplyOptions(provider);
    }

    /// <summary>
    /// Sets the certificate provider plugin manager for this command instance.
    /// </summary>
    /// <param name="manager">The plugin manager to use for loading certificate providers.</param>
    internal void SetCertificateProviderPluginManager(CertificateProviderPluginManager manager)
    {
        PluginManager = manager;
    }

    /// <summary>
    /// Applies plugin configuration using the same options and validation as the built-in signer.
    /// </summary>
    /// <param name="configuration">Signing and certificate-provider options.</param>
    protected void ApplyConfiguration(IConfiguration configuration)
    {
        Dictionary<string, string> aliases = new(Options, StringComparer.OrdinalIgnoreCase);
        CommandLineConfigurationProvider provider = new(Array.Empty<string>(), aliases);
        foreach (KeyValuePair<string, string?> option in configuration.AsEnumerable().Where(option => option.Value is not null))
        {
            string key = aliases.TryGetValue($"--{option.Key}", out string? canonicalName)
                ? canonicalName
                : option.Key;
            provider.Set(key, option.Value);
        }

        if (provider.TryGet(nameof(PayloadFile), out string? payloadPath) && payloadPath == "-")
        {
            provider.Set(nameof(PayloadFile), null);
        }

        this.ConfigurationProvider = provider;
        this.ApplyOptions(provider);
    }

    /// <summary>
    /// Processes a signed statement before the shared signer writes the final output.
    /// </summary>
    /// <param name="statement">The original signed statement.</param>
    /// <param name="cancellationToken">Token to cancel signature processing.</param>
    /// <returns>The final signed statement to write.</returns>
    protected virtual Task<ReadOnlyMemory<byte>> ProcessSignatureAsync(
        ReadOnlyMemory<byte> statement,
        CancellationToken cancellationToken)
    {
        return Task.FromResult(statement);
    }

    /// <summary>
    /// Generates a cose signed document for the given certificate and payload
    /// </summary>
    /// <returns>An exit code indicating success or failure.</returns>
    /// <exception cref="FileNotFoundException">The specified payload file or certificate file could not be found.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The output path could not be determined.
    /// If neither SignatureFile nor PipeOutput are set, CoseSignTool attempts to create a default output file based on PayloadFile.</exception>
    /// <exception cref="ArgumentNullException">No certificate filepath or thumbprint was given.</exception>
    public override ExitCode Run()
    {
        return Run(CancellationToken.None);
    }

    /// <summary>
    /// Runs signing using the plugin command's exit-code contract.
    /// </summary>
    /// <param name="cancellationToken">Token to cancel signing and signature processing.</param>
    /// <returns>The equivalent plugin exit code.</returns>
    protected PluginExitCode RunAsPlugin(CancellationToken cancellationToken)
    {
        return this.Run(cancellationToken) switch
        {
            ExitCode.Success => PluginExitCode.Success,
            ExitCode.HelpRequested => PluginExitCode.HelpRequested,
            ExitCode.UnknownArgument => PluginExitCode.UnknownArgument,
            ExitCode.MissingRequiredOption => PluginExitCode.MissingRequiredOption,
            ExitCode.MissingArgumentValue => PluginExitCode.MissingArgumentValue,
            ExitCode.InvalidArgumentValue => PluginExitCode.InvalidArgumentValue,
            ExitCode.UserSpecifiedFileNotFound => PluginExitCode.UserSpecifiedFileNotFound,
            ExitCode.CertificateLoadFailure or ExitCode.StoreCertificateNotFound => PluginExitCode.CertificateLoadFailure,
            ExitCode.PayloadReadError or ExitCode.EmptySourceFile or ExitCode.FileUnreadable or ExitCode.FileLocked
                => PluginExitCode.PayloadReadError,
            _ => PluginExitCode.UnknownError,
        };
    }

    /// <summary>
    /// Signs the configured payload, processes the signature, and writes the final output.
    /// </summary>
    /// <param name="cancellationToken">Token to cancel signing and signature processing.</param>
    /// <returns>The signing operation's exit code.</returns>
    public ExitCode Run(CancellationToken cancellationToken)
    {
        // Get the payload as a Stream, either piped in or from file.
        ExitCode exitCode = TryGetStreamFromPipeOrFile(PayloadFile, nameof(PayloadFile), out Stream? payloadStream);
        if (exitCode != ExitCode.Success || payloadStream is null)
        {
            return exitCode;
        }

        // Get the signing key provider (either from certificate provider plugin or local certificate).
        ICoseSigningKeyProvider signingKeyProvider;
        try
        {
            signingKeyProvider = LoadSigningKeyProvider();
        }
        catch (Exception ex) when (ex is CoseSign1CertificateException or FileNotFoundException or CryptographicException or ArgumentException or InvalidOperationException)
        {
            exitCode = ex is CoseSign1CertificateException ? ExitCode.StoreCertificateNotFound : ExitCode.CertificateLoadFailure;
            return Fail(exitCode, ex);
        }

        // Make sure we know where to write the signature to.
        if (SignatureFile is null && !PipeOutput)
        {
            if (PayloadFile is null)
            {
                return Fail(
                    ExitCode.MissingRequiredOption, null,
                    "CoseSignTool could not determine a path to write the signature file to.");
            }

            SignatureFile = new FileInfo($"{PayloadFile.FullName}.cose");
        }

        try
        {
            // Use shared header processing logic
            ICoseHeaderExtender? headerExtender = CoseHeaderHelper.CreateHeaderExtender(
                IntHeaders,
                StringHeaders,
                CoseHeaderHelper.ParseCborHeaders(CborProtectedHeaders),
                CoseHeaderHelper.ParseCborHeaders(CborUnProtectedHeaders));

            // If CWT claims customization is requested, create a CWT extender
            // Note: CertificateCoseSigningKeyProvider now automatically adds default CWT claims for SCITT compliance
            // We only need to create a customizer if the user wants to override defaults
            if (CwtIssuer != null || CwtSubject != null || CwtAudience != null || (CwtClaims != null && CwtClaims.Count > 0))
            {
                // Create a CWT claims extender with user-specified values
                // This will merge with and override the automatic defaults from CertificateCoseSigningKeyProvider
                CWTClaimsHeaderExtender cwtCustomizer = new();

                // Override issuer if specified
                if (CwtIssuer != null)
                {
                    cwtCustomizer.SetIssuer(CwtIssuer);
                }

                // Override subject if specified
                if (CwtSubject != null)
                {
                    cwtCustomizer.SetSubject(CwtSubject);
                }

                // Add audience if specified
                if (CwtAudience != null)
                {
                    cwtCustomizer.SetAudience(CwtAudience);
                }

                // Apply any custom CWT claims specified via CwtClaims
                if (CwtClaims != null && CwtClaims.Count > 0)
                {
                    ApplyCwtClaims(cwtCustomizer, CwtClaims);
                }

                // Chain the CWT customizer with any existing header extender
                if (headerExtender != null)
                {
                    headerExtender = new CoseSign1.Headers.ChainedCoseHeaderExtender(new[] { cwtCustomizer, headerExtender });
                }
                else
                {
                    headerExtender = cwtCustomizer;
                }
            }

            // Create a cancellation token with timeout (default 30 seconds from MaxWaitTime)
            using CancellationTokenSource timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(MaxWaitTime));
            using CancellationTokenSource linkedCts =
                CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

            // Generate the COSE signature asynchronously with cancellation support.
            ReadOnlyMemory<byte> signedBytes = CreateSignatureAsync(
                payloadStream, signingKeyProvider, headerExtender, linkedCts.Token)
                .ConfigureAwait(false).GetAwaiter().GetResult();

            signedBytes = ProcessSignatureAsync(signedBytes, cancellationToken)
                .ConfigureAwait(false).GetAwaiter().GetResult();

            cancellationToken.ThrowIfCancellationRequested();

            // Write the signature to stream or file.
            if (PipeOutput)
            {
                WriteToStdOut(signedBytes);
            }
            else
            {
                // SignatureFile?.WriteAllBytesResilient(signedBytes.ToArray());
                File.WriteAllBytes(SignatureFile!.FullName, signedBytes.ToArray());
            }

            return ExitCode.Success;
        }
        catch (ArgumentException ex)
        {
            return Fail(ExitCode.PayloadReadError, ex);
        }
        catch (InvalidOperationException ex)
        {
            return Fail(ExitCode.UnknownError, ex);
        }
        catch (CoseSigningException ex)
        {
            return Fail(ExitCode.InvalidArgumentValue, ex);
        }
        catch (Exception ex) when (ex is CryptographicException or CoseSign1CertificateException)
        {
            // The certificate was not valid for COSE signing.
            return Fail(ExitCode.CertificateLoadFailure, ex);
        }
        finally
        {
            payloadStream.HardDispose();
        }
    }

    /// <summary>
    /// Creates a signature using the shared signing options and header processing.
    /// </summary>
    /// <param name="payload">The payload stream.</param>
    /// <param name="signingKeyProvider">The selected signing key provider.</param>
    /// <param name="headerExtender">The configured COSE and CWT headers.</param>
    /// <param name="cancellationToken">Token to cancel signing.</param>
    /// <returns>The signed COSE statement.</returns>
    protected virtual Task<ReadOnlyMemory<byte>> CreateSignatureAsync(
        Stream payload,
        ICoseSigningKeyProvider signingKeyProvider,
        ICoseHeaderExtender? headerExtender,
        CancellationToken cancellationToken)
    {
        CoseSign1MessageFactory messageFactory = new();
        CoseSign1MessageSigningOptions signingOptions = new()
        {
            HashAlgorithm = this.HashAlgorithm,
            RsaSignaturePadding = this.RsaSignaturePadding,
        };
        return messageFactory.CreateCoseSign1MessageBytesAsync(
            payload,
            signingKeyProvider,
            this.EmbedPayload,
            this.ContentType ?? CoseSign1MessageFactory.DEFAULT_CONTENT_TYPE,
            headerExtender,
            cancellationToken,
            signingOptions);
    }

    /// <inheritdoc/>
    protected internal override void ApplyOptions(CommandLineConfigurationProvider provider)
    {
        EmbedPayload = GetOptionBool(provider, nameof(EmbedPayload));
        PipeOutput = GetOptionBool(provider, nameof (PipeOutput));
        Thumbprint = GetOptionString(provider, nameof(Thumbprint));
        PfxCertificate = GetOptionString(provider, nameof(PfxCertificate));
        PemCertificate = GetOptionString(provider, nameof(PemCertificate));
        PemKey = GetOptionString(provider, nameof(PemKey));

        // Password handling: direct from command line (for PFX backward compat)
        // or via environment variable / interactive prompt (preferred for PEM)
        Password = GetOptionString(provider, nameof(Password));
        PasswordEnvVar = GetOptionString(provider, nameof(PasswordEnvVar));
        PasswordPrompt = GetOptionBool(provider, nameof(PasswordPrompt));

        ContentType = GetOptionString(provider, nameof(ContentType), CoseSign1MessageFactory.DEFAULT_CONTENT_TYPE);
        HashAlgorithm = ParseHashAlgorithm(GetOptionString(provider, nameof(HashAlgorithm), HashAlgorithmName.SHA256.Name));
        RsaSignaturePadding = ParseRsaSignaturePadding(GetOptionString(provider, nameof(RsaSignaturePadding), "PSS"));
        StoreName = GetOptionString(provider, nameof(StoreName), DefaultStoreName);
        string? sl = GetOptionString(provider, nameof(StoreLocation), DefaultStoreLocation);
        StoreLocation = sl is not null ? Enum.Parse<StoreLocation>(sl) : StoreLocation.CurrentUser;
        IntHeaders = GetOptionHeadersFromFile<int>(provider, nameof(IntHeaders), null);
        StringHeaders = GetOptionHeadersFromFile<string>(provider, nameof(StringHeaders), null, new HeaderStringConverter());
        CborProtectedHeaders = GetOptionString(provider, nameof(CborProtectedHeaders));
        CborUnProtectedHeaders = GetOptionString(provider, nameof(CborUnProtectedHeaders));

        if (IntHeaders == null)
        {
            IntHeaders = new();

            // IntProtectedHeaders
            GetOptionHeadersFromCommandLine(provider, "IntProtectedHeaders", true, HeaderValueConverter<int>, IntHeaders);

            // IntUnProtectedHeaders
            GetOptionHeadersFromCommandLine(provider, "IntUnProtectedHeaders", false, HeaderValueConverter<int>, IntHeaders);
        }

        if (StringHeaders == null)
        {
            StringHeaders = new();

            // StringProtectedHeaders
            GetOptionHeadersFromCommandLine(provider, "StringProtectedHeaders", true, HeaderValueConverter<string>, StringHeaders);

            // StringUnProtectedHeaders
            GetOptionHeadersFromCommandLine(provider, "StringUnProtectedHeaders", false, HeaderValueConverter<string>, StringHeaders);
        }

        // CWT Claims options
        CwtIssuer = GetOptionString(provider, nameof(CwtIssuer));
        CwtSubject = GetOptionString(provider, nameof(CwtSubject));
        CwtAudience = GetOptionString(provider, nameof(CwtAudience));

        // Custom CWT claims (can be specified multiple times)
        if (provider.TryGet(nameof(CwtClaims), out string? cwtClaimsValue) && !string.IsNullOrWhiteSpace(cwtClaimsValue))
        {
            CwtClaims = new List<string> { cwtClaimsValue };
            // Check for additional CWT claims with indexed keys (CwtClaims:0, CwtClaims:1, etc.)
            int index = 1;
            while (provider.TryGet($"{nameof(CwtClaims)}:{index}", out string? additionalClaim) && !string.IsNullOrWhiteSpace(additionalClaim))
            {
                CwtClaims.Add(additionalClaim);
                index++;
            }
        }

        // Enable SCITT compliance by default
        bool scittComplianceSet = provider.TryGet(nameof(EnableScittCompliance), out string? scittValue);
        EnableScittCompliance = !scittComplianceSet || (bool.TryParse(scittValue, out bool scittResult) && scittResult);

        // Certificate provider plugin
        CertProvider = GetOptionString(provider, nameof(CertProvider));

        base.ApplyOptions(provider);
    }

    private static HashAlgorithmName ParseHashAlgorithm(string? hashAlgorithm)
    {
        return hashAlgorithm?.ToUpperInvariant() switch
        {
            "SHA256" => HashAlgorithmName.SHA256,
            "SHA384" => HashAlgorithmName.SHA384,
            "SHA512" => HashAlgorithmName.SHA512,
            _ => throw new InvalidOperationException(
                $"Unsupported hash algorithm '{hashAlgorithm}'. Supported values are SHA256, SHA384, and SHA512.")
        };
    }

    private static RSASignaturePadding ParseRsaSignaturePadding(string? rsaSignaturePadding)
    {
        string normalizedPadding = rsaSignaturePadding?.Replace("-", string.Empty).ToUpperInvariant() ?? string.Empty;
        return normalizedPadding switch
        {
            "PSS" or "PS" => RSASignaturePadding.Pss,
            "PKCS1" or "PKCS1V15" or "RS" => RSASignaturePadding.Pkcs1,
            _ => throw new InvalidOperationException(
                $"Unsupported RSA signature padding '{rsaSignaturePadding}'. Supported values are PSS and PKCS1.")
        };
    }

    /// <summary>
    /// Resolves the password for encrypted PEM private keys from environment variable or interactive prompt.
    /// This is only used for PEM files - PFX password is provided directly via --pw option.
    /// </summary>
    /// <returns>The resolved password, or null if not needed.</returns>
    private string? ResolvePemPassword()
    {
        // For security, do not accept plaintext passwords from the command line for PEM keys.
        // The --pw option is retained for PFX backward compatibility only.
        if (!string.IsNullOrEmpty(Password))
        {
            Console.Error.WriteLine("Error: --pw/--Password is only supported for PFX files. For encrypted PEM private keys, use --pwenv/--PasswordEnvVar or --pwprompt/--PasswordPrompt.");
            return null;
        }

        // For PEM files, check environment variable
        string envVarName = PasswordEnvVar ?? DefaultPasswordEnvVar;

        // Try to get password from environment variable
        string? envPassword = Environment.GetEnvironmentVariable(envVarName);
        if (!string.IsNullOrEmpty(envPassword))
        {
            return envPassword;
        }

        // If PasswordEnvVar was explicitly set but the variable is empty/missing, that's an error
        if (PasswordEnvVar != null)
        {
            Console.Error.WriteLine($"Warning: Environment variable '{PasswordEnvVar}' is not set or empty.");
        }

        // If interactive prompt is requested, prompt for password
        if (PasswordPrompt)
        {
            return PromptForPassword();
        }

        // No password provided
        return null;
    }

    /// <summary>
    /// Prompts the user to enter a password interactively with masked input.
    /// </summary>
    /// <returns>The entered password.</returns>
    private static string? PromptForPassword()
    {
        // Check if we're in an interactive terminal
        if (!Environment.UserInteractive || Console.IsInputRedirected)
        {
            Console.Error.WriteLine("Error: Cannot prompt for password in non-interactive mode. Use --pwenv to specify an environment variable.");
            return null;
        }

        Console.Error.Write("Enter password: ");

        StringBuilder password = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo key = Console.ReadKey(intercept: true);

            if (key.Key == ConsoleKey.Enter)
            {
                Console.Error.WriteLine();
                break;
            }
            else if (key.Key == ConsoleKey.Backspace)
            {
                if (password.Length > 0)
                {
                    password.Length--;
                    Console.Error.Write("\b \b");
                }
            }
            else if (!char.IsControl(key.KeyChar))
            {
                password.Append(key.KeyChar);
                Console.Error.Write("*");
            }
        }

        return password.Length > 0 ? password.ToString() : null;
    }

    /// <summary>
    /// Parses and applies custom CWT claims from a list of label:value strings to the CWTClaimsHeaderExtender.
    /// Supports both integer labels and RFC 8392 claim names.
    /// </summary>
    /// <param name="extender">The CWTClaimsHeaderExtender to apply claims to.</param>
    /// <param name="claimStrings">A list of "label:value" strings.</param>
    /// <exception cref="ArgumentException">Thrown when a claim string is invalid.</exception>
    private static void ApplyCwtClaims(CoseSign1.Headers.CWTClaimsHeaderExtender extender, List<string> claimStrings)
    {
        foreach (string claimString in claimStrings)
        {
            // Split by colon separator
            string[] parts = claimString.Split(':', 2);
            if (parts.Length != 2)
            {
                throw new ArgumentException($"Invalid CWT claim format: '{claimString}'. Expected format: 'label:value'");
            }

            string label = parts[0].Trim();
            string value = parts[1]; // Don't trim value - it might be intentional

            // Try to parse label as integer first
            if (int.TryParse(label, out int labelInt))
            {
                // Try to parse value as different types
                if (int.TryParse(value, out int valueInt))
                {
                    // Integer value
                    extender.SetCustomClaim(labelInt, valueInt);
                }
                else if (long.TryParse(value, out long valueLong))
                {
                    // Long value (for timestamps)
                    extender.SetCustomClaim(labelInt, valueLong);
                }
                else
                {
                    // String value
                    extender.SetCustomClaim(labelInt, value);
                }
            }
            else
            {
                // Label is a name, try to map to known claims
                switch (label.ToLowerInvariant())
                {
                    case "iss":
                    case "issuer":
                        extender.SetIssuer(value);
                        break;
                    case "sub":
                    case "subject":
                        extender.SetSubject(value);
                        break;
                    case "aud":
                    case "audience":
                        extender.SetAudience(value);
                        break;
                    case "exp":
                    case "expirationtime":
                        // Try parsing as DateTimeOffset first, then fall back to Unix timestamp
                        if (DateTimeOffset.TryParse(value, out DateTimeOffset expDate))
                        {
                            extender.SetExpirationTime(expDate);
                        }
                        else if (long.TryParse(value, out long exp))
                        {
                            extender.SetExpirationTime(exp);
                        }
                        else
                        {
                            throw new ArgumentException($"Invalid expiration time value: '{value}'. Expected a date/time string (e.g., '2024-12-31T23:59:59Z') or Unix timestamp (long integer).");
                        }
                        break;
                    case "nbf":
                    case "notbefore":
                        // Try parsing as DateTimeOffset first, then fall back to Unix timestamp
                        if (DateTimeOffset.TryParse(value, out DateTimeOffset nbfDate))
                        {
                            extender.SetNotBefore(nbfDate);
                        }
                        else if (long.TryParse(value, out long nbf))
                        {
                            extender.SetNotBefore(nbf);
                        }
                        else
                        {
                            throw new ArgumentException($"Invalid not-before value: '{value}'. Expected a date/time string (e.g., '2024-12-31T23:59:59Z') or Unix timestamp (long integer).");
                        }
                        break;
                    case "iat":
                    case "issuedAt":
                        // Try parsing as DateTimeOffset first, then fall back to Unix timestamp
                        if (DateTimeOffset.TryParse(value, out DateTimeOffset iatDate))
                        {
                            extender.SetIssuedAt(iatDate);
                        }
                        else if (long.TryParse(value, out long iat))
                        {
                            extender.SetIssuedAt(iat);
                        }
                        else
                        {
                            throw new ArgumentException($"Invalid issued-at value: '{value}'. Expected a date/time string (e.g., '2024-12-31T23:59:59Z') or Unix timestamp (long integer).");
                        }
                        break;
                    case "cti":
                    case "cwtid":
                        // Convert string to UTF-8 bytes for CWT ID
                        byte[] cwtIdBytes = System.Text.Encoding.UTF8.GetBytes(value);
                        extender.SetCWTID(cwtIdBytes);
                        break;
                    default:
                        throw new ArgumentException($"Unknown CWT claim name: '{label}'. Use an integer label or one of: iss, sub, aud, exp, nbf, iat, cti.");
                }
            }
        }
    }

    /// <summary>
    /// A helper method to convert the header value to the required type.
    /// </summary>
    /// <typeparam name="TypeV">The type of the header value.</typeparam>
    /// <param name="labelValue">A string array containing the header label and value.</param>
    /// <returns>The value converted to the correct type.</returns>
    /// <exception cref="ArgumentException">Throws if the conversion failed.</exception>
    private static TypeV HeaderValueConverter<TypeV>(string[]? labelValue = null)
    {
        if(labelValue == null || labelValue.Length < 2)
        {
            throw new ArgumentException("Invalid header. Header label and value must be provided.");
        }

        // Validate label
        if (string.IsNullOrEmpty(labelValue[0]))
        {
            throw new ArgumentException("Header label cannot be null");
        }

        // Validate value
        switch (typeof(TypeV))
        {
            case var x when x == typeof(int):
                if (!int.TryParse(labelValue[1], out int value))
                {
                    throw new ArgumentException($"Invalid header int32 value {labelValue[1]}");
                }

                return (TypeV)Convert.ChangeType(value, typeof(TypeV));
            case var x when x == typeof(string):
                if(string.IsNullOrEmpty(labelValue[1]))
                {
                    throw new ArgumentException($"Invalid header string value {labelValue[1]}");
                }

                return (TypeV)Convert.ChangeType(labelValue[1], typeof(TypeV));
            default:
                throw new ArgumentException($"Header value of type {typeof(TypeV)} is not supported.");
        }
    }

    /// <summary>
    /// Tries to load the certificate to sign with.
    /// </summary>
    /// <returns>The certificate if found and optional additional root certificates from PFX.</returns>
    /// <exception cref="ArgumentOutOfRangeException">User passed in a thumbprint instead of a file path on a non-Windows OS.</exception>
    /// <exception cref="ArgumentNullException">No certificate filepath or thumbprint was given.</exception>
    /// <exception cref="CryptographicException">The certificate was found but could not be loaded
    /// -- OR --
    /// The certificate required a password and the user did not supply one, or the user-supplied password was wrong.</exception>
    internal (X509Certificate2 certificate, List<X509Certificate2>? additionalRoots) LoadCert()
    {
        X509Certificate2 cert;
        List<X509Certificate2>? additionalRoots = null;

        if (PemCertificate is not null)
        {
            // Load from PEM files (common on Linux/Unix systems)
            (cert, additionalRoots) = LoadCertFromPem();
        }
        else if (PfxCertificate is not null)
        {
            // Load the PFX certificate. This will throw a CryptographicException if the password is wrong or missing.
            ThrowIfMissing(PfxCertificate, "Could not find the certificate file");

            // Load the PFX as a certificate store to extract all certificates
            X509Certificate2Collection pfxCertificates = X509CertificateLoader.LoadPkcs12CollectionFromFile(PfxCertificate, Password, X509KeyStorageFlags.Exportable);

            // Build the certificate chain in leaf-first order
            List<X509Certificate2> chainedCertificates = BuildCertificateChain(pfxCertificates, Thumbprint);

            if (chainedCertificates.Count == 0)
            {
                throw new CoseSign1CertificateException(string.IsNullOrEmpty(Thumbprint)
                    ? "No valid certificate chain found in PFX file"
                    : $"No certificate with private key and thumbprint '{Thumbprint}' found in PFX file");
            }

            // The first certificate in the chain is the signing certificate (leaf)
            cert = chainedCertificates[0];

            // The remaining certificates are the chain (intermediate and root)
            additionalRoots = chainedCertificates.Skip(1).ToList();
        }
        else
        {
            // Load certificate from thumbprint.
            cert = Thumbprint is not null ? CoseHandler.LookupCertificate(Thumbprint, StoreName!, StoreLocation) :
                throw new ArgumentNullException("You must specify a certificate file (--pfx or --pem) or thumbprint to sign with.");
        }

        return (cert, additionalRoots);
    }

    /// <summary>
    /// Loads a certificate and private key from PEM files.
    /// </summary>
    /// <returns>The certificate with private key and optional additional root certificates.</returns>
    /// <exception cref="FileNotFoundException">The PEM certificate or key file was not found.</exception>
    /// <exception cref="CryptographicException">The PEM files could not be parsed or the key is encrypted and no password was provided.</exception>
    /// <exception cref="ArgumentException">The private key file was not specified.</exception>
    private (X509Certificate2 certificate, List<X509Certificate2>? additionalRoots) LoadCertFromPem()
    {
        ThrowIfMissing(PemCertificate!, "Could not find the PEM certificate file");

        // Read the PEM certificate file
        string certPem = File.ReadAllText(PemCertificate!);

        // Parse all certificates from the PEM file (may contain a chain)
        List<X509Certificate2> certificates = ParsePemCertificates(certPem);

        if (certificates.Count == 0)
        {
            throw new CryptographicException($"No valid certificates found in PEM file: {PemCertificate}");
        }

        // The first certificate is typically the leaf/signing certificate
        X509Certificate2 leafCert = certificates[0];

        // If a separate key file is provided, load and combine with the certificate
        if (PemKey is not null)
        {
            ThrowIfMissing(PemKey, "Could not find the PEM private key file");
            string keyPem = File.ReadAllText(PemKey);
            leafCert = LoadCertificateWithPrivateKey(leafCert, keyPem);
        }
        else if (!leafCert.HasPrivateKey)
        {
            // Try to find the private key in the same PEM file as the certificate
            leafCert = LoadCertificateWithPrivateKey(leafCert, certPem);
        }

        if (!leafCert.HasPrivateKey)
        {
            throw new CryptographicException(
                "The certificate does not have a private key. " +
                "Specify the private key file using --key or include it in the PEM certificate file.");
        }

        // Additional certificates in the PEM file are treated as the certificate chain
        List<X509Certificate2>? additionalRoots = certificates.Count > 1
            ? certificates.Skip(1).ToList()
            : null;

        return (leafCert, additionalRoots);
    }

    /// <summary>
    /// Parses all X.509 certificates from a PEM-encoded string.
    /// </summary>
    /// <param name="pem">The PEM-encoded string containing one or more certificates.</param>
    /// <returns>A list of X509Certificate2 objects.</returns>
    private static List<X509Certificate2> ParsePemCertificates(string pem)
    {
        List<X509Certificate2> certificates = [];

        // Match all certificate blocks in the PEM
        const string certHeader = "-----BEGIN CERTIFICATE-----";
        const string certFooter = "-----END CERTIFICATE-----";

        int startIndex = 0;
        while ((startIndex = pem.IndexOf(certHeader, startIndex, StringComparison.Ordinal)) >= 0)
        {
            int endIndex = pem.IndexOf(certFooter, startIndex, StringComparison.Ordinal);
            if (endIndex < 0)
            {
                break;
            }

            endIndex += certFooter.Length;
            string certBlock = pem.Substring(startIndex, endIndex - startIndex);

            try
            {
                X509Certificate2 cert = X509Certificate2.CreateFromPem(certBlock);
                certificates.Add(cert);
            }
            catch (CryptographicException)
            {
                // Skip invalid certificate blocks
            }

            startIndex = endIndex;
        }

        return certificates;
    }

    /// <summary>
    /// Loads a certificate with its private key from a PEM-encoded key string.
    /// Supports RSA, ECDSA, and encrypted private keys.
    /// </summary>
    /// <param name="certificate">The certificate without private key.</param>
    /// <param name="keyPem">The PEM-encoded private key string.</param>
    /// <returns>A new X509Certificate2 instance with the private key attached.</returns>
    private X509Certificate2 LoadCertificateWithPrivateKey(X509Certificate2 certificate, string keyPem)
    {
        // If the PEM content doesn't contain a private key, return the certificate as-is
        if (!keyPem.Contains("PRIVATE KEY"))
        {
            return certificate;
        }

        // Determine the key algorithm from the certificate's public key
        // rather than guessing from PEM headers via trial-and-error.
        string keyAlgorithm = certificate.PublicKey.Oid.Value ?? string.Empty;
        bool isEncrypted = keyPem.Contains("-----BEGIN ENCRYPTED PRIVATE KEY-----");

        // RSA OID: 1.2.840.113549.1.1.1
        if (keyAlgorithm == "1.2.840.113549.1.1.1")
        {
            using RSA rsa = RSA.Create();
            ImportPemKey(rsa, keyPem, isEncrypted);
            return certificate.CopyWithPrivateKey(rsa);
        }

        // EC OID: 1.2.840.10045.2.1
        if (keyAlgorithm == "1.2.840.10045.2.1")
        {
            using ECDsa ecdsa = ECDsa.Create();
            ImportPemKey(ecdsa, keyPem, isEncrypted);
            return certificate.CopyWithPrivateKey(ecdsa);
        }

        throw new CryptographicException(
            $"Unsupported certificate key algorithm: {certificate.PublicKey.Oid.FriendlyName ?? keyAlgorithm}. " +
            "Supported algorithms: RSA and ECDSA keys in PEM format (PKCS#1, PKCS#8, or encrypted PKCS#8).");
    }

    /// <summary>
    /// Imports a PEM-encoded private key into the given asymmetric algorithm instance,
    /// handling both encrypted and unencrypted PEM formats.
    /// </summary>
    /// <param name="algorithm">The asymmetric algorithm instance to import the key into.</param>
    /// <param name="keyPem">The PEM-encoded private key string.</param>
    /// <param name="isEncrypted">Whether the PEM key is encrypted.</param>
    private void ImportPemKey(AsymmetricAlgorithm algorithm, string keyPem, bool isEncrypted)
    {
        if (isEncrypted)
        {
            string? pemPassword = ResolvePemPassword();
            if (string.IsNullOrEmpty(pemPassword))
            {
                throw new CryptographicException(
                    "The private key is encrypted. Please provide a password using --pwenv or --pwprompt.");
            }
            algorithm.ImportFromEncryptedPem(keyPem, pemPassword);
        }
        else
        {
            algorithm.ImportFromPem(keyPem);
        }
    }

    /// <summary>
    /// Loads a signing key provider, either from a certificate provider plugin or from local certificates.
    /// </summary>
    /// <returns>An ICoseSigningKeyProvider instance ready for signing operations.</returns>
    /// <exception cref="ArgumentException">Thrown when certificate provider is specified but not found, or when configuration is invalid.</exception>
    /// <exception cref="InvalidOperationException">Thrown when certificate provider fails to create a provider.</exception>
    /// <exception cref="FileNotFoundException">Thrown when a specified certificate file is not found.</exception>
    /// <exception cref="CryptographicException">Thrown when certificate loading or validation fails.</exception>
    /// <exception cref="CoseSign1CertificateException">Thrown when certificate store lookup fails.</exception>
    internal ICoseSigningKeyProvider LoadSigningKeyProvider()
    {
        ICoseSigningKeyProvider provider = !string.IsNullOrWhiteSpace(CertProvider)
            ? LoadSigningKeyProviderFromPlugin()
            : LoadDefaultSigningKeyProvider();
        if (provider is ISupportsScittCompliance scittProvider)
        {
            scittProvider.EnableScittCompliance = EnableScittCompliance;
        }

        return provider;
    }

    /// <summary>
    /// Loads a signing key provider from a certificate provider plugin.
    /// </summary>
    /// <returns>An ICoseSigningKeyProvider instance from the plugin.</returns>
    /// <exception cref="ArgumentException">Thrown when certificate provider is not found or cannot create provider.</exception>
    /// <exception cref="InvalidOperationException">Thrown when certificate provider fails during creation.</exception>
    private ICoseSigningKeyProvider LoadSigningKeyProviderFromPlugin()
    {
        if (PluginManager == null)
        {
            PluginManager = new CertificateProviderPluginManager();
            PluginManager.DiscoverAndLoadPlugins(Path.Combine(AppContext.BaseDirectory, "plugins"));
        }

        ICertificateProviderPlugin? plugin = PluginManager.GetProvider(CertProvider!);
        if (plugin == null)
        {
            string availableProviders = PluginManager.Providers.Count > 0
                ? string.Join(", ", PluginManager.Providers.Keys)
                : "none";
            throw new ArgumentException(
                $"Certificate provider '{CertProvider}' not found. Available providers: {availableProviders}");
        }

        // Convert the CommandLineConfigurationProvider to IConfiguration (explicit cast)
        // CommandLineConfigurationProvider implements IConfigurationProvider, not IConfiguration
        // We need to access it as IConfiguration through the ConfigurationRoot
        if (ConfigurationProvider == null)
        {
            throw new InvalidOperationException("Configuration provider is not available.");
        }

        // Create an IConfiguration from the provider
        using ConfigurationRoot configRoot = new ConfigurationRoot(new List<IConfigurationProvider> { ConfigurationProvider });
        IConfiguration configuration = configRoot;

        // Check if the plugin can create a provider with the given configuration
        if (!plugin.CanCreateProvider(configuration))
        {
            throw new ArgumentException(
                $"Certificate provider '{CertProvider}' cannot create a provider with the given configuration. " +
                $"Required parameters may be missing. Use 'CoseSignTool help {CertProvider}' for usage information.");
        }

        // Create and return the provider
        // Note: We could pass a logger here if we had one available
        ICoseSigningKeyProvider provider = plugin.CreateProvider(configuration, logger: null);

        return provider;
    }

    /// <summary>
    /// Loads the default signing key provider from a local certificate unless a derived command overrides it.
    /// </summary>
    /// <returns>An ICoseSigningKeyProvider instance using local certificates.</returns>
    protected virtual ICoseSigningKeyProvider LoadDefaultSigningKeyProvider()
    {
        (X509Certificate2 cert, List<X509Certificate2>? additionalRoots) = LoadCert();
        return new CoseSign1.Certificates.Local.X509Certificate2CoseSigningKeyProvider(
            certificateChainBuilder: null,
            signingCertificate: cert,
            rootCertificates: additionalRoots,
            enableScittCompliance: EnableScittCompliance);
    }

    /// <summary>
    /// Builds a certificate chain from a collection of certificates, ordering them from leaf to root.
    /// </summary>
    /// <param name="certificates">The collection of certificates to build the chain from.</param>
    /// <param name="targetThumbprint">Optional thumbprint to specify which certificate should be the leaf.</param>
    /// <returns>A list of certificates ordered from leaf to root.</returns>
    private static List<X509Certificate2> BuildCertificateChain(X509Certificate2Collection certificates, string? targetThumbprint = null)
    {
        List<X509Certificate2> certList = certificates.Cast<X509Certificate2>().ToList();
        List<X509Certificate2> result = new List<X509Certificate2>();

        // If a specific thumbprint is provided, start with that certificate
        X509Certificate2? leafCert = null;
        if (!string.IsNullOrEmpty(targetThumbprint))
        {
            leafCert = certList.FirstOrDefault(c => c.Thumbprint.Equals(targetThumbprint, StringComparison.OrdinalIgnoreCase));
            if (leafCert == null)
            {
                return result; // Return empty list if thumbprint not found
            }
        }
        else
        {
            // Find the leaf certificate (one that is not an issuer of any other certificate)
            // Priority: 1) Has private key and is not an issuer, 2) Has private key, 3) Is not an issuer
            leafCert = certList
                .Where(c => c.HasPrivateKey && !IsIssuerOfAnyCertificate(c, certList))
                .FirstOrDefault() ??
                certList
                .Where(c => c.HasPrivateKey)
                .FirstOrDefault() ??
                certList
                .Where(c => !IsIssuerOfAnyCertificate(c, certList))
                .FirstOrDefault();
        }

        if (leafCert == null)
        {
            return result; // No suitable leaf certificate found
        }

        // Build the chain starting from the leaf
        X509Certificate2? current = leafCert;
        HashSet<string> usedCerts = new HashSet<string>();

        while (current != null && !usedCerts.Contains(current.Thumbprint))
        {
            result.Add(current);
            usedCerts.Add(current.Thumbprint);

            // Find the issuer of the current certificate
            current = FindIssuer(current, certList.Where(c => !usedCerts.Contains(c.Thumbprint)));
        }

        return result;
    }

    /// <summary>
    /// Checks if a certificate is the issuer of any certificate in the collection.
    /// </summary>
    /// <param name="potentialIssuer">The certificate to check as a potential issuer.</param>
    /// <param name="certificates">The collection of certificates to check against.</param>
    /// <returns>True if the certificate is an issuer of any certificate in the collection.</returns>
    private static bool IsIssuerOfAnyCertificate(X509Certificate2 potentialIssuer, List<X509Certificate2> certificates)
    {
        return certificates.Any(cert => cert != potentialIssuer && IsIssuer(potentialIssuer, cert));
    }

    /// <summary>
    /// Finds the issuer certificate for a given certificate.
    /// </summary>
    /// <param name="certificate">The certificate to find the issuer for.</param>
    /// <param name="candidates">The collection of potential issuer certificates.</param>
    /// <returns>The issuer certificate if found, otherwise null.</returns>
    private static X509Certificate2? FindIssuer(X509Certificate2 certificate, IEnumerable<X509Certificate2> candidates)
    {
        return candidates.FirstOrDefault(issuer => IsIssuer(issuer, certificate));
    }

    /// <summary>
    /// Checks if one certificate is the issuer of another certificate by verifying the cryptographic signature.
    /// </summary>
    /// <param name="issuer">The potential issuer certificate.</param>
    /// <param name="subject">The subject certificate.</param>
    /// <returns>True if the issuer certificate issued the subject certificate.</returns>
    private static bool IsIssuer(X509Certificate2 issuer, X509Certificate2 subject)
    {
        // Quick check: if the issuer's subject name doesn't match the subject's issuer name, it's not the issuer
        if (!issuer.SubjectName.Name.Equals(subject.IssuerName.Name, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Handle self-signed certificates
        if (issuer.Equals(subject))
        {
            return issuer.SubjectName.Name.Equals(issuer.IssuerName.Name, StringComparison.OrdinalIgnoreCase);
        }

        // Verify the cryptographic signature
        try
        {
            // Use the built-in X.509 chain building to verify the relationship
            using X509Chain chain = new X509Chain();
            chain.ChainPolicy.ExtraStore.Add(issuer);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;

            // Build the chain and check if the issuer is in the chain
            if (chain.Build(subject))
            {
                // Check if the issuer certificate is in the chain elements
                foreach (X509ChainElement element in chain.ChainElements)
                {
                    if (element.Certificate.Thumbprint.Equals(issuer.Thumbprint, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
            }

            // Fallback: manual signature verification for edge cases
            return VerifySignatureManually(issuer, subject);
        }
        catch
        {
            // If chain building fails, try manual verification
            try
            {
                return VerifySignatureManually(issuer, subject);
            }
            catch
            {
                return false;
            }
        }
    }

    /// <summary>
    /// Manually verifies if an issuer certificate signed a subject certificate.
    /// </summary>
    /// <param name="issuer">The potential issuer certificate.</param>
    /// <param name="subject">The subject certificate.</param>
    /// <returns>True if the signature is valid.</returns>
    private static bool VerifySignatureManually(X509Certificate2 issuer, X509Certificate2 subject)
    {
        try
        {
            // Get the public key from the issuer
            PublicKey publicKey = issuer.PublicKey;
            if (publicKey == null)
            {
                return false;
            }

            // Get the signature algorithm and signature value from the subject certificate
            Oid signatureAlgorithm = subject.SignatureAlgorithm;
            if (signatureAlgorithm == null)
            {
                return false;
            }

            // Extract the To-Be-Signed (TBS) data from the subject certificate
            // This is the raw certificate data without the signature
            byte[] rawData = subject.RawData;
            if (rawData == null || rawData.Length == 0)
            {
                return false;
            }

            // Parse the certificate to extract TBS and signature
            (byte[] tbsData, byte[] signatureData) = ExtractTbsAndSignature(rawData);
            if (tbsData == null || signatureData == null)
            {
                return false;
            }

            // Verify the signature based on the algorithm
            return signatureAlgorithm.Value switch
            {
                "1.2.840.113549.1.1.11" => VerifyRsaSha256Signature(publicKey, tbsData, signatureData), // SHA256withRSA
                "1.2.840.113549.1.1.5" => VerifyRsaSha1Signature(publicKey, tbsData, signatureData),   // SHA1withRSA
                "1.2.840.10045.4.3.2" => VerifyEcdsaSha256Signature(publicKey, tbsData, signatureData), // SHA256withECDSA
                "1.2.840.10045.4.1" => VerifyEcdsaSha1Signature(publicKey, tbsData, signatureData),     // SHA1withECDSA
                _ => false // Unsupported algorithm
            };
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Extracts the To-Be-Signed (TBS) data and signature from a certificate's raw data.
    /// </summary>
    /// <param name="rawData">The raw certificate data.</param>
    /// <returns>A tuple containing the TBS data and signature data.</returns>
    private static (byte[]? tbsData, byte[]? signatureData) ExtractTbsAndSignature(byte[] rawData)
    {
        try
        {
            // Use AsnReader to parse the certificate structure
            System.Formats.Asn1.AsnReader reader = new System.Formats.Asn1.AsnReader(rawData, System.Formats.Asn1.AsnEncodingRules.DER);
            System.Formats.Asn1.AsnReader certSequence = reader.ReadSequence();

            // Read the TBS certificate (first element) by marking position and reading
            System.Formats.Asn1.AsnReader tbsReader = certSequence.ReadSequence();
            byte[] tbsData = tbsReader.ReadEncodedValue().ToArray();

            // Skip the signature algorithm identifier (second element)
            certSequence.ReadSequence();

            // Read the signature value (third element)
            byte[] signatureData = certSequence.ReadBitString(out _);

            return (tbsData, signatureData);
        }
        catch
        {
            return (null, null);
        }
    }

    /// <summary>
    /// Verifies an RSA-SHA256 signature.
    /// </summary>
    private static bool VerifyRsaSha256Signature(PublicKey publicKey, byte[] tbsData, byte[] signature)
    {
        try
        {
            using RSA? rsa = publicKey.GetRSAPublicKey();
            if (rsa == null)
            {
                return false;
            }

            return rsa.VerifyData(tbsData, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Verifies an RSA-SHA1 signature.
    /// </summary>
    private static bool VerifyRsaSha1Signature(PublicKey publicKey, byte[] tbsData, byte[] signature)
    {
        try
        {
            using RSA? rsa = publicKey.GetRSAPublicKey();
            if (rsa == null)
            {
                return false;
            }

            return rsa.VerifyData(tbsData, signature, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1); // CodeQL [SM02196] This is to support certificates or other singers which use SHA1 with RSA for validation only.
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Verifies an ECDSA-SHA256 signature.
    /// </summary>
    private static bool VerifyEcdsaSha256Signature(PublicKey publicKey, byte[] tbsData, byte[] signature)
    {
        try
        {
            using ECDsa? ecdsa = publicKey.GetECDsaPublicKey();
            if (ecdsa == null)
            {
                return false;
            }

            return ecdsa.VerifyData(tbsData, signature, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Verifies an ECDSA-SHA1 signature.
    /// </summary>
    private static bool VerifyEcdsaSha1Signature(PublicKey publicKey, byte[] tbsData, byte[] signature)
    {
        try
        {
            using ECDsa? ecdsa = publicKey.GetECDsaPublicKey();
            if (ecdsa == null)
            {
                return false;
            }

            return ecdsa.VerifyData(tbsData, signature, HashAlgorithmName.SHA1); // CodeQL [SM02196] This is to support certificates or other singers which use SHA1 with ECDSA for validation only.
        }
        catch
        {
            return false;
        }
    }

    /// <inheritdoc/>
    public static new string Usage => $"{BaseUsageString}{UsageString}";

    /// <summary>
    /// Command line usage specific to the SignInternal command.
    /// Each line should have no more than 120 characters to avoid wrapping. Break is here:                            *V*
    /// </summary>
    protected new const string UsageString = @"
Sign command: Signs the specified file or piped content with a detached or embedded COSE signature.
    A detached signature resides in a separate file and validates against the original content when provided.
    An embedded signature contains a copy of the original payload. Not supported for payload of >2gb in size.

Options:
    --PayloadFile, --payload, -p: Required, pipeable. The file or piped content to sign.

    --SignatureFile, --sig, -sf: Optional. The file path to write the Cose signature to.
        Default value is [payload file].cose.
        Required if neither PayloadFile or PipeOutput are set.

    A signing certificate from one of the following sources:

        --CertProvider, -cp: Use a certificate provider plugin such as Azure Artifact Signing or custom HSM providers.
            See Certificate Providers section below for available providers.

    --OR--

        --PfxCertificate, --pfx: A path to a private key certificate file (.pfx) to sign with. Common on Windows.

    --OR--

        --PemCertificate, --pem: A path to a PEM-encoded certificate file to sign with. Common on Linux/Unix.
            The certificate file may contain the full certificate chain (leaf first, then intermediates, then root).

        --PemKey, --key: The path to a PEM-encoded private key file. Required if the certificate file does not contain
            the private key. Supports RSA and ECDSA keys in PKCS#1, PKCS#8, or encrypted PKCS#8 format.

    --OR--

        --Thumbprint, --th: The SHA1 thumbprint of a certificate in the local certificate store to sign the file with.
            Use the optional StoreName and StoreLocation parameters to tell CoseSignTool where to find the matching
            certificate.

        --StoreName, --sn: Optional. The name of the local certificate store to find the signing certificate in.
            Default value is 'My'.

        --StoreLocation, --sl: Optional. The location of the local certificate store to find the signing certificate in.
            Default value is 'CurrentUser'.

    Password options:

        --Password, --pw: Optional. The password for opening a password-protected PFX file.
            Example: --pw MyP@ssword

        For PEM files with encrypted private keys, use secure password options instead:

        --PasswordEnvVar, --pwenv: The name of an environment variable containing the password.
            If not specified, defaults to checking COSESIGNTOOL_PASSWORD environment variable.
            Example: --pwenv MY_CERT_PASSWORD

        --PasswordPrompt, --pwprompt: If set, prompts interactively for the password with masked input.
            Cannot be used in non-interactive environments or when input is piped.

    --PipeOutput, --po: Optional. If set, outputs the detached or embedded COSE signature to Standard Out instead of
        writing to file.

    --EmbedPayload, --ep: Optional. If true, embeds a copy of the payload in the COSE signature file .Content property.
        Default behavior is 'detached signing', where the COSE signature file .Content property is empty, and to validate
        the signature, the payload must be provided separately. When set to true, the payload is embedded in the signature
        file. Embed-signed files are not readable by standard text editors, but can be read with the CoseSignTool 'Get'
        command.

Advanced Options:
    --ContentType, --cty: Optional. A MIME type to specify as Content Type in the COSE signature header. Default value is
        'application/cose'.

--HashAlgorithm, --hash-algorithm, --ha: Optional. The hash algorithm used to create the COSE signature.
    Supported values are SHA256, SHA384, and SHA512. Default value is SHA256.

--RsaSignaturePadding, --rsa-signature-padding, --rsa-padding, --rsp: Optional. The padding used for RSA signatures.
    Supported values are PSS and PKCS1. The PS and RS COSE algorithm prefixes are also accepted.
    Default value is PSS. This option is ignored for ECDSA keys.

Options to enable SCITT (Supply Chain Integrity, Transparency, and Trust) compliance:
        --EnableScittCompliance, --scitt: Optional. If true (default), automatically adds SCITT-compliant CWT claims
            (issuer and subject) to the signature. Set to false to disable automatic CWT claims addition.

        --CwtIssuer, --cwt-iss: Optional. The CWT issuer (iss) claim for SCITT compliance. If not specified and SCITT
            compliance is enabled, defaults to a DID:x509 identifier derived from the signing certificate chain.

        --CwtSubject, --cwt-sub: Optional. The CWT subject (sub) claim for SCITT compliance. If not specified and SCITT
            compliance is enabled, defaults to ""unknown.intent"".

        --CwtAudience, --cwt-aud: Optional. The CWT audience (aud) claim for SCITT compliance.

        --CwtClaims, --cwt: Optional. Custom CWT claims as label:value pairs. Can be specified multiple times.
            Labels can be integers (e.g., ""100:custom-value"") or RFC 8392 claim names (iss, sub, aud, exp, nbf, iat, cti).
            Timestamp claims (exp, nbf, iat) accept date/time strings (e.g., ""2024-12-31T23:59:59Z"") or Unix timestamps.
            Examples:
                --cwt ""cti:abc123"" --cwt ""100:custom-value"" --cwt ""exp:2024-12-31T23:59:59Z""
                --cwt ""iss:custom-issuer"" --cwt ""sub:custom-subject"" --cwt ""nbf:1735689600""

    Options to customize the headers in the signature:
        --IntHeaders, -ih: Optional. Path to a JSON file containing the header collection to be added to the cose message.
            The label is a string and the value is int32.
            Sample file: [{""label"":""created-at"",""value"":12345678,""protected"":true}]

        --StringHeaders, -sh: Optional. Path to a JSON file containing the header collection to be added to the cose message.
            Both the label and value are strings.
            Sample file: [{""label"":""message-type"",""value"":""cose"",""protected"":false}]

        --IntProtectedHeaders, -iph: A collection of name-value pairs with a string label and an int32 value.
            Sample input: --iph created-at=12345678,customer-count=10

        --StringProtectedHeaders, -sph: A collection of name-value pairs with a string label and value.
            Sample input: --sph message-type=cose,customer-name=contoso

        --IntUnProtectedHeaders, -iuh: A collection of name-value pairs with a string label and an int32 value.
            Sample input: --iuh created-at=12345678,customer-count=10

        --StringUnProtectedHeaders, -suh: A collection of name-value pairs with a string label and value.
            Sample input: --suh message-type=cose,customer-name=contoso

        --CborProtectedHeaders, --cbph: A collection of name-value pairs whose values are base64-encoded CBOR data items.
            Labels may be integers or strings. Sample input: --cbph 4242=RAECAwQ=

        --CborUnProtectedHeaders, --cbuh: A collection of unprotected name-value pairs whose values are base64-encoded
            CBOR data items. Labels may be integers or strings.

    Options to customize file and stream handling:
        --MaxWaitTime, --wait: The maximum number of seconds to wait for a payload or signature file to be available and
            non-empty before loading it.

        --FailFast, -ff: If set, limits the timeout on null and empty file checks to 100ms instead of 10 seconds.

        --UseAdvancedStreamHandling, --adv: If set, uses experimental techniques for verifying files before attempting to
            read them.
";

    /// <summary>
    /// Gets the certificate provider usage documentation from loaded plugins.
    /// </summary>
    /// <returns>A formatted string containing certificate provider information, or empty string if none available.</returns>
    protected static string GetCertificateProviderUsageString(CertificateProviderPluginManager manager)
    {
        if (manager.Providers.Count == 0)
        {
            return string.Empty;
        }

        StringBuilder sb = new StringBuilder();
        sb.AppendLine();
        sb.AppendLine("Certificate Providers:");
        sb.AppendLine("======================");
        sb.AppendLine();
        sb.AppendLine("Available certificate provider plugins:");

        foreach (var kvp in manager.Providers)
        {
            sb.AppendLine($"  {kvp.Key,-30} {kvp.Value.Description}");
        }

        sb.AppendLine();
        sb.AppendLine("To use a certificate provider, specify the --cert-provider option:");
        sb.AppendLine("  --cert-provider <provider-name>");
        sb.AppendLine("  -cp <provider-name>");
        sb.AppendLine();
        sb.AppendLine("For detailed information about a specific provider, use:");
        sb.AppendLine("  CoseSignTool help <provider-name>");
        sb.AppendLine();

        return sb.ToString();
    }
}