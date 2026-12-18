// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSignTool.AzureArtifactSigning.Plugin.Tests;

using System.Security.Cryptography;
using System.Security.Cryptography.Cose;
using System.Text.Json;
using Azure;
using Azure.ArtifactSigning.MST;
using Azure.Core;
using CoseSign1.Abstractions.Interfaces;
using CoseSign1.Transparent;
using CoseSign1.Headers;
using CoseSign1.Transparent.Extensions;
using CoseSignTool.Abstractions;
using CoseSignTool.AzureArtifactSigning.Plugin;
using Microsoft.Extensions.Configuration;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Moq;

/// <summary>
/// Tests for <see cref="AzureArtifactSigningSignMstRegisterCommand"/>.
/// </summary>
[TestClass]
public class AzureArtifactSigningSignMstRegisterCommandTests
{
    private const string AasEndpoint = "https://contoso.codesigning.azure.net/";
    private const string ProxyEndpoint = "https://api-canary.northcentralus.codesigning.azure.net/";
    private const string CachedAccessToken = "cached-token.with_base64~characters+/=";

    /// <summary>
    /// Verifies that the Artifact Signing command plugin owns the combined sign-and-register command.
    /// </summary>
    [TestMethod]
    public void Plugin_ExposesArtifactSigningSignMstRegisterCommand()
    {
        AzureArtifactSigningCommandPlugin plugin = new();

        CollectionAssert.AreEquivalent(
            new[] { "sign-mst", "aas_sign_mst_register" },
            plugin.Commands.Select(command => command.Name).ToArray());
        foreach (IPluginCommand command in plugin.Commands)
        {
            Assert.IsInstanceOfType<AzureArtifactSigningSignMstRegisterCommand>(command);
            StringAssert.Contains(command.Usage, $"CoseSignTool {command.Name} ");
        }
    }

    /// <summary>
    /// Verifies command discovery and option inspection do not construct an MST client.
    /// </summary>
    [TestMethod]
    public void ConstructorAndOptions_DoNotCreateTransparencyClient()
    {
        int clientCreationCount = 0;
        AzureArtifactSigningSignMstRegisterCommand command = new(
            (_, _) =>
            {
                clientCreationCount++;
                return new RecordingTransparencyClient(Array.Empty<byte>());
            });

        _ = command.Options;

        Assert.AreEqual(0, clientCreationCount);
    }

    /// <summary>
    /// Verifies the command exposes provider, signing, header, and registration options using plugin conventions.
    /// </summary>
    [TestMethod]
    public void Options_IncludeSigningAndProxyArguments()
    {
        AzureArtifactSigningSignMstRegisterCommand command = new();

        Assert.IsTrue(command.Options.ContainsKey("mst-instance-name"));
        Assert.IsTrue(command.Options.ContainsKey("proxy-endpoint"));
        Assert.IsTrue(command.Options.ContainsKey("aas-endpoint"));
        Assert.IsTrue(command.Options.ContainsKey("aas-account-name"));
        Assert.IsTrue(command.Options.ContainsKey("aas-cert-profile-name"));
        Assert.IsTrue(command.Options.ContainsKey("payload"));
        Assert.IsTrue(command.Options.ContainsKey("signature"));
        Assert.IsTrue(command.Options.ContainsKey("correlation-id"));
        Assert.IsTrue(command.Options.ContainsKey("aas-exclude-credentials"));
        Assert.IsTrue(command.Options.ContainsKey("aas-access-token"));
        Assert.IsTrue(command.Options.ContainsKey("ContentType"));
        Assert.IsTrue(command.Options.ContainsKey("cty"));
        Assert.IsTrue(command.Options.ContainsKey("hash-algorithm"));
        Assert.IsTrue(command.Options.ContainsKey("rsa-signature-padding"));
        Assert.IsTrue(command.Options.ContainsKey("cbor-protected-headers"));
        Assert.IsTrue(command.Options.ContainsKey("cbor-unprotected-headers"));
    }

    [DataTestMethod]
    [DataRow(false, false, "sign-mst")]
    [DataRow(false, true, "sign-mst")]
    [DataRow(true, false, "sign-mst")]
    [DataRow(true, true, "sign-mst")]
    [DataRow(false, false, "aas_sign_mst_register")]
    [DataRow(false, true, "aas_sign_mst_register")]
    [DataRow(true, false, "aas_sign_mst_register")]
    [DataRow(true, true, "aas_sign_mst_register")]
    public async Task ExecuteAsync_WithSigningOptions_SignsClaimsBeforeRegistration(bool aliases, bool embedPayload, string commandName)
    {
        using RSA rsa = RSA.Create(2048);
        Mock<ICoseSigningKeyProvider> key = new(MockBehavior.Strict);
        key.Setup(provider => provider.GetProtectedHeaders()).Returns(new CoseHeaderMap());
        key.Setup(provider => provider.GetUnProtectedHeaders()).Returns(new CoseHeaderMap());
        key.Setup(provider => provider.HashAlgorithm).Returns(HashAlgorithmName.SHA256);
        key.Setup(provider => provider.GetRSAKey(It.IsAny<bool>())).Returns(rsa);
        byte[] payloadBytes = "release payload"u8.ToArray();
        byte[] receiptBytes = { 0xD8, 0x63, 0x81, 0x01 };
        string signaturePath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.cose");
        RecordingTransparencyClient client = new(receiptBytes);
        AzureArtifactSigningSignMstRegisterCommand command = new(
            (_, _) => client,
            async (payload, configuration, _, _, contentType, hash, padding, headers, transparency, token) =>
            {
                Assert.AreEqual(bool.FalseString, configuration["EnableScittCompliance"]);
                TransparentCoseSign1MessageFactory factory = new(transparency);
                return await factory.CreateCoseSign1MessageBytesAsync(
                    payload, key.Object, bool.Parse(configuration["EmbedPayload"]!), contentType, headers, token,
                    new CoseSign1.CoseSign1MessageSigningOptions { HashAlgorithm = hash, RsaSignaturePadding = padding });
            },
            () => new MemoryStream(payloadBytes, writable: false),
            commandName);
        Dictionary<string, string?> options = new()
        {
            [aliases ? "cwt-iss" : "CwtIssuer"] = "release-issuer",
            [aliases ? "cwt-sub" : "CwtSubject"] = "software.release",
            [aliases ? "cwt-aud" : "CwtAudience"] = "release-audience",
            [aliases ? "cwt" : "CwtClaims"] = "43:custom-value",
            [aliases ? "ep" : "EmbedPayload"] = embedPayload.ToString(),
            [aliases ? "scitt" : "EnableScittCompliance"] = "false",
            [aliases ? "ha" : "hash-algorithm"] = "SHA384",
            [aliases ? "rsp" : "rsa-signature-padding"] = "PSS",
            [aliases ? "cbph" : "cbor-protected-headers"] = "external-signatures=RAECAwQ=",
        };
        foreach (string option in options.Keys)
        {
            Assert.IsTrue(command.Options.ContainsKey(option), $"Missing command option: {option}");
        }

        IConfigurationRoot configuration = new ConfigurationBuilder()
            .AddConfiguration(CreateConfiguration(null, signaturePath))
            .AddInMemoryCollection(options)
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["CwtClaims:0"] = "42:9223372036854775807",
                ["CwtClaims:1"] = "exp:2030-01-01T00:00:00Z",
                ["CwtClaims:2"] = "cti:release-id",
            })
            .Build();

        try
        {
            Assert.AreEqual(PluginExitCode.Success, await command.ExecuteAsync(configuration));
            Assert.IsNotNull(client.SubmittedData);
            CoseSign1Message submitted = CoseMessage.DecodeSign1(client.SubmittedData);
            CoseSign1Message result = CoseMessage.DecodeSign1(await File.ReadAllBytesAsync(signaturePath));
            Assert.AreEqual(-38, result.ProtectedHeaders[CoseHeaderLabel.Algorithm].GetValueAsInt32());
            CwtClaims claims = CwtClaims.FromCborBytes(result.ProtectedHeaders[new CoseHeaderLabel(15)].EncodedValue.ToArray());
            Assert.AreEqual("release-issuer", claims.Issuer);
            Assert.AreEqual("software.release", claims.Subject);
            Assert.AreEqual("release-audience", claims.Audience);
            Assert.AreEqual(long.MaxValue, claims.CustomClaims[42]);
            Assert.AreEqual("custom-value", claims.CustomClaims[43]);
            Assert.AreEqual(DateTimeOffset.Parse("2030-01-01T00:00:00Z"), claims.ExpirationTime);
            CollectionAssert.AreEqual("release-id"u8.ToArray(), claims.CwtId);
            CollectionAssert.AreEqual(
                new byte[] { 0x44, 1, 2, 3, 4 },
                result.ProtectedHeaders[new CoseHeaderLabel("external-signatures")].EncodedValue.ToArray());
            Assert.IsFalse(submitted.TryGetReceipts(out _));
            Assert.IsTrue(result.TryGetReceipts(out List<byte[]>? receipts));
            CollectionAssert.AreEqual(receiptBytes, receipts!.Single());
            if (embedPayload)
            {
                Assert.IsTrue(submitted.VerifyEmbedded(rsa));
                Assert.IsTrue(result.VerifyEmbedded(rsa));
                CollectionAssert.AreEqual(payloadBytes, result.Content!.Value.ToArray());
            }
            else
            {
                Assert.IsTrue(submitted.VerifyDetached(rsa, payloadBytes));
                Assert.IsTrue(result.VerifyDetached(rsa, payloadBytes));
                Assert.IsNull(result.Content);
            }
        }
        finally
        {
            File.Delete(signaturePath);
        }
    }

    [DataTestMethod]
    [DataRow("cwt", "missing-separator")]
    [DataRow("cwt", "unknown:value")]
    [DataRow("cwt", "exp:not-a-time")]
    [DataRow("ep", "invalid")]
    [DataRow("scitt", "invalid")]
    public async Task ExecuteAsync_WithInvalidSigningOptions_DoesNotSignOrRegister(string option, string value)
    {
        string payloadPath = Path.GetTempFileName();
        string signaturePath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.cose");
        IConfigurationRoot configuration = CreateConfiguration(payloadPath, signaturePath);
        configuration[option] = value;
        try
        {
            Assert.AreEqual(
                PluginExitCode.InvalidArgumentValue,
                await CreateCommandThatMustNotRun().ExecuteAsync(configuration));
            Assert.IsFalse(File.Exists(signaturePath));
        }
        finally
        {
            File.Delete(payloadPath);
            File.Delete(signaturePath);
        }
    }

    /// <summary>
    /// Verifies that the original statement is registered and the persisted statement contains the returned receipt.
    /// </summary>
    [DataTestMethod]
    [DataRow(true, false, false, false)]
    [DataRow(false, false, false, false)]
    [DataRow(true, true, false, false)]
    [DataRow(false, true, false, false)]
    [DataRow(true, false, true, false)]
    [DataRow(false, false, true, false)]
    [DataRow(true, false, false, true)]
    public async Task ExecuteAsync_WithValidArguments_RegistersOriginalAndWritesTransparentStatement(
        bool seekableReceipt,
        bool useSuppliedCredential,
        bool useCachedAccessToken,
        bool hasExistingReceipts)
    {
        using RSA rsa = RSA.Create(2048);
        CoseSigner signer = new(rsa, RSASignaturePadding.Pss, HashAlgorithmName.SHA256);
        byte[] statementBytes = CoseSign1Message.SignEmbedded("payload"u8.ToArray(), signer);
        byte[] receiptBytes = new byte[] { 0xD8, 0x63, 0x81, 0x01 };
        if (hasExistingReceipts)
        {
            CoseSign1Message existingStatement = CoseMessage.DecodeSign1(statementBytes);
            existingStatement.AddReceipts(new List<byte[]> { receiptBytes, new byte[] { 0xD8, 0x63, 0x81, 0x02 } });
            statementBytes = existingStatement.Encode();
        }
        string payloadPath = Path.GetTempFileName();
        string signaturePath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.cose");
        string outputPath = Path.GetTempFileName();
        RecordingTransparencyClient client = new(receiptBytes, seekableReceipt);
        byte[] statementBuffer = new byte[statementBytes.Length + 2];
        statementBytes.CopyTo(statementBuffer, 1);
        byte[]? signedPayload = null;
        string? capturedContentType = null;
        HashAlgorithmName capturedHashAlgorithm = default;
        RSASignaturePadding? capturedRsaSignaturePadding = null;
        ICoseHeaderExtender? capturedHeaderExtender = null;
        TokenCredential? suppliedCredential = useSuppliedCredential ? new Mock<TokenCredential>(MockBehavior.Strict).Object : null;
        TokenCredential? signingCredential = null;
        TokenCredential? registrationCredential = null;
        AzureArtifactSigningSignMstRegisterCommand command = new(
            (_, credential) =>
            {
                registrationCredential = credential;
                return client;
            },
            async (payload, _, _, credential, contentType, hashAlgorithm, rsaSignaturePadding, headerExtender, transparency, cancellationToken) =>
            {
                using MemoryStream payloadBuffer = new();
                await payload.CopyToAsync(payloadBuffer, cancellationToken);
                signedPayload = payloadBuffer.ToArray();
                capturedContentType = contentType;
                capturedHashAlgorithm = hashAlgorithm;
                capturedRsaSignaturePadding = rsaSignaturePadding;
                capturedHeaderExtender = headerExtender;
                signingCredential = credential;
                return (await transparency.MakeTransparentAsync(
                    CoseMessage.DecodeSign1(statementBuffer.AsSpan(1, statementBytes.Length)), cancellationToken)).Encode();
            });
        IConfigurationRoot configuration = CreateConfiguration(
            payloadPath,
            signaturePath,
            correlationId: "test-correlation-id",
            contentType: "application/spdx+json",
            hashAlgorithm: "SHA384",
            rsaSignaturePadding: "PKCS1",
            outputPath: outputPath,
            excludedCredentials: useSuppliedCredential || useCachedAccessToken ? "NotARealCredential" : "ManagedIdentityCredential",
            cborProtectedHeaders: "external-signatures=RAECAwQ=");
        if (useCachedAccessToken)
        {
            configuration[AzureArtifactSigningCertificateProviderPlugin.AccessTokenKey] = CachedAccessToken;
        }

        try
        {
            byte[] payloadBytes = "payload"u8.ToArray();
            await File.WriteAllBytesAsync(payloadPath, payloadBytes);
            await File.WriteAllTextAsync(outputPath, new string(' ', 4096));

            IPluginCommand entryPoint = command;
            PluginExitCode result = useSuppliedCredential
                ? await command.ExecuteAsync(configuration, suppliedCredential)
                : await entryPoint.ExecuteAsync(configuration);

            Assert.AreEqual(PluginExitCode.Success, result);
            Assert.IsNotNull(signingCredential);
            Assert.AreSame(signingCredential, registrationCredential);
            if (useSuppliedCredential)
            {
                Assert.AreSame(suppliedCredential, signingCredential);
            }

            if (useCachedAccessToken)
            {
                TokenRequestContext context = new(new[] { "https://example.test/.default" });
                Assert.AreEqual(CachedAccessToken, signingCredential.GetToken(context, CancellationToken.None).Token);
                Assert.AreEqual(CachedAccessToken, (await signingCredential.GetTokenAsync(context, CancellationToken.None)).Token);
            }

            CollectionAssert.AreEqual(payloadBytes, signedPayload);
            CollectionAssert.AreEqual(statementBytes, client.SubmittedData);
            Assert.AreEqual("test-account", client.AccountName);
            Assert.AreEqual("test-profile", client.CertificateProfileName);
            Assert.AreEqual("debugruisuprivatetrust", client.MstInstanceName);
            Assert.AreEqual("test-correlation-id", client.CorrelationId);
            Assert.AreEqual("application/spdx+json", capturedContentType);
            Assert.AreEqual(HashAlgorithmName.SHA384, capturedHashAlgorithm);
            Assert.AreSame(RSASignaturePadding.Pkcs1, capturedRsaSignaturePadding);

            CoseHeaderMap protectedHeaders = capturedHeaderExtender!.ExtendProtectedHeaders(new CoseHeaderMap());
            CollectionAssert.AreEqual(
                new byte[] { 0x44, 0x01, 0x02, 0x03, 0x04 },
                protectedHeaders[new CoseHeaderLabel("external-signatures")].EncodedValue.ToArray());

            byte[] transparentStatementBytes = await File.ReadAllBytesAsync(signaturePath);
            CoseSign1Message transparentStatement = CoseMessage.DecodeSign1(transparentStatementBytes);
            Assert.IsTrue(transparentStatement.TryGetReceipts(out List<byte[]>? receipts));
            Assert.AreEqual(hasExistingReceipts ? 2 : 1, receipts!.Count);
            CollectionAssert.AreEqual(receiptBytes, receipts[0]);

            using JsonDocument output = JsonDocument.Parse(await File.ReadAllTextAsync(outputPath));
            Assert.AreEqual(signaturePath, output.RootElement.GetProperty("SignaturePath").GetString());
            CollectionAssert.AreEqual(receiptBytes, output.RootElement.GetProperty("TransparencyReceipt").GetBytesFromBase64());
        }
        finally
        {
            File.Delete(payloadPath);
            File.Delete(signaturePath);
            File.Delete(outputPath);
        }
    }

    /// <summary>
    /// Verifies supplied authentication bypasses default-chain settings without acquiring a token during provider creation.
    /// </summary>
    [TestMethod]
    public void CreateProvider_WithSuppliedCredential_DoesNotCreateDefaultCredential()
    {
        IConfigurationRoot configuration = CreateConfiguration(
            "payload.bin",
            "statement.cose",
            excludedCredentials: "NotARealCredential");
        Mock<TokenCredential> credential = new(MockBehavior.Strict);
        AzureArtifactSigningCertificateProviderPlugin plugin = new();

        Assert.IsNotNull(plugin.CreateProvider(configuration, logger: null, credential: credential.Object));

        credential.VerifyNoOtherCalls();
    }

    /// <summary>
    /// Verifies the normal provider entry point accepts a cached token without consulting the default credential chain.
    /// </summary>
    [TestMethod]
    public void CreateProvider_WithCachedAccessToken_DoesNotCreateDefaultCredential()
    {
        IConfigurationRoot configuration = CreateConfiguration(
            "payload.bin",
            "statement.cose",
            excludedCredentials: "NotARealCredential");
        configuration[AzureArtifactSigningCertificateProviderPlugin.AccessTokenKey] = CachedAccessToken;
        ICertificateProviderPlugin plugin = new AzureArtifactSigningCertificateProviderPlugin();

        Assert.IsNotNull(plugin.CreateProvider(configuration));
    }

    /// <summary>
    /// Verifies explicitly invalid token inputs fail before client creation, without falling back to default authentication.
    /// </summary>
    [DataTestMethod]
    [DataRow("")]
    [DataRow(" ")]
    [DataRow("Bearer token")]
    [DataRow("token\r\nInjected: value")]
    public async Task ExecuteAsync_WithInvalidAccessToken_ReturnsInvalidArgumentValue(string token)
    {
        IConfigurationRoot configuration = CreateConfiguration(null, "statement.cose");
        configuration[AzureArtifactSigningCertificateProviderPlugin.AccessTokenKey] = token;
        IPluginCommand command = CreateCommandThatMustNotRun();

        PluginExitCode result = await command.ExecuteAsync(configuration);

        Assert.AreEqual(PluginExitCode.InvalidArgumentValue, result);
    }

    /// <summary>
    /// Verifies CLI and JSON exclusions combine and honor all supported names, aliases, casing, blanks and duplicates.
    /// </summary>
    [TestMethod]
    public void CreateProvider_WithAllCredentialsExcluded_RejectsEmptyCredentialChain()
    {
        IConfigurationRoot configuration = CreateConfiguration(
            "payload.bin",
            "statement.cose",
            excludedCredentials: " environmentcredential , WorkloadIdentity, managedidentitycredential, AzureDeveloperCliCredential, SharedTokenCacheCredential, ,");
        string[] jsonExclusions =
        {
            "InteractiveBrowserCredential",
            "BrokerCredential",
            "AzureCliCredential",
            "VisualStudioCredential",
            "VisualStudioCodeCredential",
            "AzurePowerShellCredential",
            " ",
            " ManagedIdentityCredential "
        };
        for (int index = 0; index < jsonExclusions.Length; index++)
        {
            configuration[$"ExcludeCredentials:{index}"] = jsonExclusions[index];
        }

        AzureArtifactSigningCertificateProviderPlugin plugin = new();

        ArgumentException exception = Assert.ThrowsException<ArgumentException>(() => plugin.CreateProvider(configuration));

        StringAssert.Contains(exception.Message, "At least one credential type must be included");
    }

    /// <summary>
    /// Verifies that registration failure does not leave a non-transparent statement at the output path.
    /// </summary>
    [TestMethod]
    public async Task ExecuteAsync_WhenRegistrationFails_DoesNotWriteStatement()
    {
        using RSA rsa = RSA.Create(2048);
        CoseSigner signer = new(rsa, RSASignaturePadding.Pss, HashAlgorithmName.SHA256);
        byte[] statementBytes = CoseSign1Message.SignEmbedded("payload"u8.ToArray(), signer);
        string payloadPath = Path.GetTempFileName();
        string signaturePath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.cose");
        RecordingTransparencyClient client = new(
            new RequestFailedException(500, "Registration failed.", "InternalServerError", null));
        AzureArtifactSigningSignMstRegisterCommand command = new(
            (_, _) => client,
            async (_, _, _, _, _, _, _, _, transparency, token) =>
                (await transparency.MakeTransparentAsync(CoseMessage.DecodeSign1(statementBytes), token)).Encode());
        IConfigurationRoot configuration = CreateConfiguration(payloadPath, signaturePath);

        try
        {
            await File.WriteAllTextAsync(payloadPath, "payload");

            PluginExitCode result = await command.ExecuteAsync(configuration);

            Assert.AreEqual(PluginExitCode.UnknownError, result);
            CollectionAssert.AreEqual(statementBytes, client.SubmittedData);
            Assert.IsFalse(File.Exists(signaturePath));
        }
        finally
        {
            File.Delete(payloadPath);
            File.Delete(signaturePath);
        }
    }

    /// <summary>
    /// Verifies that registration is not attempted and no statement is written when signing fails.
    /// </summary>
    [TestMethod]
    public async Task ExecuteAsync_WhenSigningFails_DoesNotRegisterOrWriteStatement()
    {
        string payloadPath = Path.GetTempFileName();
        string signaturePath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.cose");
        RecordingTransparencyClient client = new(Array.Empty<byte>());
        AzureArtifactSigningSignMstRegisterCommand command = new(
            (_, _) => client,
            (_, _, _, _, _, _, _, _, _, _) => throw new InvalidOperationException("Signing failed."));
        IConfigurationRoot configuration = CreateConfiguration(payloadPath, signaturePath);

        try
        {
            await File.WriteAllTextAsync(payloadPath, "payload");

            PluginExitCode result = await command.ExecuteAsync(configuration);

            Assert.AreEqual(PluginExitCode.UnknownError, result);
            Assert.IsNull(client.SubmittedData);
            Assert.IsFalse(File.Exists(signaturePath));
        }
        finally
        {
            File.Delete(payloadPath);
            File.Delete(signaturePath);
        }
    }

    /// <summary>
    /// Verifies client construction fails before any signing operation.
    /// </summary>
    [TestMethod]
    public async Task ExecuteAsync_WhenClientConstructionFails_DoesNotSignOrWriteStatement()
    {
        string payloadPath = Path.GetTempFileName();
        string signaturePath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.cose");
        AzureArtifactSigningSignMstRegisterCommand command = new(
            (_, _) => throw new InvalidOperationException("Client construction failed."),
            (_, _, _, _, _, _, _, _, _, _) => throw new AssertFailedException("Signing should not start."));

        try
        {
            PluginExitCode result = await command.ExecuteAsync(CreateConfiguration(payloadPath, signaturePath));

            Assert.AreEqual(PluginExitCode.UnknownError, result);
            Assert.IsFalse(File.Exists(signaturePath));
        }
        finally
        {
            File.Delete(payloadPath);
            File.Delete(signaturePath);
        }
    }

    /// <summary>
    /// Verifies that an omitted payload path or dash reads binary standard input without a payload file.
    /// </summary>
    [DataTestMethod]
    [DataRow(null)]
    [DataRow("-")]
    public async Task ExecuteAsync_WithStandardInput_SignsAndRegistersPayload(string? payloadPath)
    {
        byte[] payloadBytes = new byte[] { 0x00, 0xFF, 0x80, 0x0A };
        byte[] receiptBytes = new byte[] { 0xD8, 0x63, 0x81, 0x01 };
        using RSA rsa = RSA.Create(2048);
        CoseSigner signer = new(rsa, RSASignaturePadding.Pss, HashAlgorithmName.SHA256);
        byte[] statementBytes = CoseSign1Message.SignEmbedded(payloadBytes, signer);
        string signaturePath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.cose");
        RecordingTransparencyClient client = new(receiptBytes);
        AzureArtifactSigningSignMstRegisterCommand command = new(
            (_, _) => client,
            async (payload, _, _, _, _, _, _, _, transparency, cancellationToken) =>
            {
                using MemoryStream buffer = new();
                await payload.CopyToAsync(buffer, cancellationToken);
                CollectionAssert.AreEqual(payloadBytes, buffer.ToArray());
                return (await transparency.MakeTransparentAsync(CoseMessage.DecodeSign1(statementBytes), cancellationToken)).Encode();
            },
            () => new MemoryStream(payloadBytes, writable: false));

        try
        {
            PluginExitCode result = await command.ExecuteAsync(CreateConfiguration(payloadPath, signaturePath));

            Assert.AreEqual(PluginExitCode.Success, result);
            CollectionAssert.AreEqual(statementBytes, client.SubmittedData);
            CoseSign1Message statement = CoseMessage.DecodeSign1(await File.ReadAllBytesAsync(signaturePath));
            Assert.IsTrue(statement.TryGetReceipts(out List<byte[]>? receipts));
            CollectionAssert.AreEqual(receiptBytes, receipts!.Single());
        }
        finally
        {
            File.Delete(signaturePath);
        }
    }

    /// <summary>
    /// Verifies empty receipts never produce an output statement, regardless of stream capabilities.
    /// </summary>
    [DataTestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task ExecuteAsync_WithEmptyReceipt_DoesNotWriteStatement(bool seekableReceipt)
    {
        string payloadPath = Path.GetTempFileName();
        string signaturePath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.cose");
        RecordingTransparencyClient client = new(Array.Empty<byte>(), seekableReceipt);
        using RSA rsa = RSA.Create(2048);
        byte[] statement = CoseSign1Message.SignEmbedded(
            "payload"u8.ToArray(), new CoseSigner(rsa, RSASignaturePadding.Pss, HashAlgorithmName.SHA256));
        AzureArtifactSigningSignMstRegisterCommand command = new(
            (_, _) => client,
            async (_, _, _, _, _, _, _, _, transparency, token) =>
                (await transparency.MakeTransparentAsync(CoseMessage.DecodeSign1(statement), token)).Encode());

        try
        {
            PluginExitCode result = await command.ExecuteAsync(CreateConfiguration(payloadPath, signaturePath));

            Assert.AreEqual(PluginExitCode.UnknownError, result);
            Assert.IsFalse(File.Exists(signaturePath));
        }
        finally
        {
            File.Delete(payloadPath);
            File.Delete(signaturePath);
        }
    }

    /// <summary>
    /// Verifies that an account is required before signing starts.
    /// </summary>
    [TestMethod]
    public async Task ExecuteAsync_WithoutAccount_ReturnsMissingRequiredOption()
    {
        bool signingStarted = false;
        AzureArtifactSigningSignMstRegisterCommand command = new(
            (_, _) => throw new AssertFailedException("Client should not be created."),
            (_, _, _, _, _, _, _, _, _, _) =>
            {
                signingStarted = true;
                return Task.FromResult<ReadOnlyMemory<byte>>(Array.Empty<byte>());
            });
        IConfigurationRoot configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["mst-instance-name"] = "debugruisuprivatetrust",
                ["proxy-endpoint"] = ProxyEndpoint,
                ["aas-endpoint"] = AasEndpoint,
                ["aas-cert-profile-name"] = "test-profile",
                ["payload"] = "payload.bin",
                ["signature"] = "statement.cose",
            })
            .Build();

        PluginExitCode result = await command.ExecuteAsync(configuration);

        Assert.AreEqual(PluginExitCode.MissingRequiredOption, result);
        Assert.IsFalse(signingStarted);
    }

    /// <summary>
    /// Verifies that insecure signing endpoints are rejected.
    /// </summary>
    [TestMethod]
    public async Task ExecuteAsync_WithHttpAasEndpoint_ReturnsInvalidArgumentValue()
    {
        AzureArtifactSigningSignMstRegisterCommand command = CreateCommandThatMustNotRun();
        IConfigurationRoot configuration = CreateConfiguration(
            "payload.bin",
            "statement.cose",
            aasEndpoint: "http://contoso.codesigning.azure.net/");

        PluginExitCode result = await command.ExecuteAsync(configuration);

        Assert.AreEqual(PluginExitCode.InvalidArgumentValue, result);
    }

    /// <summary>
    /// Verifies that insecure proxy endpoints are rejected.
    /// </summary>
    [TestMethod]
    public async Task ExecuteAsync_WithHttpProxyEndpoint_ReturnsInvalidArgumentValue()
    {
        AzureArtifactSigningSignMstRegisterCommand command = CreateCommandThatMustNotRun();
        IConfigurationRoot configuration = CreateConfiguration(
            "payload.bin",
            "statement.cose",
            proxyEndpoint: "http://api-canary.northcentralus.codesigning.azure.net/");

        PluginExitCode result = await command.ExecuteAsync(configuration);

        Assert.AreEqual(PluginExitCode.InvalidArgumentValue, result);
    }

    /// <summary>
    /// Verifies that invalid timeout values are rejected before file access.
    /// </summary>
    [DataTestMethod]
    [DataRow("0")]
    [DataRow("-1")]
    [DataRow("4294968")]
    public async Task ExecuteAsync_WithInvalidTimeout_ReturnsInvalidArgumentValue(string timeout)
    {
        AzureArtifactSigningSignMstRegisterCommand command = CreateCommandThatMustNotRun();
        IConfigurationRoot configuration = CreateConfiguration(
            "payload.bin",
            "statement.cose",
            timeout: timeout);

        PluginExitCode result = await command.ExecuteAsync(configuration);

        Assert.AreEqual(PluginExitCode.InvalidArgumentValue, result);
    }

    /// <summary>
    /// Verifies that the command uses the Artifact Signing credential exclusion validation.
    /// </summary>
    [DataTestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ExecuteAsync_WithUnknownCredentialExclusion_ReturnsInvalidArgumentValue(bool useJsonArray)
    {
        string payloadPath = Path.GetTempFileName();
        string signaturePath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.cose");
        AzureArtifactSigningSignMstRegisterCommand command = CreateCommandThatMustNotRun();
        IConfigurationRoot configuration = CreateConfiguration(
            payloadPath,
            signaturePath,
            excludedCredentials: useJsonArray ? null : "UnknownCredential");
        if (useJsonArray)
        {
            configuration["ExcludeCredentials:0"] = "UnknownCredential";
        }

        try
        {
            await File.WriteAllTextAsync(payloadPath, "payload");

            PluginExitCode result = await command.ExecuteAsync(configuration);

            Assert.AreEqual(PluginExitCode.InvalidArgumentValue, result);
            Assert.IsFalse(File.Exists(signaturePath));
        }
        finally
        {
            File.Delete(payloadPath);
            File.Delete(signaturePath);
        }
    }

    /// <summary>
    /// Verifies invalid signing algorithms are rejected before signing or registration starts.
    /// </summary>
    [TestMethod]
    public async Task ExecuteAsync_WithInvalidHashAlgorithm_ReturnsInvalidArgumentValue()
    {
        string payloadPath = Path.GetTempFileName();
        string signaturePath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.cose");
        AzureArtifactSigningSignMstRegisterCommand command = CreateCommandThatMustNotRun();
        IConfigurationRoot configuration = CreateConfiguration(payloadPath, signaturePath, hashAlgorithm: "MD5");

        try
        {
            await File.WriteAllTextAsync(payloadPath, "payload");

            PluginExitCode result = await command.ExecuteAsync(configuration);

            Assert.AreEqual(PluginExitCode.InvalidArgumentValue, result);
            Assert.IsFalse(File.Exists(signaturePath));
        }
        finally
        {
            File.Delete(payloadPath);
            File.Delete(signaturePath);
        }
    }

    [DataTestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task ExecuteAsync_WithRegistrationOutputCollision_RejectsBeforeSigning(bool collidesWithPayload)
    {
        string payload = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.bin");
        string signature = $"{payload}.cose";
        IConfigurationRoot configuration = CreateConfiguration(
            payload, signature, outputPath: collidesWithPayload ? payload : signature);

        PluginExitCode result = await CreateCommandThatMustNotRun().ExecuteAsync(configuration);

        Assert.AreEqual(PluginExitCode.InvalidArgumentValue, result);
        Assert.IsFalse(File.Exists(payload));
        Assert.IsFalse(File.Exists(signature));
    }

    private static AzureArtifactSigningSignMstRegisterCommand CreateCommandThatMustNotRun()
    {
        return new AzureArtifactSigningSignMstRegisterCommand(
            (_, _) => throw new AssertFailedException("Client should not be created."),
            (_, _, _, _, _, _, _, _, _, _) => throw new AssertFailedException("Signing should not start."));
    }

    private static IConfigurationRoot CreateConfiguration(
        string? payloadPath,
        string signaturePath,
        string? outputPath = null,
        string? proxyEndpoint = ProxyEndpoint,
        string? aasEndpoint = AasEndpoint,
        string? correlationId = null,
        string? timeout = null,
        string? excludedCredentials = null,
        string? contentType = null,
        string? hashAlgorithm = null,
        string? rsaSignaturePadding = null,
        string? cborProtectedHeaders = null)
    {
        return new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["mst-instance-name"] = "debugruisuprivatetrust",
                ["proxy-endpoint"] = proxyEndpoint,
                ["aas-endpoint"] = aasEndpoint,
                ["aas-account-name"] = "test-account",
                ["aas-cert-profile-name"] = "test-profile",
                ["payload"] = payloadPath,
                ["signature"] = signaturePath,
                ["output"] = outputPath,
                ["correlation-id"] = correlationId,
                ["timeout"] = timeout,
                ["aas-exclude-credentials"] = excludedCredentials,
                ["ContentType"] = contentType,
                ["hash-algorithm"] = hashAlgorithm,
                ["rsa-signature-padding"] = rsaSignaturePadding,
                ["cbor-protected-headers"] = cborProtectedHeaders,
            })
            .Build();
    }

    private sealed class RecordingTransparencyClient : TransparencyClient
    {
        private readonly byte[]? receipt;
        private readonly RequestFailedException? exception;
        private readonly bool seekableReceipt;

        public RecordingTransparencyClient(byte[] receipt, bool seekableReceipt = true)
        {
            this.receipt = receipt;
            this.seekableReceipt = seekableReceipt;
        }

        public RecordingTransparencyClient(RequestFailedException exception)
        {
            this.exception = exception;
        }

        public string? AccountName { get; private set; }

        public string? CertificateProfileName { get; private set; }

        public string? MstInstanceName { get; private set; }

        public string? CorrelationId { get; private set; }

        public byte[]? SubmittedData { get; private set; }

        public override async Task<Response<Stream>> RegisterTransparencyAsync(
            string codeSigningAccountName,
            string certificateProfileName,
            string mstInstanceName,
            Stream data,
            string xCorrelationId = null,
            CancellationToken cancellationToken = default)
        {
            using MemoryStream submittedData = new();
            await data.CopyToAsync(submittedData, cancellationToken);
            this.AccountName = codeSigningAccountName;
            this.CertificateProfileName = certificateProfileName;
            this.MstInstanceName = mstInstanceName;
            this.CorrelationId = xCorrelationId;
            this.SubmittedData = submittedData.ToArray();

            if (this.exception is not null)
            {
                throw this.exception;
            }

            MemoryStream receiptStream = new(this.receipt!, writable: false);
            if (this.seekableReceipt)
            {
                return Response.FromValue<Stream>(receiptStream, Mock.Of<Response>());
            }

            Mock<Stream> nonSeekableStream = new() { CallBase = true };
            nonSeekableStream.SetupGet(stream => stream.CanRead).Returns(true);
            nonSeekableStream.SetupGet(stream => stream.CanSeek).Returns(false);
            nonSeekableStream
                .Setup(stream => stream.ReadAsync(It.IsAny<Memory<byte>>(), It.IsAny<CancellationToken>()))
                .Returns((Memory<byte> buffer, CancellationToken token) => receiptStream.ReadAsync(buffer, token));
            nonSeekableStream.Setup(stream => stream.Close()).Callback(receiptStream.Dispose);
            return Response.FromValue(nonSeekableStream.Object, Mock.Of<Response>());
        }
    }
}