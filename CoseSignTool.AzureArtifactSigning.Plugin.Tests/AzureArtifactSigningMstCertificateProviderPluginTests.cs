// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSignTool.AzureArtifactSigning.Plugin.Tests;

using System.Security.Cryptography;
using System.Security.Cryptography.Cose;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Azure;
using Azure.ArtifactSigning.MST;
using Azure.Core;
using Azure.Developer.ArtifactSigning.CryptoProvider.Interfaces;
using CoseSign1;
using CoseSign1.Abstractions.Exceptions;
using CoseSign1.Abstractions.Interfaces;
using CoseSign1.Headers;
using CoseSign1.Headers.Extensions;
using CoseSign1.Interfaces;
using CoseSign1.Transparent;
using CoseSign1.Transparent.Extensions;
using CoseSignTool.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Moq;

[TestClass]
public class AzureArtifactSigningMstCertificateProviderPluginTests
{
    private const string CachedAccessToken = "cached-token.with_base64~characters+/=";
    private static readonly byte[] Receipt = { 0xD8, 0x63, 0x81, 0x01 };

    [TestMethod]
    public async Task Discovery_LoadsBothProvidersAndSharesTheMessageFactoryContract()
    {
        CertificateProviderPluginManager manager = new();
        manager.LoadPluginFromAssembly(typeof(AzureArtifactSigningMstCertificateProviderPlugin).Assembly.Location);
        ICertificateProviderPlugin? combined = manager.GetProvider("azure-artifact-signing-mst");
        ICertificateProviderPlugin? ordinary = manager.GetProvider("azure-artifact-signing");
        Assert.IsNotNull(combined);
        Assert.IsNotNull(ordinary);
        using ConfigurationManager configuration = CreateConfiguration();
        configuration["aas-access-token"] = CachedAccessToken;

        ICoseSigningKeyProvider provider = combined.CreateProvider(configuration);

        Assert.IsInstanceOfType<ISupportsHashAlgorithms>(provider);
        Assert.IsInstanceOfType<ISupportsScittCompliance>(provider);
        ((ISupportsScittCompliance)provider).EnableScittCompliance = false;
        Assert.IsFalse(((ISupportsScittCompliance)provider).EnableScittCompliance);
        ICoseSigningKeyProvider ordinaryProvider = ordinary.CreateProvider(configuration);
        Assert.IsInstanceOfType<CoseSign1MessageFactory>(ordinary.CreateMessageFactory(ordinaryProvider));
        ICoseSign1MessageFactory factory = combined.CreateMessageFactory(provider);
        Assert.AreEqual(typeof(TransparentCoseSign1MessageFactory).FullName, factory.GetType().FullName);
        using RSA rsa = RSA.Create(2048);
        Mock<ICoseSigningKeyProvider> localKey = new();
        localKey.Setup(key => key.GetProtectedHeaders()).Returns(new CoseHeaderMap());
        localKey.Setup(key => key.GetUnProtectedHeaders()).Returns(new CoseHeaderMap());
        localKey.Setup(key => key.GetRSAKey(It.IsAny<bool>())).Returns(rsa);
        localKey.Setup(key => key.HashAlgorithm).Returns(HashAlgorithmName.SHA256);
        using CancellationTokenSource cancellation = new();
        cancellation.Cancel();
        await Assert.ThrowsExceptionAsync<TaskCanceledException>(async () => await factory.CreateCoseSign1MessageBytesAsync(
            "payload"u8.ToArray(), localKey.Object, cancellationToken: cancellation.Token,
            signingOptions: new CoseSign1MessageSigningOptions { HashAlgorithm = HashAlgorithmName.SHA384 }));
    }

    [TestMethod]
    public void CreateProvider_ReusesSuppliedCredentialForSigningAndProxy()
    {
        using ConfigurationManager configuration = CreateConfiguration();
        configuration["aas-exclude-credentials"] = "NotARealCredential";
        Mock<TokenCredential> credential = new(MockBehavior.Strict);
        TokenCredential? proxyCredential = null;
        AzureArtifactSigningMstCertificateProviderPlugin plugin = new((_, suppliedCredential) =>
        {
            proxyCredential = suppliedCredential;
            return new RecordingTransparencyClient(Receipt);
        });

        ICoseSigningKeyProvider provider = plugin.CreateProvider(configuration, logger: null, credential.Object);

        Assert.IsInstanceOfType<TransparentCoseSign1MessageFactory>(plugin.CreateMessageFactory(provider));
        Assert.AreSame(credential.Object, proxyCredential);
        credential.VerifyNoOtherCalls();
    }

    [TestMethod]
    public void CreateProvider_WithCachedAccessToken_DoesNotCreateDefaultCredential()
    {
        using ConfigurationManager configuration = CreateConfiguration();
        configuration["aas-exclude-credentials"] = "NotARealCredential";
        configuration["aas-access-token"] = CachedAccessToken;
        AzureArtifactSigningMstCertificateProviderPlugin plugin = new((_, _) => new RecordingTransparencyClient(Receipt));

        Assert.IsInstanceOfType<TransparentCoseSign1MessageFactory>(plugin.CreateMessageFactory(plugin.CreateProvider(configuration)));
        Assert.IsNotNull(new AzureArtifactSigningCertificateProviderPlugin().CreateProvider(configuration));
    }

    [TestMethod]
    public void CreateMessageFactory_RejectsKeysFromAnotherProvider()
    {
        AzureArtifactSigningMstCertificateProviderPlugin plugin = new();

        Assert.ThrowsException<ArgumentException>(() => plugin.CreateMessageFactory(Mock.Of<ICoseSigningKeyProvider>()));
    }

    [DataTestMethod]
    [DataRow("")]
    [DataRow(" ")]
    [DataRow("Bearer token")]
    [DataRow("token\r\nInjected: value")]
    public void CreateProvider_WithInvalidToken_DoesNotFallBackToDefaultCredential(string token)
    {
        using ConfigurationManager configuration = CreateConfiguration();
        configuration["aas-access-token"] = token;
        AzureArtifactSigningMstCertificateProviderPlugin plugin = new((_, _) => throw new AssertFailedException("Proxy creation must not run."));

        ArgumentException exception = Assert.ThrowsException<ArgumentException>(() => plugin.CreateProvider(configuration));

        StringAssert.Contains(exception.Message, "--aas-access-token");
    }

    [TestMethod]
    public void CreateProvider_WithAllCredentialsExcluded_RejectsEmptyCredentialChain()
    {
        using ConfigurationManager configuration = CreateConfiguration();
        configuration["aas-exclude-credentials"] =
            " environmentcredential , WorkloadIdentity, managedidentitycredential, AzureDeveloperCliCredential, SharedTokenCacheCredential, ,";
        string[] exclusions =
        {
            "InteractiveBrowserCredential", "BrokerCredential", "AzureCliCredential",
            "VisualStudioCredential", "VisualStudioCodeCredential", "AzurePowerShellCredential", " ", " ManagedIdentityCredential "
        };
        for (int index = 0; index < exclusions.Length; index++)
        {
            configuration[$"ExcludeCredentials:{index}"] = exclusions[index];
        }

        ArgumentException exception = Assert.ThrowsException<ArgumentException>(
            () => new AzureArtifactSigningCertificateProviderPlugin().CreateProvider(configuration));

        StringAssert.Contains(exception.Message, "At least one credential type must be included");
    }

    [DataTestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void CreateProvider_WithUnknownCredentialExclusion_RejectsConfiguration(bool jsonArray)
    {
        using ConfigurationManager configuration = CreateConfiguration();
        configuration[jsonArray ? "ExcludeCredentials:0" : "aas-exclude-credentials"] = "NotARealCredential";

        ArgumentException exception = Assert.ThrowsException<ArgumentException>(
            () => new AzureArtifactSigningMstCertificateProviderPlugin().CreateProvider(configuration));

        StringAssert.Contains(exception.Message, "NotARealCredential");
    }

    [DataTestMethod]
    [DataRow("aas-endpoint", "http://signing.example.com")]
    [DataRow("proxy-endpoint", "http://proxy.example.com")]
    [DataRow("proxy-endpoint", "relative")]
    [DataRow("mst-instance-name", " ")]
    [DataRow("timeout", "0")]
    [DataRow("timeout", "invalid")]
    [DataRow("timeout", "2147483647")]
    public void CreateProvider_WithInvalidMstSettings_RejectsConfiguration(string key, string value)
    {
        using ConfigurationManager configuration = CreateConfiguration();
        configuration[key] = value;
        AzureArtifactSigningMstCertificateProviderPlugin plugin = new((_, _) => new RecordingTransparencyClient(Receipt));

        Assert.ThrowsException<ArgumentException>(() => plugin.CreateProvider(configuration, logger: null, Mock.Of<TokenCredential>()));
    }

    [DataTestMethod]
    [DataRow("mst-instance-name")]
    [DataRow("proxy-endpoint")]
    public void CanCreateProvider_RequiresMstSettings(string key)
    {
        using ConfigurationManager configuration = CreateConfiguration();
        AzureArtifactSigningMstCertificateProviderPlugin plugin = new();
        Assert.IsTrue(plugin.CanCreateProvider(configuration));

        configuration[key] = null;

        Assert.IsFalse(plugin.CanCreateProvider(configuration));
    }

    [DataTestMethod]
    [DataRow("PayloadFile")]
    [DataRow("SignatureFile")]
    public void CreateProvider_RejectsRegistrationJsonThatWouldOverwriteSigningFiles(string key)
    {
        using ConfigurationManager configuration = CreateConfiguration();
        configuration[key] = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.bin");
        configuration["output"] = configuration[key];
        AzureArtifactSigningMstCertificateProviderPlugin plugin = new((_, _) => new RecordingTransparencyClient(Receipt));

        ArgumentException exception = Assert.ThrowsException<ArgumentException>(
            () => plugin.CreateProvider(configuration, logger: null, Mock.Of<TokenCredential>()));

        StringAssert.Contains(exception.Message, "must be separate");
    }

    [DataTestMethod]
    [DataRow(false, true, false)]
    [DataRow(true, false, true)]
    [DoNotParallelize]
    public async Task Sign_RegistersCustomizedStatementAndEmbedsReceipt(
        bool embedPayload, bool seekableReceipt, bool pipeOutput)
    {
        using RSA rsa = RSA.Create(2048);
        using X509Certificate2 certificate = CreateCertificate(rsa);
        ConfigurationManager configuration = CreateConfiguration();
        string outputPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.json");
        configuration["output"] = outputPath;
        configuration["PayloadFile"] = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.bin");
        configuration["PipeOutput"] = pipeOutput.ToString();
        string expectedSignature = configuration["PayloadFile"] + ".cose";
        RecordingTransparencyClient client = new(Receipt, seekableReceipt);
        LocalSigningProvider provider = new(certificate, rsa, client, configuration);
        configuration.Dispose();
        CWTClaimsHeaderExtender claims = new();
        claims.SetIssuer("did:example:issuer").SetSubject("artifact.release").SetAudience("audience").SetCustomClaim(42, "custom");
        CoseSign1MessageSigningOptions signingOptions = new()
        {
            HashAlgorithm = HashAlgorithmName.SHA384,
            RsaSignaturePadding = RSASignaturePadding.Pkcs1,
        };
        TextWriter originalOut = Console.Out;
        using StringWriter stdout = new();
        try
        {
            Console.SetOut(stdout);
            byte[] payload = "payload"u8.ToArray();
            ReadOnlyMemory<byte> result = await CreateFactory(provider).CreateCoseSign1MessageBytesAsync(
                payload, provider, embedPayload, headerExtender: claims, signingOptions: signingOptions);

            Assert.IsNotNull(client.SubmittedData);
            CoseSign1Message submitted = CoseMessage.DecodeSign1(client.SubmittedData);
            Assert.IsFalse(submitted.TryGetReceipts(out _));
            Assert.IsTrue(submitted.TryGetCwtClaims(out CwtClaims? submittedClaims));
            Assert.AreEqual("artifact.release", submittedClaims!.Subject);
            CoseSign1Message final = CoseMessage.DecodeSign1(result.Span);
            Assert.IsTrue(final.TryGetCwtClaims(out CwtClaims? finalClaims));
            Assert.AreEqual("did:example:issuer", finalClaims!.Issuer);
            Assert.AreEqual("audience", finalClaims.Audience);
            Assert.AreEqual("custom", finalClaims.CustomClaims[42]);
            Assert.AreEqual(-258, final.ProtectedHeaders[CoseHeaderLabel.Algorithm].GetValueAsInt32());
            Assert.IsTrue(final.TryGetReceipts(out List<byte[]>? receipts));
            CollectionAssert.AreEqual(Receipt, receipts!.Single());
            Assert.IsTrue(embedPayload ? final.VerifyEmbedded(rsa) : final.VerifyDetached(rsa, payload));
            Assert.AreEqual("test-account", client.AccountName);
            Assert.AreEqual("test-profile", client.CertificateProfileName);
            Assert.AreEqual("test-mst", client.MstInstanceName);
            Assert.AreEqual("test-correlation", client.CorrelationId);
            using JsonDocument json = JsonDocument.Parse(File.ReadAllText(outputPath));
            Assert.AreEqual(pipeOutput ? null : expectedSignature, json.RootElement.GetProperty("SignaturePath").GetString());
            CollectionAssert.AreEqual(Receipt, json.RootElement.GetProperty("TransparencyReceipt").GetBytesFromBase64());
            Assert.IsFalse(File.Exists(expectedSignature), "The factory must leave signature output to the normal sign command.");
            if (pipeOutput)
            {
                Assert.AreEqual(string.Empty, stdout.ToString());
            }
        }
        finally
        {
            Console.SetOut(originalOut);
            File.Delete(outputPath);
        }
    }

    [DataTestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task Sign_WithEmptyReceipt_FailsWithoutRegistrationJson(bool seekableReceipt)
    {
        using RSA rsa = RSA.Create(2048);
        using X509Certificate2 certificate = CreateCertificate(rsa);
        using ConfigurationManager configuration = CreateConfiguration();
        string outputPath = Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.json");
        configuration["output"] = outputPath;
        LocalSigningProvider provider = new(certificate, rsa, new RecordingTransparencyClient(Array.Empty<byte>(), seekableReceipt), configuration);

        CoseSigningException exception = await Assert.ThrowsExceptionAsync<CoseSigningException>(
            async () => await CreateFactory(provider).CreateCoseSign1MessageBytesAsync("payload"u8.ToArray(), provider));

        StringAssert.Contains(exception.Message, "empty transparency receipt");
        Assert.IsFalse(File.Exists(outputPath));
    }

    [TestMethod]
    public async Task Sign_WhenRegistrationFails_PreservesServiceExceptionAndDoesNotReturnStatement()
    {
        using RSA rsa = RSA.Create(2048);
        using X509Certificate2 certificate = CreateCertificate(rsa);
        using ConfigurationManager configuration = CreateConfiguration();
        RequestFailedException serviceFailure = new(503, "Full downstream service failure details.", "ServiceUnavailable", null);
        RecordingTransparencyClient client = new(Receipt) { Failure = serviceFailure };
        LocalSigningProvider provider = new(certificate, rsa, client, configuration);

        CoseSigningException exception = await Assert.ThrowsExceptionAsync<CoseSigningException>(
            async () => await CreateFactory(provider).CreateCoseSign1MessageBytesAsync("payload"u8.ToArray(), provider));

        Assert.AreSame(serviceFailure, exception.InnerException);
        Assert.IsNotNull(client.SubmittedData);
    }

    [DataTestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task Sign_RegistrationHonorsTimeoutAndCallerCancellation(bool cancelCaller)
    {
        using RSA rsa = RSA.Create(2048);
        using X509Certificate2 certificate = CreateCertificate(rsa);
        using ConfigurationManager configuration = CreateConfiguration();
        configuration["timeout"] = "1";
        using CancellationTokenSource cancellation = new();
        RecordingTransparencyClient client = new(Receipt) { WaitForCancellation = true };
        if (cancelCaller)
        {
            client.OnRegister = cancellation.Cancel;
        }

        LocalSigningProvider provider = new(certificate, rsa, client, configuration);

        CoseSigningException exception = await Assert.ThrowsExceptionAsync<CoseSigningException>(
            async () => await CreateFactory(provider).CreateCoseSign1MessageBytesAsync(
                "payload"u8.ToArray(), provider, cancellationToken: cancellation.Token));

        Assert.IsInstanceOfType<OperationCanceledException>(exception.InnerException);
        Assert.IsNotNull(client.SubmittedData);
    }

    private static ICoseSign1MessageFactory CreateFactory(AzureArtifactSigningMstSigningKeyProvider provider)
    {
        return new AzureArtifactSigningMstCertificateProviderPlugin().CreateMessageFactory(provider);
    }

    private static ConfigurationManager CreateConfiguration()
    {
        ConfigurationManager configuration = new();
        configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["aas-endpoint"] = "https://contoso.codesigning.azure.net/",
            ["aas-account-name"] = "test-account",
            ["aas-cert-profile-name"] = "test-profile",
            ["mst-instance-name"] = "test-mst",
            ["proxy-endpoint"] = "https://proxy.example.com/",
            ["correlation-id"] = "test-correlation",
        });
        return configuration;
    }

    private static X509Certificate2 CreateCertificate(RSA rsa)
    {
        CertificateRequest request = new("CN=MstProviderTest", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private sealed class LocalSigningProvider : AzureArtifactSigningMstSigningKeyProvider
    {
        private readonly RSA rsa;

        public LocalSigningProvider(X509Certificate2 certificate, RSA rsa, TransparencyClient client, IConfiguration configuration)
            : base(CreateSignContext(certificate), client, configuration, logger: null)
        {
            this.rsa = rsa;
        }

        protected override RSA? ProvideRSAKey(bool publicKey = false)
        {
            return this.rsa;
        }

        private static ISignContext CreateSignContext(X509Certificate2 certificate)
        {
            Mock<ISignContext> context = new();
            context.Setup(sign => sign.GetCertChain(It.IsAny<CancellationToken>())).Returns(new[] { certificate });
            context.Setup(sign => sign.GetSigningCertificate(It.IsAny<CancellationToken>())).Returns(certificate);
            return context.Object;
        }
    }

    private sealed class RecordingTransparencyClient(byte[] receipt, bool seekableReceipt = true) : TransparencyClient
    {
        public RequestFailedException? Failure { get; init; }
        public Action? OnRegister { get; set; }
        public bool WaitForCancellation { get; init; }
        public byte[]? SubmittedData { get; private set; }
        public string? AccountName { get; private set; }
        public string? CertificateProfileName { get; private set; }
        public string? MstInstanceName { get; private set; }
        public string? CorrelationId { get; private set; }

        public override async Task<Response<Stream>> RegisterTransparencyAsync(
            string codeSigningAccountName,
            string certificateProfileName,
            string mstInstanceName,
            Stream data,
            string xCorrelationId = null,
            CancellationToken cancellationToken = default)
        {
            using MemoryStream submitted = new();
            await data.CopyToAsync(submitted, cancellationToken);
            this.SubmittedData = submitted.ToArray();
            this.AccountName = codeSigningAccountName;
            this.CertificateProfileName = certificateProfileName;
            this.MstInstanceName = mstInstanceName;
            this.CorrelationId = xCorrelationId;
            this.OnRegister?.Invoke();
            if (this.WaitForCancellation)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            if (this.Failure is not null)
            {
                throw this.Failure;
            }

            MemoryStream stream = new(receipt, writable: false);
            if (seekableReceipt)
            {
                return Response.FromValue<Stream>(stream, Mock.Of<Response>());
            }

            Mock<Stream> nonSeekable = new() { CallBase = true };
            nonSeekable.SetupGet(value => value.CanRead).Returns(true);
            nonSeekable.SetupGet(value => value.CanSeek).Returns(false);
            nonSeekable.Setup(value => value.ReadAsync(It.IsAny<Memory<byte>>(), It.IsAny<CancellationToken>()))
                .Returns((Memory<byte> buffer, CancellationToken token) => stream.ReadAsync(buffer, token));
            nonSeekable.Setup(value => value.Close()).Callback(stream.Dispose);
            return Response.FromValue(nonSeekable.Object, Mock.Of<Response>());
        }
    }
}