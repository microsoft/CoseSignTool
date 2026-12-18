// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSign1.Transparent.Tests;

using System.Security.Cryptography;
using System.Security.Cryptography.Cose;
using System.Text;
using CoseSign1.Abstractions.Exceptions;
using CoseSign1.Abstractions.Interfaces;
using CoseSign1.Transparent.Extensions;
using Moq;

public class TransparentCoseSign1MessageFactoryTests
{
    private static readonly byte[] Receipt = { 0xD8, 0x63, 0x81, 0x01 };

    [TestCase("sync-memory-message", false)]
    [TestCase("sync-stream-message", true)]
    [TestCase("sync-memory-bytes", true)]
    [TestCase("sync-stream-bytes", false)]
    [TestCase("async-memory-message", true)]
    [TestCase("async-stream-message", false)]
    [TestCase("async-memory-bytes", false)]
    [TestCase("async-stream-bytes", true)]
    public async Task Create_RegistersCompleteSignatureOnceAndReturnsTransparentMessage(string entryPoint, bool embedPayload)
    {
        using RSA rsa = RSA.Create(2048);
        Mock<ICoseSigningKeyProvider> provider = CreateKeyProvider(rsa);
        RecordingTransparencyService service = new();
        TransparentCoseSign1MessageFactory factory = new(service);
        byte[] payload = Encoding.UTF8.GetBytes("transparent payload");
        using MemoryStream stream = new(payload);
        CoseSign1MessageSigningOptions options = new()
        {
            HashAlgorithm = HashAlgorithmName.SHA384,
            RsaSignaturePadding = RSASignaturePadding.Pkcs1,
        };
        const string ContentType = "application/example";

        ReadOnlyMemory<byte> result = entryPoint switch
        {
            "sync-memory-message" => factory.CreateCoseSign1Message(payload, provider.Object, embedPayload, ContentType, signingOptions: options).Encode(),
            "sync-stream-message" => factory.CreateCoseSign1Message(stream, provider.Object, embedPayload, ContentType, signingOptions: options).Encode(),
            "sync-memory-bytes" => factory.CreateCoseSign1MessageBytes(payload, provider.Object, embedPayload, ContentType, signingOptions: options),
            "sync-stream-bytes" => factory.CreateCoseSign1MessageBytes(stream, provider.Object, embedPayload, ContentType, signingOptions: options),
            "async-memory-message" => (await factory.CreateCoseSign1MessageAsync(payload, provider.Object, embedPayload, ContentType, signingOptions: options)).Encode(),
            "async-stream-message" => (await factory.CreateCoseSign1MessageAsync(stream, provider.Object, embedPayload, ContentType, signingOptions: options)).Encode(),
            "async-memory-bytes" => await factory.CreateCoseSign1MessageBytesAsync(payload, provider.Object, embedPayload, ContentType, signingOptions: options),
            _ => await factory.CreateCoseSign1MessageBytesAsync(stream, provider.Object, embedPayload, ContentType, signingOptions: options),
        };

        Assert.That(service.Calls, Is.EqualTo(1));
        CoseSign1Message submitted = CoseMessage.DecodeSign1(service.SubmittedStatement!);
        Assert.That(submitted.TryGetReceipts(out _), Is.False);
        Assert.That(embedPayload ? submitted.VerifyEmbedded(rsa) : submitted.VerifyDetached(rsa, payload), Is.True);
        CoseSign1Message final = CoseMessage.DecodeSign1(result.Span);
        Assert.That(final.TryGetReceipts(out List<byte[]>? receipts), Is.True);
        Assert.That(receipts!.Single(), Is.EqualTo(Receipt));
        Assert.That(final.ProtectedHeaders[CoseHeaderLabel.Algorithm].GetValueAsInt32(), Is.EqualTo(-258));
        Assert.That(final.ProtectedHeaders[CoseHeaderLabel.ContentType].GetValueAsString(), Is.EqualTo(ContentType));
        Assert.That(embedPayload ? final.VerifyEmbedded(rsa) : final.VerifyDetached(rsa, payload), Is.True);
    }

    [TestCase(false)]
    [TestCase(true)]
    public void Create_WhenRegistrationFails_PropagatesFailureInsteadOfReturningOrdinarySignature(bool asynchronous)
    {
        using RSA rsa = RSA.Create(2048);
        Mock<ICoseSigningKeyProvider> provider = CreateKeyProvider(rsa);
        CoseSigningException failure = new("Registration failed.");
        RecordingTransparencyService service = new() { Failure = failure };
        TransparentCoseSign1MessageFactory factory = new(service);
        byte[] payload = Encoding.UTF8.GetBytes("payload");

        CoseSigningException? exception = asynchronous
            ? Assert.ThrowsAsync<CoseSigningException>(async () => await factory.CreateCoseSign1MessageBytesAsync(payload, provider.Object))
            : Assert.Throws<CoseSigningException>(() => factory.CreateCoseSign1MessageBytes(payload, provider.Object));

        Assert.That(exception, Is.SameAs(failure));
        Assert.That(service.Calls, Is.EqualTo(1));
    }

    [Test]
    public void CreateAsync_PassesCallerCancellationToTransparencyService()
    {
        using RSA rsa = RSA.Create(2048);
        Mock<ICoseSigningKeyProvider> provider = CreateKeyProvider(rsa);
        using CancellationTokenSource cancellation = new();
        RecordingTransparencyService service = new() { OnRegister = cancellation.Cancel };
        TransparentCoseSign1MessageFactory factory = new(service);

        Assert.ThrowsAsync<OperationCanceledException>(async () => await factory.CreateCoseSign1MessageBytesAsync(
            Encoding.UTF8.GetBytes("payload"), provider.Object, cancellationToken: cancellation.Token));

        Assert.That(service.CancellationToken, Is.EqualTo(cancellation.Token));
    }

    private static Mock<ICoseSigningKeyProvider> CreateKeyProvider(RSA rsa)
    {
        Mock<ICoseSigningKeyProvider> provider = new(MockBehavior.Strict);
        provider.Setup(key => key.GetProtectedHeaders()).Returns(new CoseHeaderMap());
        provider.Setup(key => key.GetUnProtectedHeaders()).Returns(new CoseHeaderMap());
        provider.Setup(key => key.HashAlgorithm).Returns(HashAlgorithmName.SHA256);
        provider.Setup(key => key.GetRSAKey(It.IsAny<bool>())).Returns(rsa);
        return provider;
    }

    private sealed class RecordingTransparencyService : TransparencyService
    {
        public int Calls { get; private set; }
        public byte[]? SubmittedStatement { get; private set; }
        public Exception? Failure { get; init; }
        public Action? OnRegister { get; init; }
        public CancellationToken CancellationToken { get; private set; }

        protected override Task<CoseSign1Message> MakeTransparentCoreAsync(
            CoseSign1Message message, CancellationToken cancellationToken = default)
        {
            this.Calls++;
            this.CancellationToken = cancellationToken;
            this.SubmittedStatement = message.Encode();
            this.OnRegister?.Invoke();
            cancellationToken.ThrowIfCancellationRequested();
            if (this.Failure is not null)
            {
                return Task.FromException<CoseSign1Message>(this.Failure);
            }

            CoseSign1Message result = CoseMessage.DecodeSign1(this.SubmittedStatement);
            result.AddReceipts(new List<byte[]> { Receipt });
            return Task.FromResult(result);
        }
    }
}