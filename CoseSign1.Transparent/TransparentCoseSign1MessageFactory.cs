// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSign1.Transparent;

using System;
using System.IO;
using System.Security.Cryptography.Cose;
using System.Threading;
using System.Threading.Tasks;
using CoseSign1.Abstractions.Interfaces;
using CoseSign1.Interfaces;

/// <summary>
/// Creates ordinary COSE signatures, then makes them transparent before returning them.
/// </summary>
public sealed class TransparentCoseSign1MessageFactory : ICoseSign1MessageFactory
{
    private readonly CoseSign1MessageFactory signingFactory = new();
    private readonly TransparencyService transparencyService;

    /// <summary>
    /// Initializes a factory that applies the supplied transparency service after signing.
    /// </summary>
    /// <param name="transparencyService">The service responsible for registration and receipt attachment.</param>
    /// <exception cref="ArgumentNullException">The transparency service is null.</exception>
    public TransparentCoseSign1MessageFactory(TransparencyService transparencyService)
    {
        this.transparencyService = transparencyService ?? throw new ArgumentNullException(nameof(transparencyService));
    }

    /// <inheritdoc/>
    public CoseSign1Message CreateCoseSign1Message(
        ReadOnlyMemory<byte> payload,
        ICoseSigningKeyProvider signingKeyProvider,
        bool embedPayload = false,
        string contentType = Constants.DEFAULT_CONTENT_TYPE,
        ICoseHeaderExtender? headerExtender = null,
        CoseSign1MessageSigningOptions? signingOptions = null)
    {
        CoseSign1Message message = this.signingFactory.CreateCoseSign1Message(
            payload, signingKeyProvider, embedPayload, contentType, headerExtender, signingOptions);
        return this.MakeTransparent(message);
    }

    /// <inheritdoc/>
    public CoseSign1Message CreateCoseSign1Message(
        Stream payload,
        ICoseSigningKeyProvider signingKeyProvider,
        bool embedPayload = false,
        string contentType = Constants.DEFAULT_CONTENT_TYPE,
        ICoseHeaderExtender? headerExtender = null,
        CoseSign1MessageSigningOptions? signingOptions = null)
    {
        CoseSign1Message message = this.signingFactory.CreateCoseSign1Message(
            payload, signingKeyProvider, embedPayload, contentType, headerExtender, signingOptions);
        return this.MakeTransparent(message);
    }

    /// <inheritdoc/>
    public ReadOnlyMemory<byte> CreateCoseSign1MessageBytes(
        ReadOnlyMemory<byte> payload,
        ICoseSigningKeyProvider signingKeyProvider,
        bool embedPayload = false,
        string contentType = Constants.DEFAULT_CONTENT_TYPE,
        ICoseHeaderExtender? headerExtender = null,
        CoseSign1MessageSigningOptions? signingOptions = null)
    {
        return this.CreateCoseSign1Message(
            payload, signingKeyProvider, embedPayload, contentType, headerExtender, signingOptions).Encode();
    }

    /// <inheritdoc/>
    public ReadOnlyMemory<byte> CreateCoseSign1MessageBytes(
        Stream payload,
        ICoseSigningKeyProvider signingKeyProvider,
        bool embedPayload = false,
        string contentType = Constants.DEFAULT_CONTENT_TYPE,
        ICoseHeaderExtender? headerExtender = null,
        CoseSign1MessageSigningOptions? signingOptions = null)
    {
        return this.CreateCoseSign1Message(
            payload, signingKeyProvider, embedPayload, contentType, headerExtender, signingOptions).Encode();
    }

    /// <inheritdoc/>
    public async Task<CoseSign1Message> CreateCoseSign1MessageAsync(
        ReadOnlyMemory<byte> payload,
        ICoseSigningKeyProvider signingKeyProvider,
        bool embedPayload = false,
        string contentType = Constants.DEFAULT_CONTENT_TYPE,
        ICoseHeaderExtender? headerExtender = null,
        CancellationToken cancellationToken = default,
        CoseSign1MessageSigningOptions? signingOptions = null)
    {
        CoseSign1Message message = await this.signingFactory.CreateCoseSign1MessageAsync(
            payload, signingKeyProvider, embedPayload, contentType, headerExtender, cancellationToken, signingOptions).ConfigureAwait(false);
        return await this.transparencyService.MakeTransparentAsync(message, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async Task<CoseSign1Message> CreateCoseSign1MessageAsync(
        Stream payload,
        ICoseSigningKeyProvider signingKeyProvider,
        bool embedPayload = false,
        string contentType = Constants.DEFAULT_CONTENT_TYPE,
        ICoseHeaderExtender? headerExtender = null,
        CancellationToken cancellationToken = default,
        CoseSign1MessageSigningOptions? signingOptions = null)
    {
        CoseSign1Message message = await this.signingFactory.CreateCoseSign1MessageAsync(
            payload, signingKeyProvider, embedPayload, contentType, headerExtender, cancellationToken, signingOptions).ConfigureAwait(false);
        return await this.transparencyService.MakeTransparentAsync(message, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async Task<ReadOnlyMemory<byte>> CreateCoseSign1MessageBytesAsync(
        ReadOnlyMemory<byte> payload,
        ICoseSigningKeyProvider signingKeyProvider,
        bool embedPayload = false,
        string contentType = Constants.DEFAULT_CONTENT_TYPE,
        ICoseHeaderExtender? headerExtender = null,
        CancellationToken cancellationToken = default,
        CoseSign1MessageSigningOptions? signingOptions = null)
    {
        CoseSign1Message message = await this.CreateCoseSign1MessageAsync(
            payload, signingKeyProvider, embedPayload, contentType, headerExtender, cancellationToken, signingOptions).ConfigureAwait(false);
        return message.Encode();
    }

    /// <inheritdoc/>
    public async Task<ReadOnlyMemory<byte>> CreateCoseSign1MessageBytesAsync(
        Stream payload,
        ICoseSigningKeyProvider signingKeyProvider,
        bool embedPayload = false,
        string contentType = Constants.DEFAULT_CONTENT_TYPE,
        ICoseHeaderExtender? headerExtender = null,
        CancellationToken cancellationToken = default,
        CoseSign1MessageSigningOptions? signingOptions = null)
    {
        CoseSign1Message message = await this.CreateCoseSign1MessageAsync(
            payload, signingKeyProvider, embedPayload, contentType, headerExtender, cancellationToken, signingOptions).ConfigureAwait(false);
        return message.Encode();
    }

    private CoseSign1Message MakeTransparent(CoseSign1Message message)
    {
        return Task.Run(() => this.transparencyService.MakeTransparentAsync(message))
            .ConfigureAwait(false).GetAwaiter().GetResult();
    }
}