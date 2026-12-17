// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSign1.Abstractions.Interfaces;

using System;
using System.Threading;
using System.Threading.Tasks;

/// <summary>
/// Optional signing-key-provider capability for processing a complete signed statement before it is returned.
/// </summary>
public interface ICoseSign1MessageProcessor
{
    /// <summary>
    /// Processes the signed statement, for example by registering it and attaching a transparency receipt.
    /// </summary>
    /// <param name="statement">The complete, encoded COSE Sign1 statement.</param>
    /// <param name="cancellationToken">Token to cancel processing.</param>
    /// <returns>The final encoded statement. Failures must throw rather than return the unprocessed statement.</returns>
    Task<ReadOnlyMemory<byte>> ProcessSignatureAsync(
        ReadOnlyMemory<byte> statement,
        CancellationToken cancellationToken = default);
}