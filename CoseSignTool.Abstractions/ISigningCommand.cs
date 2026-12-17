// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSignTool.Abstractions;

using CoseSign1.Abstractions.Interfaces;

/// <summary>
/// Runs the host's sign command, processing its signature before the host writes the final output.
/// </summary>
/// <param name="defaultSigningKeyProvider">The provider to use when no signing source was explicitly selected.</param>
/// <param name="processSignatureAsync">Processes the signed statement, for example by registering and embedding a receipt.</param>
/// <param name="cancellationToken">Token to cancel signing and processing.</param>
/// <returns>The exit code from signing, processing, and writing the final signature.</returns>
public delegate Task<PluginExitCode> SignCommandHandler(
    ICoseSigningKeyProvider defaultSigningKeyProvider,
    Func<ReadOnlyMemory<byte>, CancellationToken, Task<ReadOnlyMemory<byte>>> processSignatureAsync,
    CancellationToken cancellationToken);

/// <summary>
/// A plugin operation that inherits the host's signing arguments and signing pipeline.
/// </summary>
public interface ISigningCommand : IPluginCommand
{
    /// <summary>
    /// Executes the operation using the host's signing implementation.
    /// </summary>
    /// <param name="configuration">Normalized signing and plugin options.</param>
    /// <param name="signAsync">The host's signing pipeline, including final signature output.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    /// <returns>The operation's exit code.</returns>
    Task<PluginExitCode> ExecuteAsync(
        IConfiguration configuration,
        SignCommandHandler signAsync,
        CancellationToken cancellationToken = default);
}