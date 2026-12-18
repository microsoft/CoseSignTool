// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSignTool.Abstractions;

using CoseSign1.Interfaces;

/// <summary>
/// Optional signing-key-provider capability for supplying the factory used for a signing operation.
/// </summary>
public interface ICoseSign1MessageFactoryProvider
{
    /// <summary>
    /// Creates the message factory to use with this signing key provider.
    /// </summary>
    /// <returns>The factory responsible for creating the final message.</returns>
    ICoseSign1MessageFactory CreateMessageFactory();
}