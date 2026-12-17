// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSignTool;

/// <summary>
/// Runs the shared signing command from the built-in CLI.
/// </summary>
public class SignCommand : SignCommandBase
{
    internal SignCommand()
    {
    }

    /// <summary>
    /// Initializes a signing command from parsed command-line arguments.
    /// </summary>
    /// <param name="provider">The parsed signing arguments.</param>
    public SignCommand(CommandLineConfigurationProvider provider)
        : base(provider)
    {
    }

    /// <summary>
    /// Gets signing help and the certificate providers discovered by the CLI.
    /// </summary>
    public static new string Usage =>
        SignCommandBase.Usage + GetCertificateProviderUsageString(CoseSignTool.CertificateProviderManager);

    /// <inheritdoc/>
    protected override ExitCode Fail(ExitCode errorCode, Exception? ex, string? message = null)
    {
        return CoseSignTool.Fail(errorCode, ex, message);
    }
}