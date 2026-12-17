// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

extern alias IdentityAlias;

namespace CoseSignTool.AzureArtifactSigning.Plugin;

using System.Security.Cryptography.Cose;
using System.Text.Json;
using Azure;
using Azure.ArtifactSigning.MST;
using Azure.Developer.ArtifactSigning.CryptoProvider.Interfaces;
using CoseSign1.Abstractions.Exceptions;
using CoseSign1.Abstractions.Interfaces;
using CoseSign1.Certificates.AzureArtifactSigning;
using CoseSign1.Transparent.Extensions;
using CoseSignTool.Abstractions;
using Microsoft.Extensions.Configuration;
using AuthenticationFailedException = IdentityAlias::Azure.Identity.AuthenticationFailedException;

/// <summary>
/// Uses the existing Artifact Signing key provider, then attaches an MST receipt to the completed statement.
/// </summary>
internal class AzureArtifactSigningMstSigningKeyProvider :
    AzureArtifactSigningCoseSigningKeyProvider, ICoseSign1MessageProcessor
{
    private static readonly JsonSerializerOptions ResultJsonOptions = new() { WriteIndented = true };
    private readonly TransparencyClient client;
    private readonly IPluginLogger logger;
    private readonly string accountName;
    private readonly string certificateProfileName;
    private readonly string mstInstanceName;
    private readonly string? correlationId;
    private readonly string? outputPath;
    private readonly string? payloadPath;
    private readonly string? signaturePath;
    private readonly int timeoutSeconds;

    internal AzureArtifactSigningMstSigningKeyProvider(
        ISignContext signContext,
        TransparencyClient client,
        IConfiguration configuration,
        IPluginLogger? logger)
        : base(signContext)
    {
        this.client = client;
        this.accountName = GetRequiredValue(configuration, "aas-account-name");
        this.certificateProfileName = GetRequiredValue(configuration, "aas-cert-profile-name");
        this.mstInstanceName = GetRequiredValue(configuration, "mst-instance-name");
        this.correlationId = configuration["correlation-id"];
        this.outputPath = string.IsNullOrWhiteSpace(configuration["output"])
            ? null : Path.GetFullPath(configuration["output"]!);
        this.payloadPath = string.IsNullOrEmpty(configuration["PayloadFile"])
            ? null : Path.GetFullPath(configuration["PayloadFile"]!);
        bool pipeOutput = bool.TryParse(configuration["PipeOutput"], out bool pipe) && pipe;
        string? signaturePath = configuration["SignatureFile"];
        this.signaturePath = pipeOutput ? null
            : !string.IsNullOrEmpty(signaturePath) ? Path.GetFullPath(signaturePath)
            : this.payloadPath is not null ? $"{this.payloadPath}.cose" : null;
        StringComparison pathComparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (this.outputPath is not null
            && (string.Equals(this.outputPath, this.payloadPath, pathComparison)
                || string.Equals(this.outputPath, this.signaturePath, pathComparison)))
        {
            throw new ArgumentException(
                "The registration result (--output) must be separate from the payload and signature files.",
                nameof(configuration));
        }

        this.logger = logger ?? new ConsolePluginLogger(pipeOutput ? LogLevel.Quiet : LogLevel.Normal);
        if (!int.TryParse(configuration["timeout"] ?? "60", out this.timeoutSeconds)
            || this.timeoutSeconds <= 0 || this.timeoutSeconds > uint.MaxValue / 1000)
        {
            throw new ArgumentException("The MST timeout (--timeout) must be a positive integer within the supported timer range.", nameof(configuration));
        }
    }

    /// <inheritdoc/>
    public async Task<ReadOnlyMemory<byte>> ProcessSignatureAsync(
        ReadOnlyMemory<byte> statement,
        CancellationToken cancellationToken = default)
    {
        using CancellationTokenSource timeoutCts = new(TimeSpan.FromSeconds(this.timeoutSeconds));
        using CancellationTokenSource linkedCts =
            CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);
        CancellationToken token = linkedCts.Token;
        try
        {
            token.ThrowIfCancellationRequested();
            this.logger.LogInformation("Registering the signed statement with MST through Azure Artifact Signing...");
            using Stream statementStream = BinaryData.FromBytes(statement).ToStream();
            Response<Stream> response = await this.client.RegisterTransparencyAsync(
                this.accountName,
                this.certificateProfileName,
                this.mstInstanceName,
                statementStream,
                this.correlationId,
                token).ConfigureAwait(false);

            byte[] receipt;
            await using (Stream receiptStream = response.Value)
            {
                if (receiptStream.CanSeek)
                {
                    receipt = new byte[checked((int)(receiptStream.Length - receiptStream.Position))];
                    await receiptStream.ReadExactlyAsync(receipt, token).ConfigureAwait(false);
                }
                else
                {
                    using MemoryStream buffer = new();
                    await receiptStream.CopyToAsync(buffer, token).ConfigureAwait(false);
                    receipt = buffer.ToArray();
                }
            }

            if (receipt.Length == 0)
            {
                throw new CoseSigningException("Azure Artifact Signing returned an empty transparency receipt.");
            }

            CoseSign1Message transparentStatement = CoseMessage.DecodeSign1(statement.Span);
            transparentStatement.AddReceipts(new List<byte[]> { receipt });
            byte[] finalStatement = transparentStatement.Encode();
            if (!string.IsNullOrWhiteSpace(this.outputPath))
            {
                var result = new
                {
                    AccountName = this.accountName,
                    CertificateProfileName = this.certificateProfileName,
                    MstInstanceName = this.mstInstanceName,
                    PayloadPath = this.payloadPath,
                    SignaturePath = this.signaturePath,
                    RegistrationTime = DateTime.UtcNow,
                    TransparencyReceipt = receipt,
                };
                await using FileStream resultStream = new(
                    this.outputPath,
                    new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Options = FileOptions.Asynchronous });
                await JsonSerializer.SerializeAsync(resultStream, result, ResultJsonOptions, token).ConfigureAwait(false);
            }

            token.ThrowIfCancellationRequested();
            return finalStatement;
        }
        catch (Exception ex) when (ex is RequestFailedException or AuthenticationFailedException
            or IOException or UnauthorizedAccessException or OperationCanceledException)
        {
            throw new CoseSigningException("MST registration did not complete successfully.", ex);
        }
    }

    private static string GetRequiredValue(IConfiguration configuration, string name)
    {
        string? value = configuration[name];
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ArgumentException($"The --{name} option is required.", nameof(configuration));
        }

        return value;
    }
}