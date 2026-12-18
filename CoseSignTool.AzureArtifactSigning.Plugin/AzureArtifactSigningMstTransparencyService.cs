// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSignTool.AzureArtifactSigning.Plugin;

using System.Security.Cryptography.Cose;
using Azure;
using Azure.ArtifactSigning.MST;
using CoseSign1.Transparent;
using CoseSign1.Transparent.Extensions;
using CoseSignTool.Abstractions;
using Microsoft.Extensions.Configuration;

/// <summary>
/// Registers statements through the Artifact Signing MST proxy and attaches its receipts.
/// </summary>
internal sealed class AzureArtifactSigningMstTransparencyService : TransparencyService
{
    private readonly TransparencyClient client;
    private readonly string accountName;
    private readonly string certificateProfileName;
    private readonly string mstInstanceName;
    private readonly string? correlationId;
    private readonly IPluginLogger logger;

    internal AzureArtifactSigningMstTransparencyService(TransparencyClient client, IConfiguration configuration, IPluginLogger logger)
    {
        this.client = client;
        this.accountName = configuration["aas-account-name"]!;
        this.certificateProfileName = configuration["aas-cert-profile-name"]!;
        this.mstInstanceName = configuration["mst-instance-name"]!;
        this.correlationId = configuration["correlation-id"];
        this.logger = logger;
    }

    internal byte[]? Receipt { get; private set; }

    /// <inheritdoc/>
    protected override async Task<CoseSign1Message> MakeTransparentCoreAsync(
        CoseSign1Message message,
        CancellationToken cancellationToken = default)
    {
        this.logger.LogInformation("Registering the generated COSE statement with MST through Azure Artifact Signing...");
        using Stream statementStream = BinaryData.FromBytes(message.Encode()).ToStream();
        Response<Stream> response = await this.client.RegisterTransparencyAsync(
            this.accountName,
            this.certificateProfileName,
            this.mstInstanceName,
            statementStream,
            this.correlationId,
            cancellationToken).ConfigureAwait(false);

        byte[] receipt;
        await using (Stream receiptStream = response.Value)
        {
            if (receiptStream.CanSeek)
            {
                receipt = new byte[checked((int)(receiptStream.Length - receiptStream.Position))];
                await receiptStream.ReadExactlyAsync(receipt, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                using MemoryStream buffer = new();
                await receiptStream.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
                receipt = buffer.ToArray();
            }
        }

        if (receipt.Length == 0)
        {
            throw new InvalidOperationException("Azure Artifact Signing returned an empty transparency receipt.");
        }

        message.AddReceipts(new List<byte[]> { receipt });
        this.Receipt = receipt;
        return message;
    }
}