// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

namespace CoseSignTool.AzureArtifactSigning.Plugin;

using Azure.ArtifactSigning.MST;
using Azure.Developer.ArtifactSigning.CryptoProvider.Interfaces;
using CoseSign1.Certificates.AzureArtifactSigning;
using CoseSign1.Transparent;
using CoseSignTool.Abstractions;
using Microsoft.Extensions.Configuration;

/// <summary>
/// Reuses Artifact Signing and retains its matching transparency service.
/// </summary>
internal class AzureArtifactSigningMstSigningKeyProvider : AzureArtifactSigningCoseSigningKeyProvider
{
    internal TransparencyService TransparencyService { get; }

    internal AzureArtifactSigningMstSigningKeyProvider(
        ISignContext signContext,
        TransparencyClient client,
        IConfiguration configuration,
        IPluginLogger? logger)
        : base(signContext)
    {
        this.TransparencyService = new AzureArtifactSigningMstTransparencyService(client, configuration, logger);
    }
}