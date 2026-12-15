using Proof.Notes;
using Proof.Shared;

namespace Proof.Refresher.Metadata;

public static class MetadataResponses
{
    public static MetadataResponse ToResponse(this VmMetadataBlock block, string instanceId, string? defaultHostname) =>
        Ok(instanceId, block.Provisioning, block.Serve(defaultHostname));

    /// <summary>What a VM whose notes have no block is served: what Hyper-V knows about it, and nothing from the notes.</summary>
    public static MetadataResponse Basic(string instanceId, string? defaultHostname) =>
        Ok(instanceId, ProvisioningStatus.None, VmMetadataBlock.ServeWithoutBlock(defaultHostname));

    /// <summary>What <paramref name="response"/> serves, by the names in the notes.</summary>
    public static IEnumerable<string> ServedNames(MetadataResponse response) =>
        new ServedMetadata(response.MetaData ?? default, response.UserData, response.NetworkData).Names();

    private static MetadataResponse Ok(string instanceId, string provisioning, ServedMetadata served) =>
        new(MetadataResponseStatus.Ok, instanceId, provisioning, served.MetaData, served.UserData, served.NetworkData);
}
