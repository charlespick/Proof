# Proof.Notes

Reads and writes the [Proof](https://github.com/charlespick/Proof) metadata block in a Hyper-V VM's notes: the instance metadata cloud-init and Cloudbase-Init are served, the VM's workload identity, and its provisioning status. It applies the same rules as the Proof refresher, because the refresher uses it too, so a block this library writes is one the refresher accepts.

The block is YAML between `#proof-metadata-begin` and `#proof-metadata-end`. Everything outside the markers belongs to the operator and is kept as it is. See Proof's [refresher documentation](https://github.com/charlespick/Proof/blob/main/docs/refresher.md) for what the block may hold.

## Writing a block

```csharp
using Proof.Notes;

if (!VmIdentity.TryCreate("acme", "web01.example.com", ["puppet"], out var identity, out var problem))
{
    throw new ArgumentException(problem);
}

var builder = new VmMetadataBlockBuilder
{
    Identity = identity,
    MetaData = { new("hostname", "web01"), new("admin_pass", new BlockValue(password, Sensitive: true)) },
    UserData = new BlockValue(cloudConfig, Sensitive: true),
    NetworkData = networkDataJson,
};

string notes = builder.ApplyTo(currentNotes);
```

`ApplyTo` replaces the block in the notes, or adds one after them, and throws `VmMetadataException` if the result would not read back as written or would not fit in a VM's notes. Sensitive values are cleared from the notes when the guest reports that provisioning finished.

## Reading a block

```csharp
if (VmMetadataBlock.Find(notes) is { } block)
{
    Console.WriteLine($"{block.Provisioning}, {block.Identity}");
}
```

`Find` returns null for notes without a block and throws `VmMetadataException` for a block the refresher would refuse. Exception messages never quote a value from the notes, so they are safe to log.
