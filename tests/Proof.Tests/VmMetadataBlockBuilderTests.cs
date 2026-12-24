using Proof.Notes;
using Proof.Refresher.Metadata;

namespace Proof.Tests;

public class VmMetadataBlockBuilderTests
{
    private const string InstanceId = "6f1c2a8e-0000-4000-8000-000000000001";

    private static VmIdentity Identity()
    {
        Assert.True(VmIdentity.TryCreate("acme", "web01.example.com", ["puppet", "ssh-ca"], out var identity, out _));
        return identity;
    }

    private static VmMetadataBlockBuilder Full() => new()
    {
        Identity = Identity(),
        MetaData = { new("hostname", "web01"), new("admin_pass", new BlockValue("hunter2", Sensitive: true)) },
        UserData = new BlockValue("#cloud-config\nusers:\n  - name: admin\n", Sensitive: true),
        NetworkData = "{\"links\": [], \"networks\": [], \"services\": []}",
    };

    [Fact]
    public void WritesABlockTheRefresherReadsBack()
    {
        var notes = Full().ApplyTo(null);
        var block = VmMetadataBlock.Find(notes)!;

        Assert.Equal(ProvisioningStatus.Pending, block.Provisioning);
        Assert.Equal(Identity(), block.Identity);
        Assert.Equal(2, block.SensitiveCount);

        var served = block.Serve(null);
        Assert.Equal("web01", served.MetaData.GetProperty("hostname").GetString());
        Assert.Equal("hunter2", served.MetaData.GetProperty("admin_pass").GetString());
        Assert.Equal("#cloud-config\nusers:\n  - name: admin\n", served.UserData);
        Assert.Equal("{\"links\": [], \"networks\": [], \"services\": []}", served.NetworkData);
    }

    [Fact]
    public void FinishingClearsWhatWasWrittenSensitive()
    {
        var finished = VmMetadataBlock.Find(Full().ApplyTo(null))!.Finish(ProvisioningStatus.Complete, InstanceId, DateTimeOffset.UnixEpoch);
        var block = VmMetadataBlock.Find(finished)!;

        Assert.Equal(0, block.SensitiveCount);
        Assert.DoesNotContain("hunter2", finished);
        Assert.Equal(Identity(), block.Identity);
    }

    [Fact]
    public void KeepsTheOperatorsTextAndTheirLineEndings()
    {
        var notes = Full().ApplyTo("Owner: web team\nTicket 42");

        Assert.StartsWith("Owner: web team\nTicket 42\n#proof-metadata-begin\n", notes);
        Assert.DoesNotContain("\r\n", notes);
    }

    [Fact]
    public void EmptyNotesGetHyperVManagersLineEndings() =>
        Assert.Equal($"#proof-metadata-begin\r\nprovisioning: pending\r\n#proof-metadata-end\r\n", new VmMetadataBlockBuilder().ApplyTo(""));

    [Fact]
    public void ReplacesAnExistingBlockAndNothingElse()
    {
        var before = "Owner: web team\r\n#proof-metadata-begin\r\nprovisioning: complete\r\n#proof-metadata-end\r\nAfter\r\n";
        var after = new VmMetadataBlockBuilder { MetaData = { new("hostname", "web02") } }.ApplyTo(before);

        Assert.Equal("Owner: web team\r\n#proof-metadata-begin\r\nmeta-data:\r\n  hostname: web02\r\nprovisioning: pending\r\n#proof-metadata-end\r\nAfter\r\n", after);
    }

    [Theory]
    [InlineData("yes")]
    [InlineData("012")]
    [InlineData("- not a list")]
    [InlineData("a: b")]
    [InlineData("#not-a-comment")]
    [InlineData(" leading space\nand two lines")]
    [InlineData("#proof-metadata-end")]
    public void ValuesComeBackAsWritten(string value)
    {
        var block = VmMetadataBlock.Find(new VmMetadataBlockBuilder { MetaData = { new("value", value) }, UserData = value }.ApplyTo(null))!;
        var served = block.Serve(null);

        Assert.Equal(value, served.MetaData.GetProperty("value").GetString());
        Assert.Equal(value, served.UserData);
    }

    [Fact]
    public void LineEndingsInAValueReadBackAsLf()
    {
        var notes = new VmMetadataBlockBuilder { UserData = "a\r\nb\r\n" }.ApplyTo(null);
        Assert.Equal("a\nb\n", VmMetadataBlock.Find(notes)!.Serve(null).UserData);
    }

    [Fact]
    public void RefusesAValueThatWouldNotReadBack() =>
        Assert.Throws<VmMetadataException>(() => new VmMetadataBlockBuilder { UserData = "a\u0085b" }.ApplyTo(null));

    [Fact]
    public void RefusesNotesHyperVWouldNotKeep()
    {
        var builder = new VmMetadataBlockBuilder { UserData = new string('x', VmMetadataBlockBuilder.MaxNotesLength) };
        Assert.Contains("32768", Assert.Throws<VmMetadataException>(() => builder.ApplyTo(null)).Message);
    }

    [Fact]
    public void RefusesInvalidMetaData() =>
        Assert.Throws<VmMetadataException>(() => new VmMetadataBlockBuilder { MetaData = { new("uuid", "x") } }.ApplyTo(null));

    [Fact]
    public void RefusesToReplaceABlockItCannotRead() =>
        Assert.Throws<VmMetadataException>(() => new VmMetadataBlockBuilder().ApplyTo("#proof-metadata-begin\nnot: [valid\n#proof-metadata-end\n"));

    [Fact]
    public void ServedNamesStillWorkThroughTheResponse() =>
        Assert.Equal(new[] { "uuid", "hostname" }, MetadataResponses.ServedNames(MetadataResponses.Basic(InstanceId, "web01")));
}
