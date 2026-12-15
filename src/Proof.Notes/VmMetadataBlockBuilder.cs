using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace Proof.Notes;

/// <summary>A value to write into a block, and whether it is cleared from the notes once provisioning finishes.</summary>
public readonly record struct BlockValue(string Value, bool Sensitive = false)
{
    public static implicit operator BlockValue(string value) => new(value);
}

/// <summary>
/// Writes a metadata block for a VM that is to be provisioned. The result is read back with
/// <see cref="VmMetadataBlock.Find"/> before it is returned, so whatever this writes, the refresher accepts.
/// </summary>
public sealed class VmMetadataBlockBuilder
{
    /// <summary>The most characters Hyper-V keeps in a VM's notes.</summary>
    public const int MaxNotesLength = 32768;

    public VmIdentity? Identity { get; set; }

    /// <summary>OpenStack meta-data, such as <c>hostname</c> or <c>admin_pass</c>, in the order it is written.</summary>
    public IList<KeyValuePair<string, BlockValue>> MetaData { get; } = [];

    public BlockValue? UserData { get; set; }

    /// <summary>OpenStack's network_data.json.</summary>
    public BlockValue? NetworkData { get; set; }

    /// <summary>
    /// <paramref name="notes"/> with this block in place of the one they hold, or after them if they hold none. Text
    /// outside the markers is kept as it is. A new block is pending, so the guest is served everything in it.
    /// </summary>
    /// <exception cref="VmMetadataException">
    /// The notes hold a block that cannot be read, the result would not read back as this block, or it would not fit
    /// in a VM's notes.
    /// </exception>
    public string ApplyTo(string? notes)
    {
        notes ??= "";
        var newline = notes.Contains('\n') && !notes.Contains("\r\n", StringComparison.Ordinal) ? "\n" : "\r\n";
        var body = Yaml(newline);

        string result;
        if (VmMetadataBlock.Find(notes) is { } existing)
        {
            result = existing.WithBody(body);
        }
        else
        {
            var separator = notes.Length == 0 || notes.EndsWith('\n') ? "" : newline;
            result = $"{notes}{separator}{VmMetadataBlock.BeginMarker}{newline}{body}{VmMetadataBlock.EndMarker}{newline}";
        }

        if (result.Length > MaxNotesLength)
        {
            throw new VmMetadataException($"The notes would be {result.Length} characters, more than the {MaxNotesLength} Hyper-V keeps.");
        }

        var check = VmMetadataBlock.Find(result);
        if (check is null || check.Provisioning != ProvisioningStatus.Pending || !Equals(check.Identity, Identity) || check.SensitiveCount != SensitiveCount || !ReadsBack(check.Serve(null)))
        {
            throw new VmMetadataException("Writing the block did not leave the expected YAML, so the notes were not changed.");
        }

        return result;
    }

    /// <summary>YAML reads every line break as LF, so values are compared with theirs made LF too.</summary>
    private bool ReadsBack(ServedMetadata served)
    {
        static string? Lf(string? value) => value?.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');

        var metaData = served.MetaData.EnumerateObject().ToList();
        return metaData.Count == MetaData.Count
            && metaData.Zip(MetaData).All(p => p.First.Name == p.Second.Key && p.First.Value.GetString() == Lf(p.Second.Value.Value))
            && served.UserData == Lf(UserData?.Value)
            && served.NetworkData == Lf(NetworkData?.Value);
    }

    private int SensitiveCount =>
        MetaData.Count(m => m.Value.Sensitive) + (UserData?.Sensitive == true ? 1 : 0) + (NetworkData?.Sensitive == true ? 1 : 0);

    private string Yaml(string newline)
    {
        var writer = new StringWriter { NewLine = newline };
        var emitter = new Emitter(writer, new EmitterSettings().WithNewLine(newline));
        emitter.Emit(new StreamStart());
        emitter.Emit(new DocumentStart(null, null, isImplicit: true));
        emitter.Emit(new MappingStart());

        if (Identity is not null)
        {
            Scalar(emitter, "identity");
            emitter.Emit(new MappingStart());
            Scalar(emitter, "tenant");
            Scalar(emitter, Identity.Tenant);
            Scalar(emitter, "assigned-id");
            Scalar(emitter, Identity.AssignedId);
            Scalar(emitter, "security-tags");
            emitter.Emit(new SequenceStart(AnchorName.Empty, TagName.Empty, isImplicit: true, SequenceStyle.Flow));
            foreach (var tag in Identity.SecurityTags)
            {
                Scalar(emitter, tag);
            }

            emitter.Emit(new SequenceEnd());
            emitter.Emit(new MappingEnd());
        }

        if (MetaData.Count > 0)
        {
            Scalar(emitter, "meta-data");
            emitter.Emit(new MappingStart());
            foreach (var (key, value) in MetaData)
            {
                Scalar(emitter, key);
                Value(emitter, value);
            }

            emitter.Emit(new MappingEnd());
        }

        if (UserData is { } userData)
        {
            Scalar(emitter, "user-data");
            Value(emitter, userData);
        }

        if (NetworkData is { } networkData)
        {
            Scalar(emitter, "network-data");
            Value(emitter, networkData);
        }

        Scalar(emitter, "provisioning");
        Scalar(emitter, ProvisioningStatus.Pending);

        emitter.Emit(new MappingEnd());
        emitter.Emit(new DocumentEnd(isImplicit: true));
        emitter.Emit(new StreamEnd());

        var yaml = writer.ToString();
        return yaml.EndsWith(newline, StringComparison.Ordinal) ? yaml : yaml + newline;
    }

    private static void Scalar(IEmitter emitter, string value) => emitter.Emit(new Scalar(value));

    /// <summary>Several lines go in a literal block so the notes stay readable in Hyper-V Manager.</summary>
    private static void Value(IEmitter emitter, BlockValue value)
    {
        var tag = value.Sensitive ? new TagName(VmMetadataBlock.SensitiveTag) : TagName.Empty;
        var style = value.Value.Contains('\n') ? ScalarStyle.Literal : ScalarStyle.Any;
        emitter.Emit(new Scalar(AnchorName.Empty, tag, value.Value, style, isPlainImplicit: !value.Sensitive, isQuotedImplicit: !value.Sensitive));
    }
}
