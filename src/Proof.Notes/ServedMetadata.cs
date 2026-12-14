using System.Text.Json;

namespace Proof.Notes;

/// <param name="MetaData">The meta-data tree: objects, arrays and strings.</param>
/// <param name="UserData">The user data, if there is any to serve.</param>
/// <param name="NetworkData">The network document as written, a JSON object, if there is one to serve.</param>
public sealed record ServedMetadata(JsonElement MetaData, string? UserData, string? NetworkData)
{
    /// <summary>What is served, by the names in the notes: the instance ID, the meta-data, then the other documents.</summary>
    public IEnumerable<string> Names()
    {
        yield return "uuid";
        if (MetaData.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in MetaData.EnumerateObject())
            {
                yield return property.Name;
            }
        }

        if (UserData is not null)
        {
            yield return "user-data";
        }

        if (NetworkData is not null)
        {
            yield return "network-data";
        }
    }
}
