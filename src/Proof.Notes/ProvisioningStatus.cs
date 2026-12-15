namespace Proof.Notes;

/// <summary>Where a VM's provisioning stands, as its notes record it.</summary>
public static class ProvisioningStatus
{
    public const string Pending = "pending";
    public const string Complete = "complete";
    public const string Failed = "failed";

    /// <summary>The VM's notes hold no block, so there is no status to report.</summary>
    public const string None = "none";

    public static bool IsFinishResult(string? value) => value is Complete or Failed;
}
