namespace EndpointAgent.Reporting;

public enum Severity
{
    Low,
    Medium,
    High
}

/// <summary>
/// One detection event, matching the shape the central API expects
/// (see central-api/Data/AlertRecord.cs and sql/schema.sql). Kept as a
/// separate type from AlertRecord deliberately: this is the agent's
/// outbound wire format, that's the API's storage format - they happen to
/// look alike today but they're allowed to diverge (e.g. the agent could
/// batch several alerts under one envelope later without the DB schema
/// needing to change).
/// </summary>
public sealed class Alert
{
    public required string HostId { get; init; }
    public required DateTimeOffset OccurredAt { get; init; }
    public required string AlertType { get; init; } // PROCESS_START, CONFIG_CHANGE, SUSPICIOUS_CONNECTION, NEW_LISTENING_PORT
    public required Severity Severity { get; init; }
    public required string Details { get; init; }
    public string? ProcessName { get; init; }
    public string? FilePath { get; init; }
    public int? RemotePort { get; init; }
}
