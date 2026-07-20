namespace CentralApi.Data;

/// <summary>
/// Wire/storage shape for an alert as the central API sees it. Matches the
/// agent's Reporting.Alert JSON shape closely on purpose (see that type's
/// doc comment for why they're still kept as separate types).
/// </summary>
public sealed class AlertRecord
{
    public long Id { get; init; }
    public required string HostId { get; init; }
    public required DateTimeOffset OccurredAt { get; init; }
    public required string AlertType { get; init; }
    public required string Severity { get; init; }
    public required string Details { get; init; }
    public string? ProcessName { get; init; }
    public string? FilePath { get; init; }
    public int? RemotePort { get; init; }
    public DateTimeOffset? ReceivedAt { get; init; }
}

/// <summary> Inbound payload shape from the agent (no Id/ReceivedAt yet). </summary>
public sealed class IncomingAlert
{
    public required string HostId { get; init; }
    public required DateTimeOffset OccurredAt { get; init; }
    public required string AlertType { get; init; }
    public required string Severity { get; init; }
    public required string Details { get; init; }
    public string? ProcessName { get; init; }
    public string? FilePath { get; init; }
    public int? RemotePort { get; init; }
}
