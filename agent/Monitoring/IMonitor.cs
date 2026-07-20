using EndpointAgent.Reporting;

namespace EndpointAgent.Monitoring;

/// <summary>
/// A monitoring rule that runs for the lifetime of the agent process and
/// reports alerts as it finds them. Each monitor owns its own loop/timer;
/// Program.cs just starts all of them and waits for cancellation.
/// </summary>
public interface IMonitor
{
    Task RunAsync(Func<Alert, CancellationToken, Task> report, CancellationToken ct);
}
