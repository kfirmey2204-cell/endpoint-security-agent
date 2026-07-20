using System.Diagnostics;
using EndpointAgent.Config;
using EndpointAgent.Reporting;

namespace EndpointAgent.Monitoring;

/// <summary>
/// Polls the process table and reports new processes since the last poll
/// that either match a known-bad name (ProcessBlocklist - same "small,
/// explicit list to demonstrate the pattern, not a real ruleset" caveat as
/// Project 1's signature rule) or that launched from a directory commonly
/// used for staging malware (temp/downloads-style paths).
///
/// Polling rather than subscribing to native OS process-creation events
/// (ETW on Windows, netlink/eBPF on Linux) is a deliberate v1 simplification:
/// it's cross-platform with zero extra dependencies and no elevated
/// privileges required, at the cost of a several-second detection lag and
/// the possibility of missing a process that starts and exits between polls.
/// See README for the native-event-based version as a follow-up.
/// </summary>
public sealed class ProcessMonitor : IMonitor
{
    private readonly AgentConfig _config;
    private static readonly string[] SuspiciousPathFragments =
    {
        "/tmp/", "/var/tmp/", "\\Temp\\", "\\AppData\\Local\\Temp\\", "\\Downloads\\"
    };

    public ProcessMonitor(AgentConfig config)
    {
        _config = config;
    }

    public async Task RunAsync(Func<Alert, CancellationToken, Task> report, CancellationToken ct)
    {
        var blocklist = new HashSet<string>(_config.ProcessBlocklist, StringComparer.OrdinalIgnoreCase);
        var seenPids = new HashSet<int>(SnapshotPids());

        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromSeconds(_config.ProcessPollIntervalSeconds), ct);

            Process[] current;
            try
            {
                current = Process.GetProcesses();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[process-monitor] failed to enumerate processes: {ex.Message}");
                continue;
            }

            var currentPids = new HashSet<int>();
            foreach (var proc in current)
            {
                currentPids.Add(proc.Id);
                if (seenPids.Contains(proc.Id))
                {
                    continue; // already seen, not a new process
                }

                await InspectNewProcessAsync(proc, blocklist, report, ct);
            }

            seenPids.Clear();
            seenPids.UnionWith(currentPids);

            foreach (var proc in current)
            {
                proc.Dispose();
            }
        }
    }

    private async Task InspectNewProcessAsync(
        Process proc,
        HashSet<string> blocklist,
        Func<Alert, CancellationToken, Task> report,
        CancellationToken ct)
    {
        string name = SafeGetName(proc);
        string? path = SafeGetPath(proc);

        bool nameIsBlocklisted = blocklist.Contains(name);
        bool pathLooksSuspicious = path is not null
            && SuspiciousPathFragments.Any(fragment => path.Contains(fragment, StringComparison.OrdinalIgnoreCase));

        if (!nameIsBlocklisted && !pathLooksSuspicious)
        {
            return; // ordinary new process, not alert-worthy for v1
        }

        var severity = nameIsBlocklisted ? Severity.High : Severity.Medium;
        string reason = nameIsBlocklisted
            ? $"process name '{name}' matches the known-bad blocklist"
            : $"process launched from a commonly-abused staging path: {path}";

        var alert = new Alert
        {
            HostId = _config.ResolvedHostId,
            OccurredAt = DateTimeOffset.UtcNow,
            AlertType = "PROCESS_START",
            Severity = severity,
            Details = $"New process pid={proc.Id} name='{name}' - {reason}",
            ProcessName = name,
            FilePath = path
        };

        await report(alert, ct);
    }

    private static IEnumerable<int> SnapshotPids()
    {
        Process[] procs;
        try
        {
            procs = Process.GetProcesses();
        }
        catch
        {
            return Array.Empty<int>();
        }

        var pids = procs.Select(p => p.Id).ToArray();
        foreach (var p in procs) p.Dispose();
        return pids;
    }

    private static string SafeGetName(Process proc)
    {
        try { return proc.ProcessName; }
        catch { return "<unknown>"; }
    }

    private static string? SafeGetPath(Process proc)
    {
        // MainModule access requires matching-privilege access to the target
        // process and throws for many system/other-user processes - that's
        // expected and not itself suspicious, so we just treat it as unknown.
        try { return proc.MainModule?.FileName; }
        catch { return null; }
    }
}
