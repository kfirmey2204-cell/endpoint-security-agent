using EndpointAgent.Config;
using EndpointAgent.Reporting;

namespace EndpointAgent.Monitoring;

/// <summary>
/// Watches a configured list of security-sensitive files (see
/// appsettings.json WatchedConfigPaths) for changes, using
/// FileSystemWatcher on each file's parent directory (FileSystemWatcher
/// cannot watch a single file directly in a cross-platform-reliable way,
/// so we watch the directory and filter events down to the file names we
/// actually care about).
///
/// A small, curated list of critical OS files (passwd/shadow/sudoers/
/// sshd_config on Linux, hosts/SAM on Windows) rather than a broad
/// filesystem-wide watch - same reasoning as Project 1's port blocklist:
/// demonstrates the pattern with real, meaningful defaults rather than
/// generating alert noise on every file write on the box.
/// </summary>
public sealed class ConfigWatcher : IMonitor
{
    private readonly AgentConfig _config;

    public ConfigWatcher(AgentConfig config)
    {
        _config = config;
    }

    public Task RunAsync(Func<Alert, CancellationToken, Task> report, CancellationToken ct)
    {
        var watchers = new List<FileSystemWatcher>();

        foreach (var filePath in _config.ResolvedWatchedPaths)
        {
            string? dir = Path.GetDirectoryName(filePath);
            string fileName = Path.GetFileName(filePath);

            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir))
            {
                Console.Error.WriteLine($"[config-watcher] skipping '{filePath}' - directory does not exist on this host");
                continue;
            }

            var watcher = new FileSystemWatcher(dir, fileName)
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.Size
                                | NotifyFilters.CreationTime | NotifyFilters.Security
                                | NotifyFilters.FileName,
                EnableRaisingEvents = true
            };

            void OnEvent(object sender, FileSystemEventArgs e) =>
                _ = HandleEventAsync(filePath, e.ChangeType.ToString(), report, ct);

            void OnRenamed(object sender, RenamedEventArgs e) =>
                _ = HandleEventAsync(filePath, "Renamed", report, ct);

            watcher.Changed += OnEvent;
            watcher.Created += OnEvent;
            watcher.Deleted += OnEvent;
            watcher.Renamed += OnRenamed;

            watchers.Add(watcher);
            Console.WriteLine($"[config-watcher] watching {filePath}");
        }

        // FileSystemWatcher raises events on its own background threads;
        // this task just needs to stay alive until cancellation, then clean
        // up the watchers.
        return Task.Run(async () =>
        {
            try
            {
                await Task.Delay(Timeout.Infinite, ct);
            }
            catch (TaskCanceledException)
            {
                // expected on shutdown
            }
            finally
            {
                foreach (var w in watchers)
                {
                    w.EnableRaisingEvents = false;
                    w.Dispose();
                }
            }
        }, ct);
    }

    private static readonly HashSet<string> CriticalFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "shadow", "sudoers", "SAM"
    };

    private async Task HandleEventAsync(
        string filePath,
        string changeType,
        Func<Alert, CancellationToken, Task> report,
        CancellationToken ct)
    {
        string fileName = Path.GetFileName(filePath);
        var severity = CriticalFiles.Contains(fileName) ? Severity.High : Severity.Medium;

        var alert = new Alert
        {
            HostId = _config.ResolvedHostId,
            OccurredAt = DateTimeOffset.UtcNow,
            AlertType = "CONFIG_CHANGE",
            Severity = severity,
            Details = $"{changeType} event on watched config file: {filePath}",
            FilePath = filePath
        };

        await report(alert, ct);
    }
}
