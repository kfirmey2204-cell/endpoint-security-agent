using EndpointAgent.Config;
using EndpointAgent.Monitoring;
using EndpointAgent.Reporting;

string configPath = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
var config = AgentConfig.Load(configPath);

Console.WriteLine($"[agent] starting on host '{config.ResolvedHostId}' " +
                   $"({(OperatingSystem.IsWindows() ? "Windows" : "Linux")}), " +
                   $"reporting to {config.CentralApiUrl}");

var reporter = new CentralApiReporter(config.CentralApiUrl, config.AgentSharedSecret);

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};

async Task ReportAsync(Alert alert, CancellationToken ct)
{
    Console.WriteLine($"[{alert.Severity}] {alert.AlertType}: {alert.Details}");
    await reporter.SendAsync(alert, ct);
}

IMonitor[] monitors =
{
    new ProcessMonitor(config),
    new ConfigWatcher(config),
    new NetworkMonitor(config)
};

var tasks = monitors.Select(m => m.RunAsync(ReportAsync, cts.Token)).ToArray();

try
{
    await Task.WhenAll(tasks);
}
catch (OperationCanceledException)
{
    Console.WriteLine("[agent] shutting down");
}
