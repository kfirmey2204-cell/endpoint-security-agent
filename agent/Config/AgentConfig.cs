using System.Text.Json;

namespace EndpointAgent.Config;

public sealed class AgentConfig
{
    public string CentralApiUrl { get; init; } = "http://localhost:8082";
    public string AgentSharedSecret { get; init; } = "dev-agent-shared-secret-change-me";
    public string? HostId { get; init; }
    public int ProcessPollIntervalSeconds { get; init; } = 5;
    public int NetworkPollIntervalSeconds { get; init; } = 10;
    public List<string> ProcessBlocklist { get; init; } = new();
    public List<int> SuspiciousRemotePorts { get; init; } = new();
    public List<int> ExpectedListeningPorts { get; init; } = new();
    public Dictionary<string, List<string>> WatchedConfigPaths { get; init; } = new();

    public string ResolvedHostId => string.IsNullOrWhiteSpace(HostId)
        ? Environment.MachineName
        : HostId!;

    public List<string> ResolvedWatchedPaths
    {
        get
        {
            string osKey = OperatingSystem.IsWindows() ? "Windows" : "Linux";
            return WatchedConfigPaths.TryGetValue(osKey, out var paths) ? paths : new List<string>();
        }
    }

    public static AgentConfig Load(string path)
    {
        if (!File.Exists(path))
        {
            Console.Error.WriteLine($"[config] {path} not found, using built-in defaults");
            return new AgentConfig();
        }

        string json = File.ReadAllText(path);
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        return JsonSerializer.Deserialize<AgentConfig>(json, options) ?? new AgentConfig();
    }
}
