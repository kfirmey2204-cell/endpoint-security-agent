using System.Net.NetworkInformation;
using EndpointAgent.Config;
using EndpointAgent.Reporting;

namespace EndpointAgent.Monitoring;

/// <summary>
/// Polls active TCP connections and listening ports via
/// IPGlobalProperties (part of the BCL, works on both Windows and Linux
/// under .NET 8 - no native interop or elevated privileges required).
/// Two rules, mirroring Project 1's network-layer detections but from the
/// host's own point of view rather than off-the-wire packet capture:
///   - SUSPICIOUS_CONNECTION: an established connection to a remote port
///     on the known-bad list (same list as Project 1's signature rule,
///     kept consistent across the portfolio deliberately).
///   - NEW_LISTENING_PORT: a locally listening port that isn't on the
///     configured expected list - i.e. something on this host started
///     accepting connections that wasn't supposed to.
/// </summary>
public sealed class NetworkMonitor : IMonitor
{
    private readonly AgentConfig _config;

    public NetworkMonitor(AgentConfig config)
    {
        _config = config;
    }

    public async Task RunAsync(Func<Alert, CancellationToken, Task> report, CancellationToken ct)
    {
        var suspiciousPorts = new HashSet<int>(_config.SuspiciousRemotePorts);
        var expectedListeningPorts = new HashSet<int>(_config.ExpectedListeningPorts);
        var alreadyFlaggedListeners = new HashSet<int>();

        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromSeconds(_config.NetworkPollIntervalSeconds), ct);

            IPGlobalProperties ipProps;
            try
            {
                ipProps = IPGlobalProperties.GetIPGlobalProperties();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[network-monitor] failed to read network state: {ex.Message}");
                continue;
            }

            foreach (var conn in SafeGetConnections(ipProps))
            {
                if (conn.State != TcpState.Established) continue;
                int remotePort = conn.RemoteEndPoint.Port;
                if (!suspiciousPorts.Contains(remotePort)) continue;

                var alert = new Alert
                {
                    HostId = _config.ResolvedHostId,
                    OccurredAt = DateTimeOffset.UtcNow,
                    AlertType = "SUSPICIOUS_CONNECTION",
                    Severity = Severity.High,
                    Details = $"Established connection to known-suspicious remote port {remotePort} " +
                              $"({conn.LocalEndPoint} -> {conn.RemoteEndPoint})",
                    RemotePort = remotePort
                };
                await report(alert, ct);
            }

            foreach (var listener in SafeGetListeners(ipProps))
            {
                int port = listener.Port;
                if (expectedListeningPorts.Contains(port)) continue;
                if (!alreadyFlaggedListeners.Add(port)) continue; // only alert once per newly-seen port

                var alert = new Alert
                {
                    HostId = _config.ResolvedHostId,
                    OccurredAt = DateTimeOffset.UtcNow,
                    AlertType = "NEW_LISTENING_PORT",
                    Severity = Severity.Medium,
                    Details = $"Unexpected TCP listener on port {port} (not in ExpectedListeningPorts)",
                    RemotePort = port
                };
                await report(alert, ct);
            }
        }
    }

    private static TcpConnectionInformation[] SafeGetConnections(IPGlobalProperties ipProps)
    {
        try { return ipProps.GetActiveTcpConnections(); }
        catch { return Array.Empty<TcpConnectionInformation>(); }
    }

    private static System.Net.IPEndPoint[] SafeGetListeners(IPGlobalProperties ipProps)
    {
        try { return ipProps.GetActiveTcpListeners(); }
        catch { return Array.Empty<System.Net.IPEndPoint>(); }
    }
}
