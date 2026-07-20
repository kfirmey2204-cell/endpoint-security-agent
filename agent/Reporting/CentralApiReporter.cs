using System.Net.Http.Json;

namespace EndpointAgent.Reporting;

/// <summary>
/// Ships alerts to the central API over HTTP. Failures are logged and
/// swallowed rather than crashing the agent or blocking monitoring - an
/// endpoint agent that stops watching a host because the network blipped
/// is worse than one that silently drops a few alerts. Documented
/// follow-up in the README: a local durable queue (e.g. a small SQLite
/// outbox) so alerts survive a central-API outage instead of being lost.
/// </summary>
public sealed class CentralApiReporter
{
    private readonly HttpClient _http;
    private readonly string _sharedSecret;

    public CentralApiReporter(string baseUrl, string sharedSecret)
    {
        _http = new HttpClient { BaseAddress = new Uri(baseUrl) };
        _sharedSecret = sharedSecret;
    }

    public async Task SendAsync(Alert alert, CancellationToken ct)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, "/api/alerts")
            {
                Content = JsonContent.Create(alert)
            };
            request.Headers.Add("X-Agent-Secret", _sharedSecret);

            using var response = await _http.SendAsync(request, ct);
            if (!response.IsSuccessStatusCode)
            {
                Console.Error.WriteLine(
                    $"[reporter] central API rejected alert: {(int)response.StatusCode} {response.ReasonPhrase}");
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[reporter] failed to send alert ({alert.AlertType}): {ex.Message}");
        }
    }
}
