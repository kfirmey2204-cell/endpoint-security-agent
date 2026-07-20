using CentralApi.Data;

var builder = WebApplication.CreateBuilder(args);

string connectionString = builder.Configuration.GetConnectionString("AlertsDb")
    ?? throw new InvalidOperationException("ConnectionStrings:AlertsDb is not configured");
string agentSharedSecret = builder.Configuration["AgentSharedSecret"]
    ?? throw new InvalidOperationException("AgentSharedSecret is not configured");

var repository = new AlertRepository(connectionString);
builder.Services.AddSingleton(repository);
builder.Services.AddCors(options =>
{
    // Dashboard is served as static files from this same origin in v1, so
    // CORS isn't strictly required - left permissive-for-GET here only to
    // make it easy to point a locally-run frontend dev server at this API
    // while iterating. Tighten before any real deployment.
    options.AddDefaultPolicy(policy => policy.AllowAnyOrigin().WithMethods("GET"));
});

var app = builder.Build();

await repository.EnsureSchemaAsync();

app.UseDefaultFiles();
app.UseStaticFiles();
app.UseCors();

// Agents authenticate with a shared secret header - same trust-boundary
// pattern used between the gateway and posts-service in Project 2, reused
// here deliberately for consistency across the portfolio. See README.
app.MapPost("/api/alerts", async (IncomingAlert alert, HttpRequest request, AlertRepository repo) =>
{
    if (request.Headers["X-Agent-Secret"] != agentSharedSecret)
    {
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    long id = await repo.InsertAsync(alert);
    return Results.Created($"/api/alerts/{id}", new { id });
});

app.MapGet("/api/alerts", async (AlertRepository repo, int? limit, string? hostId, string? severity) =>
{
    var results = await repo.ListRecentAsync(Math.Clamp(limit ?? 100, 1, 1000), hostId, severity);
    return Results.Ok(results);
});

app.MapGet("/healthz", () => Results.Ok(new { status = "ok" }));

app.Run();
