using Npgsql;

namespace CentralApi.Data;

public sealed class AlertRepository
{
    private readonly string _connectionString;

    public AlertRepository(string connectionString)
    {
        _connectionString = connectionString;
    }

    public async Task EnsureSchemaAsync()
    {
        const string ddl = """
            CREATE TABLE IF NOT EXISTS endpoint_alerts (
                id            BIGSERIAL PRIMARY KEY,
                host_id       TEXT NOT NULL,
                occurred_at   TIMESTAMPTZ NOT NULL,
                alert_type    TEXT NOT NULL,
                severity      TEXT NOT NULL,
                details       TEXT NOT NULL,
                process_name  TEXT,
                file_path     TEXT,
                remote_port   INTEGER,
                received_at   TIMESTAMPTZ NOT NULL DEFAULT now()
            );
            CREATE INDEX IF NOT EXISTS idx_endpoint_alerts_host_id     ON endpoint_alerts (host_id);
            CREATE INDEX IF NOT EXISTS idx_endpoint_alerts_occurred_at ON endpoint_alerts (occurred_at);
            CREATE INDEX IF NOT EXISTS idx_endpoint_alerts_alert_type  ON endpoint_alerts (alert_type);
            """;

        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(ddl, conn);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task<long> InsertAsync(IncomingAlert alert)
    {
        const string sql = """
            INSERT INTO endpoint_alerts
                (host_id, occurred_at, alert_type, severity, details, process_name, file_path, remote_port)
            VALUES
                (@host_id, @occurred_at, @alert_type, @severity, @details, @process_name, @file_path, @remote_port)
            RETURNING id;
            """;

        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("host_id", alert.HostId);
        cmd.Parameters.AddWithValue("occurred_at", alert.OccurredAt);
        cmd.Parameters.AddWithValue("alert_type", alert.AlertType);
        cmd.Parameters.AddWithValue("severity", alert.Severity);
        cmd.Parameters.AddWithValue("details", alert.Details);
        cmd.Parameters.AddWithValue("process_name", (object?)alert.ProcessName ?? DBNull.Value);
        cmd.Parameters.AddWithValue("file_path", (object?)alert.FilePath ?? DBNull.Value);
        cmd.Parameters.AddWithValue("remote_port", (object?)alert.RemotePort ?? DBNull.Value);

        var result = await cmd.ExecuteScalarAsync();
        return (long)(result ?? 0L);
    }

    public async Task<List<AlertRecord>> ListRecentAsync(int limit, string? hostId, string? severity)
    {
        var conditions = new List<string>();
        if (!string.IsNullOrWhiteSpace(hostId)) conditions.Add("host_id = @host_id");
        if (!string.IsNullOrWhiteSpace(severity)) conditions.Add("severity = @severity");
        string where = conditions.Count > 0 ? "WHERE " + string.Join(" AND ", conditions) : "";

        string sql = $"""
            SELECT id, host_id, occurred_at, alert_type, severity, details, process_name, file_path, remote_port, received_at
            FROM endpoint_alerts
            {where}
            ORDER BY occurred_at DESC
            LIMIT @limit;
            """;

        await using var conn = new NpgsqlConnection(_connectionString);
        await conn.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("limit", limit);
        if (!string.IsNullOrWhiteSpace(hostId)) cmd.Parameters.AddWithValue("host_id", hostId);
        if (!string.IsNullOrWhiteSpace(severity)) cmd.Parameters.AddWithValue("severity", severity);

        var results = new List<AlertRecord>();
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            results.Add(new AlertRecord
            {
                Id = reader.GetInt64(0),
                HostId = reader.GetString(1),
                OccurredAt = reader.GetFieldValue<DateTimeOffset>(2),
                AlertType = reader.GetString(3),
                Severity = reader.GetString(4),
                Details = reader.GetString(5),
                ProcessName = reader.IsDBNull(6) ? null : reader.GetString(6),
                FilePath = reader.IsDBNull(7) ? null : reader.GetString(7),
                RemotePort = reader.IsDBNull(8) ? null : reader.GetInt32(8),
                ReceivedAt = reader.GetFieldValue<DateTimeOffset>(9)
            });
        }
        return results;
    }
}
