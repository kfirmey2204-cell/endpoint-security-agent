CREATE TABLE IF NOT EXISTS endpoint_alerts (
    id            BIGSERIAL PRIMARY KEY,
    host_id       TEXT NOT NULL,
    occurred_at   TIMESTAMPTZ NOT NULL,
    alert_type    TEXT NOT NULL,   -- PROCESS_START / CONFIG_CHANGE / SUSPICIOUS_CONNECTION / NEW_LISTENING_PORT
    severity      TEXT NOT NULL,   -- Low / Medium / High
    details       TEXT NOT NULL,
    process_name  TEXT,
    file_path     TEXT,
    remote_port   INTEGER,
    received_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_endpoint_alerts_host_id     ON endpoint_alerts (host_id);
CREATE INDEX IF NOT EXISTS idx_endpoint_alerts_occurred_at ON endpoint_alerts (occurred_at);
CREATE INDEX IF NOT EXISTS idx_endpoint_alerts_alert_type  ON endpoint_alerts (alert_type);

-- Example queries:
--   SELECT host_id, COUNT(*) FROM endpoint_alerts GROUP BY host_id ORDER BY 2 DESC;
--   SELECT * FROM endpoint_alerts WHERE severity = 'High' ORDER BY occurred_at DESC LIMIT 50;
