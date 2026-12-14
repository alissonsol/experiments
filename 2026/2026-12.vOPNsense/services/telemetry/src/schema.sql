-- Requirements: LOG-001, LOG-003, FLT-001, PXY-003, MON-001
-- Schema of one daily telemetry partition (telemetry/YYYY/MM/DD.db).
-- Timestamps are UTC milliseconds. `body` holds the full redacted record
-- as JSON; the other columns exist for filtering, sorting and statistics.
CREATE TABLE IF NOT EXISTS security_event (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    source_event_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    ingest_ts INTEGER NOT NULL,
    component TEXT NOT NULL,
    category TEXT NOT NULL,
    severity INTEGER NOT NULL,
    action TEXT NOT NULL,
    outcome TEXT NOT NULL,
    treatment TEXT,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    proto TEXT,
    iface TEXT,
    vlan INTEGER,
    client_id TEXT,
    rule_key TEXT,
    rule_msg TEXT,
    request_id TEXT,
    bytes_before_action INTEGER,
    description TEXT NOT NULL,
    body TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS security_event_dedupe ON security_event(source, source_event_id);
CREATE INDEX IF NOT EXISTS security_event_ts ON security_event(ts);

CREATE TABLE IF NOT EXISTS proxy_tx (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    source_event_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    ingest_ts INTEGER NOT NULL,
    client_ip TEXT,
    client_id TEXT,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    host TEXT NOT NULL,
    status INTEGER NOT NULL,
    result TEXT NOT NULL,
    bytes_to_client INTEGER NOT NULL,
    bytes_from_origin INTEGER NOT NULL,
    treatment TEXT NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT,
    body TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS proxy_tx_dedupe ON proxy_tx(source, source_event_id);
CREATE INDEX IF NOT EXISTS proxy_tx_ts ON proxy_tx(ts);

CREATE TABLE IF NOT EXISTS op_event (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    source_event_id TEXT NOT NULL,
    ts INTEGER NOT NULL,
    ingest_ts INTEGER NOT NULL,
    component TEXT NOT NULL,
    severity INTEGER NOT NULL,
    outcome TEXT,
    operation_id TEXT,
    description TEXT NOT NULL,
    body TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS op_event_dedupe ON op_event(source, source_event_id);
CREATE INDEX IF NOT EXISTS op_event_ts ON op_event(ts);

CREATE TABLE IF NOT EXISTS metric_1s (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    labels TEXT NOT NULL,
    ts INTEGER NOT NULL,
    value REAL,
    unit TEXT NOT NULL,
    interval_ms INTEGER NOT NULL,
    ingest_ts INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS metric_1s_dedupe ON metric_1s(name, labels, ts);
CREATE INDEX IF NOT EXISTS metric_1s_ts ON metric_1s(ts);

CREATE TABLE IF NOT EXISTS metric_1m (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    labels TEXT NOT NULL,
    ts INTEGER NOT NULL,
    unit TEXT NOT NULL,
    samples INTEGER NOT NULL,
    unavailable INTEGER NOT NULL,
    sum REAL NOT NULL,
    min REAL,
    max REAL,
    last REAL,
    last_ts INTEGER NOT NULL,
    -- Bit n set: the sample of second n of this minute was rolled up
    -- (keeps 1 s dedupe after the metric_1s rows are deleted).
    seen_mask INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS metric_1m_key ON metric_1m(name, labels, ts);
CREATE INDEX IF NOT EXISTS metric_1m_ts ON metric_1m(ts);
