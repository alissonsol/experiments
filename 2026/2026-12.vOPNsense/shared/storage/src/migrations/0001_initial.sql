-- Requirements: DAT-002, DAT-004
-- Initial vOPNsense state schema (design 5.2, 21.3).
-- Timestamps are INTEGER Unix milliseconds (UTC) unless noted.

CREATE TABLE config_revision (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    parent_id    INTEGER REFERENCES config_revision(id),
    created_at   INTEGER NOT NULL,
    author_uid   INTEGER NOT NULL,
    author_name  TEXT    NOT NULL,
    status       TEXT    NOT NULL CHECK (status IN ('draft','approved','applied','failed','rolled_back')),
    toml         TEXT    NOT NULL,
    secret_refs  TEXT    NOT NULL DEFAULT '[]',
    plan_json    TEXT
);
CREATE INDEX config_revision_status ON config_revision(status);

CREATE TABLE applied_state (
    component    TEXT    PRIMARY KEY,
    revision_id  INTEGER NOT NULL REFERENCES config_revision(id),
    applied_at   INTEGER NOT NULL,
    outcome      TEXT    NOT NULL,
    detail       TEXT
);

CREATE TABLE approval (
    id            TEXT    PRIMARY KEY,
    kind          TEXT    NOT NULL,
    subject_hash  TEXT    NOT NULL,
    requested_at  INTEGER NOT NULL,
    requested_by  TEXT    NOT NULL,
    decided_at    INTEGER,
    decided_by    TEXT,
    decision      TEXT    CHECK (decision IS NULL OR decision IN ('approved','denied')),
    expires_at    INTEGER NOT NULL
);

CREATE TABLE operation (
    id            TEXT    PRIMARY KEY,
    kind          TEXT    NOT NULL,
    started_at    INTEGER NOT NULL,
    ended_at      INTEGER,
    state         TEXT    NOT NULL CHECK (state IN ('pending','running','succeeded','failed','rolled_back','cancelled')),
    progress_pct  INTEGER NOT NULL DEFAULT 0 CHECK (progress_pct BETWEEN 0 AND 100),
    message       TEXT,
    result_json   TEXT,
    requested_by  TEXT    NOT NULL
);
CREATE INDEX operation_started ON operation(started_at);

CREATE TABLE audit (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc       INTEGER NOT NULL,
    uid          INTEGER NOT NULL,
    user         TEXT    NOT NULL,
    action       TEXT    NOT NULL,
    target       TEXT    NOT NULL,
    before_hash  TEXT,
    after_hash   TEXT,
    outcome      TEXT    NOT NULL
);
CREATE INDEX audit_ts ON audit(ts_utc);

CREATE TABLE client (
    id                 TEXT    PRIMARY KEY,
    display_name       TEXT    NOT NULL,
    kind               TEXT    NOT NULL CHECK (kind IN ('device','managed_network_member')),
    status             TEXT    NOT NULL CHECK (status IN ('pending','active','disabled','direct')),
    reason             TEXT,
    policy_id          TEXT,
    ca_generation      INTEGER,
    ca_fp_sha256       TEXT,
    last_probe_at      INTEGER,
    last_probe_result  TEXT,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);

CREATE TABLE client_binding (
    client_id          TEXT    PRIMARY KEY REFERENCES client(id) ON DELETE CASCADE,
    mac                TEXT,
    dhcp4_reservation  TEXT,
    duid               TEXT,
    ipv6_static        TEXT,
    vlan_id            INTEGER,
    network_id         TEXT,
    verified_at        INTEGER,
    conflict           TEXT
);

CREATE TABLE client_address (
    client_id   TEXT    NOT NULL REFERENCES client(id) ON DELETE CASCADE,
    address     TEXT    NOT NULL,
    family      TEXT    NOT NULL CHECK (family IN ('ipv4','ipv6')),
    source      TEXT    NOT NULL CHECK (source IN ('dhcp4','dhcp6','ndp','static')),
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    PRIMARY KEY (client_id, address)
);

CREATE TABLE exception (
    id          TEXT    PRIMARY KEY,
    scope       TEXT    NOT NULL CHECK (scope IN ('domain','ip','network','client')),
    control     TEXT    NOT NULL CHECK (control IN ('fw','ids_rule','av','https_inspection','allow','block')),
    value       TEXT    NOT NULL,
    author      TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER,
    reason      TEXT    NOT NULL,
    outcome     TEXT
);

CREATE TABLE ids_rule_policy (
    source       TEXT    NOT NULL,
    sid          INTEGER NOT NULL,
    rev          INTEGER NOT NULL,
    reviewed     INTEGER NOT NULL DEFAULT 0 CHECK (reviewed IN (0,1)),
    action       TEXT    NOT NULL CHECK (action IN ('alert','drop')),
    approved_by  TEXT,
    approved_at  INTEGER,
    scope        TEXT,
    PRIMARY KEY (source, sid)
);

CREATE TABLE ca_generation (
    gen         INTEGER PRIMARY KEY,
    subject     TEXT    NOT NULL,
    serial      TEXT    NOT NULL,
    not_before  INTEGER NOT NULL,
    not_after   INTEGER NOT NULL,
    fp_sha256   TEXT    NOT NULL UNIQUE,
    state       TEXT    NOT NULL CHECK (state IN ('active','next','retired','compromised')),
    created_at  INTEGER NOT NULL
);

CREATE TABLE version_inventory (
    component   TEXT    PRIMARY KEY,
    installed   TEXT,
    available   TEXT,
    compatible  INTEGER,
    qualified   INTEGER,
    checked_at  INTEGER NOT NULL,
    source      TEXT    NOT NULL
);

CREATE TABLE advisory (
    id                 TEXT    PRIMARY KEY,
    source             TEXT    NOT NULL,
    component          TEXT    NOT NULL,
    severity           TEXT    NOT NULL,
    cvss               REAL,
    applicable         INTEGER,
    affected_versions  TEXT,
    remediation        TEXT,
    assessed_at        INTEGER
);

CREATE TABLE restart_attempt (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc   INTEGER NOT NULL,
    reason   TEXT    NOT NULL,
    outcome  TEXT    NOT NULL
);
CREATE INDEX restart_attempt_ts ON restart_attempt(ts_utc);

CREATE TABLE failure_event (
    id                       TEXT    PRIMARY KEY,
    entered_at               INTEGER NOT NULL,
    exited_at                INTEGER,
    policy                   TEXT    NOT NULL,
    class                    TEXT    NOT NULL,
    absent_protections_json  TEXT    NOT NULL DEFAULT '[]'
);

CREATE TABLE image (
    version          TEXT    PRIMARY KEY,
    path             TEXT    NOT NULL,
    sha256           TEXT    NOT NULL,
    verified_at      INTEGER,
    provisioned_ok   INTEGER,
    retained_reason  TEXT
);

CREATE TABLE attention (
    id                   TEXT    PRIMARY KEY,
    kind                 TEXT    NOT NULL CHECK (kind IN ('operation_completed','critical_alarm','approval_required')),
    ref_id               TEXT    NOT NULL,
    outcome              TEXT    CHECK (outcome IS NULL OR outcome IN ('succeeded','failed','rolled_back','cancelled')),
    severity             TEXT    NOT NULL CHECK (severity IN ('info','warning','critical')),
    created_at           INTEGER NOT NULL,
    acknowledged_by_uid  INTEGER,
    acknowledged_by      TEXT,
    acknowledged_at      INTEGER
);
CREATE INDEX attention_unacked ON attention(acknowledged_at, created_at);

CREATE TABLE qual_run (
    id             TEXT    PRIMARY KEY,
    test_id        TEXT    NOT NULL,
    started        INTEGER NOT NULL,
    ended          INTEGER,
    result         TEXT,
    evidence_path  TEXT
);
