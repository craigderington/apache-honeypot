-- NOTE: Vector's `postgres` sink emits an INSERT naming *every* column in the
-- table and binds NULL for any the event lacks. An explicit NULL beats a column
-- DEFAULT, so a BIGSERIAL/IDENTITY primary key here fails the NOT NULL check on
-- every row. Hence: no surrogate key, and every column must be nullable and
-- must exist in the event. Keep these columns in sync with vector.toml.

-- HTTP honeypot events (from Apache JSON access log)
CREATE TABLE http_events (
  ts        TIMESTAMPTZ NOT NULL,
  src_ip    INET,
  method    TEXT,
  uri       TEXT,          -- normalized by Apache; good for grouping
  request_line TEXT,       -- raw %r, verbatim attacker input; forensic record
  status    INT,
  ua        TEXT,
  referer   TEXT,
  bytes     BIGINT,
  host      TEXT,
  raw       JSONB
);

-- NOTE: SSH lives in the separate spectre-ssh-honeypot project, with its own
-- Postgres. Do not add ssh_events here — two systems owning one schema is how
-- you end up with silent drift.

CREATE INDEX idx_http_src_ts ON http_events (src_ip, ts DESC);
CREATE INDEX idx_http_uri    ON http_events (uri);

-- Convenience views for S7 dashboarding
CREATE VIEW top_http_paths AS
  SELECT uri, count(*) AS hits, count(DISTINCT src_ip) AS uniq_ips
  FROM http_events GROUP BY uri ORDER BY hits DESC;
