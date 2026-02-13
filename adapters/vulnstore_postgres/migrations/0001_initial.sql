CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE projects (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  root_path TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE scans (
  id UUID PRIMARY KEY,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  status TEXT NOT NULL,
  started_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ,
  ruleset_version TEXT NOT NULL DEFAULT 'RULESET_1',
  summary_json JSONB
);

CREATE TABLE vulnerabilities (
  id UUID PRIMARY KEY,
  scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,

  attack_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  detection_method TEXT NOT NULL,

  file_path TEXT NOT NULL,
  line_number INT,
  column_number INT,
  code_snippet TEXT,
  evidence TEXT,
  detected_at TIMESTAMPTZ NOT NULL,

  fix_title TEXT,
  fix_description TEXT,
  fix_diff TEXT,
  cwe_id TEXT,
  cvss_score100 INT,
  metadata_json JSONB
);

CREATE TABLE scan_events (
  id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  timestamp_ms BIGINT NOT NULL,
  event_type TEXT NOT NULL,
  payload_json JSONB NOT NULL
);

CREATE INDEX idx_scans_project_id ON scans(project_id);
CREATE INDEX idx_vuln_scan_id ON vulnerabilities(scan_id);
CREATE INDEX idx_vuln_severity ON vulnerabilities(severity);
CREATE INDEX idx_events_scan_id ON scan_events(scan_id);
