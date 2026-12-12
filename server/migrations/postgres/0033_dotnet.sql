-- .NET Framework: the same tables as migrations/sqlite/0033_dotnet.sql, in PostgreSQL's types.

CREATE TABLE sec_msrc_dotnet_fix (
  cve            text    NOT NULL,
  product_id     text    NOT NULL,
  kb             text    NOT NULL,
  product        text    NOT NULL,
  server         boolean NOT NULL,
  build_major    bigint  NOT NULL,
  fixed_version  text,
  release        text    NOT NULL,
  severity       text,
  exploited      boolean NOT NULL DEFAULT false,
  title          text,
  doc_id         text,
  PRIMARY KEY (cve, product_id, kb)
);
CREATE INDEX ix_secmsrcnet_build ON sec_msrc_dotnet_fix (build_major, server);
CREATE INDEX ix_secmsrcnet_kb ON sec_msrc_dotnet_fix (kb);

CREATE TABLE os_dotnet_installed (
  device_id     bigint      NOT NULL,
  kb            text        NOT NULL,
  installed_at  timestamptz NOT NULL,
  released      text,
  PRIMARY KEY (device_id, kb)
);

ALTER TABLE os_patch ADD COLUMN kind text NOT NULL DEFAULT 'os';
ALTER TABLE os_patch ADD COLUMN released text;

ALTER TABLE sec_windows_device ADD COLUMN dotnet_state text;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_cve_count bigint;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_exploited_count bigint;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_critical_count bigint;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_needed_kb text;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_pending_kb text;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_failed_kb text;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_failed_at timestamptz;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_assumed_kb text;

CREATE TABLE sec_dotnet_finding (
  device_id  bigint  NOT NULL,
  cve        text    NOT NULL,
  state      text    NOT NULL,
  kb         text    NOT NULL,
  severity   text,
  exploited  boolean NOT NULL DEFAULT false,
  title      text,
  PRIMARY KEY (device_id, cve)
);
CREATE INDEX ix_secdnf_cve ON sec_dotnet_finding (cve);
