-- .NET Framework: Microsoft's per-CVE security updates for the Framework that ships inside Windows, each device's .NET
-- cumulative updates from NinjaOne, and where every Windows device stands against them (src/windows.rs `dotnet_*`,
-- src/connectors/msrc.rs, src/connectors/ninja_os.rs). The Framework's own version isn't a build number and doesn't move when a
-- monthly update installs, so it is tracked by update (KB), never by version. Data only.

-- Per (CVE, .NET product, KB): the update that fixes it on one Windows release, and the month it came out.
-- A product is one .NET version set on one Windows release ('Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 version 24H2').
-- Several .NET versions on one release are separate rows with separate KBs: the device's own .NET version isn't known.
CREATE TABLE sec_msrc_dotnet_fix (
  cve            TEXT    NOT NULL,
  product_id     TEXT    NOT NULL,                 -- MSRC's ProductID, '12079-21985'
  kb             TEXT    NOT NULL,                 -- without the KB prefix
  product        TEXT    NOT NULL,
  server         INTEGER NOT NULL,
  build_major    INTEGER NOT NULL,                 -- the Windows build the product runs on (26100 for 24H2 and for Server 2025)
  fixed_version  TEXT,                             -- the Framework's own version MSRC gives ('2.0.50727.9192 AND 4.8.9366.0')
  release        TEXT    NOT NULL,                 -- 'YYYY-MM' of the month document that names the KB: updates are compared by it
  severity       TEXT,
  exploited      INTEGER NOT NULL DEFAULT 0,
  title          TEXT,
  doc_id         TEXT,
  PRIMARY KEY (cve, product_id, kb)
) STRICT, WITHOUT ROWID;
CREATE INDEX ix_secmsrcnet_build ON sec_msrc_dotnet_fix (build_major, server);
CREATE INDEX ix_secmsrcnet_kb ON sec_msrc_dotnet_fix (kb);

-- NinjaOne's .NET cumulative updates that installed, per device, with the month they came out when NinjaOne's name says it
-- ('2026-12 Cumulative Update for .NET Framework ...'). Kept 400 days.
CREATE TABLE os_dotnet_installed (
  device_id     INTEGER NOT NULL,
  kb            TEXT    NOT NULL,
  installed_at  TEXT    NOT NULL,
  released      TEXT,                              -- 'YYYY-MM' from the name, when it has one
  PRIMARY KEY (device_id, kb)
) STRICT, WITHOUT ROWID;

-- Waiting and failed .NET updates sit beside the OS ones in os_patch; `kind` says which. Every row before this was an OS one
-- as far as the Windows match is concerned (it never matched a .NET KB), so 'os' is the default and the Windows match reads 'os' only.
ALTER TABLE os_patch ADD COLUMN kind TEXT NOT NULL DEFAULT 'os';
ALTER TABLE os_patch ADD COLUMN released TEXT;

-- Every device against those fixes, replaced per run, beside the Windows state in sec_windows_device.
ALTER TABLE sec_windows_device ADD COLUMN dotnet_state TEXT;            -- vulnerable | unknown | patched; NULL when Microsoft's data holds no .NET CVE for its build
ALTER TABLE sec_windows_device ADD COLUMN dotnet_cve_count INTEGER;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_exploited_count INTEGER;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_critical_count INTEGER;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_needed_kb TEXT;        -- the updates that close the newest open CVE, 'a or b'
ALTER TABLE sec_windows_device ADD COLUMN dotnet_pending_kb TEXT;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_failed_kb TEXT;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_failed_at TEXT;
ALTER TABLE sec_windows_device ADD COLUMN dotnet_assumed_kb TEXT;       -- fixed through the Windows update only; this .NET update is still needed if the device runs that .NET version

CREATE TABLE sec_dotnet_finding (
  device_id  INTEGER NOT NULL,
  cve        TEXT    NOT NULL,
  state      TEXT    NOT NULL,                     -- vulnerable | unknown
  kb         TEXT    NOT NULL,                     -- the update(s) that close it: 'a or b'
  severity   TEXT,
  exploited  INTEGER NOT NULL DEFAULT 0,
  title      TEXT,
  PRIMARY KEY (device_id, cve)
) STRICT, WITHOUT ROWID;
CREATE INDEX ix_secdnf_cve ON sec_dotnet_finding (cve);

-- Months already loaded were read before the Framework's products were kept: forget when each was last read, so the next
-- sweep reads every month once more (src/windows.rs `months_to_load` loads a month with no recorded revision).
UPDATE sec_msrc_doc SET current_release_date = NULL;
