//! Windows itself: which Microsoft security update fixes each CVE on each Windows build, and where every Windows
//! device stands against them. Pure: no I/O, so the tests hold it to the rules.
//!
//! What bit there, and is pinned in tests/windows.rs:
//!   - Build 26100 is Windows 11 24H2 AND Server 2025, fixed at different revisions, so a match keys on (build, server),
//!     never the build alone.
//!   - One CVE lists the first fix and later rollups for the same product; the EARLIEST fixed build is the threshold
//!     (Windows updates are cumulative).
//!   - The update index is ordered by name ("2026-Oct" before "2026-Sep"); order by date.
//!   - Microsoft revises recent months almost daily, so a month is reloaded only when its revision date moved.
//!   - NinjaOne's build number has no revision ("22631"), so a device's revision comes from the newest cumulative
//!     update it installed, through the KB → build map Microsoft's own data gives. No revision is "unknown", never
//!     patched.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// A Windows build: the build number and, when known, the revision ("26100.2033" is 26100, 2033).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Build { pub major: i64, pub rev: Option<i64> }

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex { cell.get_or_init(|| Regex::new(pat).expect("a fixed pattern")) }

/// A device's build as NinjaOne or anyone else writes it: "22631", "10.0.22631", "26100.2033", "10.0.26100.2033",
/// "6.3.9600.23470". The major is the build (the third part of a four-part version), the revision the fourth.
pub fn parse_build(s: &str) -> Option<Build> {
    static R: OnceLock<Regex> = OnceLock::new();
    let c = re(&R, r"^(?:\d+\.\d+\.)?(\d{4,5})(?:\.(\d+))?$").captures(s.trim())?;
    Some(Build { major: c[1].parse().ok()?, rev: c.get(2).and_then(|m| m.as_str().parse().ok()) })
}

/// A FixedBuild from MSRC is a Windows build only in its full form (10.0.x.y, or 6.0 to 6.3 for 2008 to 2012 R2).
/// Everything else there is another product's version (Azure Linux packages, Edge, Office).
pub fn windows_fixed_build(s: &str) -> Option<Build> {
    static R: OnceLock<Regex> = OnceLock::new();
    let c = re(&R, r"^(?:10\.0|6\.[0-3])\.(\d+)\.(\d+)$").captures(s.trim())?;
    Some(Build { major: c[1].parse().ok()?, rev: Some(c[2].parse().ok()?) })
}

/// One row per (CVE, Windows product): the earliest build that fixes it, and the update (KB) that brings it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Fix {
    pub cve: String, pub product_id: String, pub product: String, pub server: bool, pub build_major: i64,
    pub fixed_build: String, pub fixed_rev: i64, pub kb: String, pub severity: Option<String>, pub exploited: bool, pub title: Option<String>,
}

// ---- The CVRF document, only the parts read. Unknown fields (the long Notes, References, scores) are skipped, so a
// 28 MB month parses into a few MB of these.
#[derive(Debug, Default, Deserialize)]
pub struct Cvrf {
    #[serde(rename = "ProductTree", default)] pub product_tree: ProductTree,
    #[serde(rename = "Vulnerability", default)] pub vulnerability: Vec<Vuln>,
}
#[derive(Debug, Default, Deserialize)]
pub struct ProductTree { #[serde(rename = "FullProductName", default)] pub full_product_name: Vec<ProductName> }
#[derive(Debug, Default, Deserialize)]
pub struct ProductName { #[serde(rename = "ProductID", default)] pub product_id: Text, #[serde(rename = "Value", default)] pub value: Text }
#[derive(Debug, Default, Deserialize)]
pub struct Vuln {
    #[serde(rename = "CVE", default)] pub cve: Text,
    #[serde(rename = "Title", default)] pub title: Option<Valued>,
    #[serde(rename = "Threats", default)] pub threats: Vec<Threat>,
    #[serde(rename = "Remediations", default)] pub remediations: Vec<Remediation>,
}
#[derive(Debug, Default, Deserialize)]
pub struct Valued { #[serde(rename = "Value", default)] pub value: Text }
#[derive(Debug, Default, Deserialize)]
pub struct Threat {
    #[serde(rename = "Type", default)] pub kind: Option<i64>,
    #[serde(rename = "Description", default)] pub description: Option<Valued>,
    #[serde(rename = "ProductID", default)] pub product_id: Vec<Text>,
}
#[derive(Debug, Default, Deserialize)]
pub struct Remediation {
    #[serde(rename = "Type", default)] pub kind: Option<i64>,
    #[serde(rename = "Description", default)] pub description: Option<Valued>,
    #[serde(rename = "ProductID", default)] pub product_id: Vec<Text>,
    #[serde(rename = "FixedBuild", default)] pub fixed_build: Option<Text>,
}

/// A string Microsoft sometimes writes as a number (ProductID "12390" or 12390), or leaves null.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Text(pub String);
impl<'de> Deserialize<'de> for Text {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Text(match serde_json::Value::deserialize(d)? {
            serde_json::Value::String(s) => s,
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Bool(b) => b.to_string(),
            _ => String::new(),
        }))
    }
}

const THREAT_EXPLOIT: i64 = 1;
const THREAT_SEVERITY: i64 = 3;
const REM_VENDOR_FIX: i64 = 2;

/// One CVRF month into one row per (CVE, Windows product), at the earliest build that fixes it.
pub fn msrc_fixes(doc: &Cvrf) -> Vec<Fix> {
    static WINDOWS: OnceLock<Regex> = OnceLock::new();
    static SERVER: OnceLock<Regex> = OnceLock::new();
    static EXPLOITED: OnceLock<Regex> = OnceLock::new();
    static KB: OnceLock<Regex> = OnceLock::new();
    let windows = re(&WINDOWS, r"(?i)^Windows\b");
    let server = re(&SERVER, r"(?i)\bServer\b");
    let exploited_re = re(&EXPLOITED, r"(?i)(^|;)\s*Exploited:\s*Yes");
    let kb_re = re(&KB, r"(?i)^KB");
    let names: BTreeMap<&str, &str> = doc.product_tree.full_product_name.iter().map(|p| (p.product_id.0.as_str(), p.value.0.as_str())).collect();
    let mut out = Vec::new();
    for v in &doc.vulnerability {
        let cve = v.cve.0.trim();
        if cve.is_empty() { continue; }
        let mut severity: BTreeMap<&str, String> = BTreeMap::new();
        let mut exploited: std::collections::BTreeSet<&str> = Default::default();
        // 2026-Dec's "Exploited:Yes" for some CVEs names no product at all (CVE-2026-105519): it is the CVE's, so it is every product's.
        let mut exploited_all = false;
        for t in &v.threats {
            let text = t.description.as_ref().map(|d| d.value.0.as_str()).unwrap_or("");
            if t.kind == Some(THREAT_EXPLOIT) && t.product_id.is_empty() && exploited_re.is_match(text) { exploited_all = true; }
            for id in &t.product_id {
                if t.kind == Some(THREAT_SEVERITY) && !text.is_empty() { severity.insert(id.0.as_str(), text.to_lowercase()); }
                if t.kind == Some(THREAT_EXPLOIT) && exploited_re.is_match(text) { exploited.insert(id.0.as_str()); }
            }
        }
        let mut best: BTreeMap<&str, Fix> = BTreeMap::new();
        for r in &v.remediations {
            if r.kind != Some(REM_VENDOR_FIX) { continue; }
            let fixed = r.fixed_build.as_ref().map(|t| t.0.trim()).unwrap_or("");
            let Some(b) = windows_fixed_build(fixed) else { continue };
            let kb = kb_re.replace(r.description.as_ref().map(|d| d.value.0.trim()).unwrap_or(""), "").to_string();
            for id in &r.product_id {
                let id = id.0.as_str();
                let product = names.get(id).copied().unwrap_or("");
                // Only Windows itself: Skype for Business Server 2015's version (6.0.9319.886) is shaped like a build.
                if !windows.is_match(product) { continue; }
                let rev = b.rev.unwrap_or(0);
                if best.get(id).is_some_and(|prev| prev.fixed_rev <= rev) { continue; }
                best.insert(id, Fix {
                    cve: cve.to_string(), product_id: id.to_string(), product: product.to_string(), server: server.is_match(product), build_major: b.major,
                    fixed_build: fixed.to_string(), fixed_rev: rev, kb: kb.clone(), severity: severity.get(id).cloned(), exploited: exploited_all || exploited.contains(id),
                    title: v.title.as_ref().map(|t| t.value.0.clone()).filter(|s| !s.is_empty()),
                });
            }
        }
        out.extend(best.into_values());
    }
    out
}

/// One device against one CVE's fixes.
#[derive(Debug, Clone, PartialEq)]
pub struct State { pub state: &'static str, pub kb: Option<String>, pub fixed_build: Option<String>, pub exploited: bool, pub severity: Option<String> }

/// One device against one CVE's fixes. `rev` is the device's revision when it came from elsewhere (its installed
/// updates); a revision inside `build` wins over none. No revision is unknown, never patched.
pub fn windows_state(windows: bool, build: Option<&str>, rev: Option<i64>, server: bool, fixes: &[Fix]) -> State {
    let none = |state| State { state, kb: None, fixed_build: None, exploited: false, severity: None };
    if !windows { return none("not_present"); }
    let Some(b) = build.and_then(parse_build) else { return none("unknown") };
    let mine: Vec<&Fix> = fixes.iter().filter(|f| f.build_major == b.major && f.server == server).collect();
    // Products sharing a (build, server) key (x64, ARM64, Server Core) are fixed by the same update; if they ever
    // differ, the latest of them is the conservative threshold.
    let Some(need) = mine.iter().copied().reduce(|a, f| if f.fixed_rev > a.fixed_rev { f } else { a }) else { return none("not_present") };
    let base = |state| State { state, kb: Some(need.kb.clone()), fixed_build: Some(need.fixed_build.clone()), exploited: mine.iter().any(|f| f.exploited), severity: need.severity.clone() };
    match b.rev.or(rev) {
        None => base("unknown"),
        Some(r) => base(if r >= need.fixed_rev { "patched" } else { "vulnerable" }),
    }
}

/// An entry of MSRC's update index.
#[derive(Debug, Clone, Deserialize)]
pub struct IndexEntry {
    #[serde(rename = "ID", default)] pub id: Text,
    #[serde(rename = "InitialReleaseDate", default)] pub initial: Option<String>,
    #[serde(rename = "CurrentReleaseDate", default)] pub current: Option<String>,
}

fn when(s: Option<&str>) -> Option<chrono::DateTime<chrono::Utc>> {
    let s = s?.trim();
    chrono::DateTime::parse_from_rfc3339(s).map(|t| t.with_timezone(&chrono::Utc)).ok()
        .or_else(|| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f").ok().map(|t| t.and_utc()))
}

/// Which months to (re)load: inside the window by first release, and either never loaded or revised by Microsoft
/// since. Newest first, so a run cut short by its budget has the months that matter most.
pub fn months_to_load(index: &[IndexEntry], loaded: &BTreeMap<String, String>, now: chrono::DateTime<chrono::Utc>, months: u32) -> Vec<String> {
    let from = now.checked_sub_months(chrono::Months::new(months)).unwrap_or(now);
    let mut todo: Vec<(chrono::DateTime<chrono::Utc>, String)> = index.iter().filter_map(|e| {
        let id = e.id.0.trim();
        if id.is_empty() { return None; }
        let first = when(e.initial.as_deref())?;
        if first < from { return None; }
        let revised = when(e.current.as_deref());
        let fresh = match loaded.get(id).and_then(|at| when(Some(at))) { None => true, Some(at) => revised.is_some_and(|r| r > at) };
        fresh.then(|| (first, id.to_string()))
    }).collect();
    todo.sort_by_key(|x| std::cmp::Reverse(x.0));
    todo.into_iter().map(|x| x.1).collect()
}

fn strip_kb(k: &str) -> &str { let k = k.trim(); if k.len() >= 2 && k[..2].eq_ignore_ascii_case("kb") { &k[2..] } else { k } }

/// A device's revision from the updates it has installed: the newest cumulative update for its own build.
pub fn device_revision(major: i64, installed_kbs: &[String], kb_builds: &BTreeMap<String, Vec<String>>) -> Option<i64> {
    installed_kbs.iter().flat_map(|raw| kb_builds.get(strip_kb(raw)).into_iter().flatten())
        .filter_map(|fb| windows_fixed_build(fb)).filter(|b| b.major == major).filter_map(|b| b.rev).max()
}

/// A device's Windows patch state, one row of sec_windows_device.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WindowsDevice {
    pub device_id: i64, pub server: bool, pub build_major: Option<i64>, pub rev: Option<i64>, pub rev_source: Option<&'static str>,
    /// vulnerable | patched | unknown | untracked | not_windows
    pub state: &'static str,
    pub needed_kb: Option<String>, pub needed_build: Option<String>, pub latest_kb: Option<String>, pub latest_build: Option<String>,
    pub cve_count: Option<i64>, pub exploited_count: Option<i64>, pub critical_count: Option<i64>,
    pub update_pending_kb: Option<String>, pub update_failed_kb: Option<String>, pub update_failed_at: Option<String>,
}
/// An open Windows CVE on a device, and the update that closes it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WindowsFinding { pub device_id: i64, pub cve: String, pub kb: String, pub fixed_build: String, pub severity: Option<String>, pub exploited: bool, pub title: Option<String> }

/// What a device has from NinjaOne: its OS, build, and the updates it installed, has waiting, and has failed.
#[derive(Debug, Clone, Default)]
pub struct DeviceUpdates { pub device_id: i64, pub os_family: String, pub os_build: String, pub installed_kbs: Vec<String>, pub pending_kbs: Vec<String>, pub failed: Vec<(String, String)> }

/// "Windows Server" or "Windows" from NinjaOne's OS name, anything else as it is.
pub fn os_family(os_name: &str) -> &'static str {
    let n = os_name.to_lowercase();
    if n.contains("windows server") || n.contains("small business server") { "Windows Server" } else if n.contains("windows") { "Windows" } else { "other" }
}

/// One device against every Windows CVE held for its own (build, server) key. States:
///   vulnerable / patched  the device's revision is below / at or above a fix it needs
///   unknown               Windows, but no revision (no build, or no installed update Microsoft's data names)
///   untracked             a build Microsoft's data doesn't cover (Windows 7, a retired release)
///   not_windows
/// update_pending_kb / update_failed_kb: an update that would bring it to the needed build is waiting or has failed in
/// NinjaOne, so the console can say "approved, installs tonight" or "failed on the 20th" beside the CVEs. `failed` is
/// (kb, when) with `when` in the store's time form, so the newest sorts last.
pub fn windows_device(dev: &DeviceUpdates, fixes: &[Fix]) -> (WindowsDevice, Vec<WindowsFinding>) {
    let server = dev.os_family == "Windows Server";
    let mut base = WindowsDevice { device_id: dev.device_id, server, build_major: None, rev: None, rev_source: None, state: "not_windows",
        needed_kb: None, needed_build: None, latest_kb: None, latest_build: None, cve_count: None, exploited_count: None, critical_count: None,
        update_pending_kb: None, update_failed_kb: None, update_failed_at: None };
    if !dev.os_family.starts_with("Windows") { return (base, vec![]); }
    let Some(b) = parse_build(&dev.os_build) else { base.state = "unknown"; return (base, vec![]) };
    let mine: Vec<&Fix> = fixes.iter().filter(|f| f.build_major == b.major && f.server == server).collect();
    base.build_major = Some(b.major);
    if mine.is_empty() { base.state = "untracked"; return (base, vec![]); }
    let mut kb_builds: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for f in &mine { let l = kb_builds.entry(f.kb.clone()).or_default(); if !l.contains(&f.fixed_build) { l.push(f.fixed_build.clone()); } }
    let latest = mine.iter().copied().reduce(|a, f| if f.fixed_rev > a.fixed_rev { f } else { a }).expect("not empty");
    let from_updates = device_revision(b.major, &dev.installed_kbs, &kb_builds);
    let rev = b.rev.or(from_updates);
    base.rev = rev;
    base.rev_source = if b.rev.is_some() { Some("build") } else if from_updates.is_some() { Some("updates") } else { None };
    base.latest_kb = Some(latest.kb.clone());
    base.latest_build = Some(latest.fixed_build.clone());
    // NinjaOne's pending and failed updates that reach `min_rev` on this device's own build, newest first.
    let ninja = |min_rev: i64| -> (Option<String>, Option<String>, Option<String>) {
        let rev_of = |kb: &str| device_revision(b.major, &[kb.to_string()], &kb_builds).unwrap_or(-1);
        let mut pending: Vec<&str> = dev.pending_kbs.iter().map(|k| strip_kb(k)).filter(|k| rev_of(k) >= min_rev).collect();
        pending.sort_by_key(|k| std::cmp::Reverse(rev_of(k)));
        let mut failed: Vec<(&str, &str)> = dev.failed.iter().map(|(k, at)| (strip_kb(k), at.as_str())).filter(|(k, _)| rev_of(k) >= min_rev).collect();
        failed.sort_by(|x, y| y.1.cmp(x.1));
        (pending.first().map(|s| s.to_string()), failed.first().map(|f| f.0.to_string()), failed.first().map(|f| f.1.to_string()))
    };
    let Some(rev) = rev else {
        // Unknown still says what NinjaOne knows: any fix for its own build waiting or failed.
        let (p, f, fa) = ninja(0);
        return (WindowsDevice { state: "unknown", update_pending_kb: p, update_failed_kb: f, update_failed_at: fa, ..base }, vec![]);
    };
    let mut by_cve: BTreeMap<&str, Vec<Fix>> = BTreeMap::new();
    for f in &mine { by_cve.entry(f.cve.as_str()).or_default().push((*f).clone()); }
    let mut findings = Vec::new();
    let mut need: Option<(String, String, i64)> = None;
    for (cve, list) in &by_cve {
        let s = windows_state(true, Some(&b.major.to_string()), Some(rev), server, list);
        if s.state != "vulnerable" { continue; }
        let (kb, fixed) = (s.kb.clone().unwrap_or_default(), s.fixed_build.clone().unwrap_or_default());
        let r = windows_fixed_build(&fixed).and_then(|x| x.rev).unwrap_or(0);
        if need.as_ref().is_none_or(|n| r > n.2) { need = Some((kb.clone(), fixed.clone(), r)); }
        findings.push(WindowsFinding { device_id: dev.device_id, cve: cve.to_string(), kb, fixed_build: fixed, severity: s.severity, exploited: s.exploited, title: list[0].title.clone() });
    }
    let crit = |f: &WindowsFinding| f.severity.as_deref() == Some("critical");
    findings.sort_by(|a, b| b.exploited.cmp(&a.exploited).then(crit(b).cmp(&crit(a))).then(a.cve.cmp(&b.cve)));
    // Only an update that reaches the needed build counts as the fix waiting or failing.
    let (p, f, fa) = match &need { Some(n) => ninja(n.2), None => (None, None, None) };
    let n = findings.len() as i64;
    let device = WindowsDevice {
        state: if need.is_some() { "vulnerable" } else { "patched" },
        needed_kb: need.as_ref().map(|n| n.0.clone()), needed_build: need.as_ref().map(|n| n.1.clone()),
        cve_count: Some(n), exploited_count: Some(findings.iter().filter(|f| f.exploited).count() as i64), critical_count: Some(findings.iter().filter(|f| crit(f)).count() as i64),
        update_pending_kb: p, update_failed_kb: f, update_failed_at: fa, ..base
    };
    (device, findings)
}

/// A Windows cumulative update (or a 2012 / 2012 R2 monthly rollup) that installed, from one row of NinjaOne's
/// os-patch-installs: (device, KB without its prefix). .NET's cumulative updates are another product; definition
/// updates aren't updates of Windows at all. Previews are kept: they're cumulative, and a KB Microsoft's security data
/// doesn't list is simply never matched.
pub fn os_update_row(p: &serde_json::Value) -> Option<(i64, String, chrono::DateTime<chrono::Utc>)> {
    static OS: OnceLock<Regex> = OnceLock::new();
    static NET: OnceLock<Regex> = OnceLock::new();
    static KB_IN: OnceLock<Regex> = OnceLock::new();
    static KB_OK: OnceLock<Regex> = OnceLock::new();
    let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let device = p.get("deviceId").and_then(|v| v.as_i64()).filter(|d| *d > 0)?;
    if !re(&OS, r"(?i)cumulative update|monthly quality rollup|monthly rollup").is_match(name) || re(&NET, r"(?i)\.NET").is_match(name) { return None; }
    if p.get("status").and_then(|v| v.as_str()).is_some_and(|s| s.eq_ignore_ascii_case("FAILED")) { return None; }
    let at = epoch(p.get("installedAt")).or_else(|| epoch(p.get("timestamp")))?;
    let from_field = p.get("kbNumber").and_then(|v| v.as_str()).map(|k| strip_kb(k).trim().to_string()).filter(|k| !k.is_empty());
    let kb = from_field.or_else(|| re(&KB_IN, r"(?i)\bKB(\d{6,8})\b").captures(name).map(|c| c[1].to_string()))?;
    re(&KB_OK, r"^\d{6,8}$").is_match(&kb).then_some((device, kb, at))
}

/// NinjaOne's epoch seconds (sometimes fractional, sometimes a string), when above zero.
pub fn epoch(v: Option<&serde_json::Value>) -> Option<chrono::DateTime<chrono::Utc>> {
    let v = v?;
    let s = v.as_f64().or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok())).filter(|s| *s > 0.0)?;
    chrono::DateTime::from_timestamp(s.trunc() as i64, (s.fract() * 1e9) as u32)
}

/// A KB as NinjaOne writes it ("KB5127648", "5127648", or nothing), without its prefix; None when it isn't one.
pub fn kb_of(v: Option<&serde_json::Value>, name: Option<&str>) -> Option<String> {
    static KB_IN: OnceLock<Regex> = OnceLock::new();
    let k = v.and_then(|v| v.as_str()).map(|k| strip_kb(k).trim().to_string()).filter(|k| k.len() >= 6 && k.chars().all(|c| c.is_ascii_digit()));
    k.or_else(|| name.and_then(|n| re(&KB_IN, r"(?i)\bKB(\d{6,8})\b").captures(n).map(|c| c[1].to_string())))
}

// ======================================================================================================================
// .NET Framework. The Framework 4.x that ships inside Windows is serviced by its own monthly cumulative updates, which
// Microsoft's CVRF names per product ("Microsoft .NET Framework 3.5 AND 4.8.1 on Windows 11 version 24H2"). What bites:
//   - Its version doesn't say whether the update is in (4.8.4813.0 stays 4.8.4813.0), and NinjaOne's software list
//     usually has no row for it, so a device is judged by the updates it installed, never by a version.
//   - The CVRF gives a KB and the Framework's own version per product, and no Supercedence for them, so "a later update"
//     is by the month the update came out (the CVRF month that names it, or the month NinjaOne's own name starts with).
//   - One Windows release has a product per .NET version set (3.5 and 4.8, 3.5 and 4.8.1, 3.5 and 4.7.2), each with its own
//     KB, and NinjaOne doesn't say which a device runs: any of them closes the CVE.
//   - Build 14393 (Server 2016, Windows 10 1607): the 3.5 / 4.6.2 fix IS the Windows cumulative update, so the KB MSRC
//     names there is also a Windows fix for the same build, and a revision at or past it counts.
//   - Build 26100 is Windows 11 24H2 and Server 2025: a match keys on (build, server) here too.
// ======================================================================================================================

/// One row per (CVE, .NET product, KB): the update that fixes it on one Windows release.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DotnetFix {
    pub cve: String, pub product_id: String, pub product: String, pub server: bool, pub build_major: i64, pub kb: String,
    pub fixed_version: Option<String>, pub release: String, pub severity: Option<String>, pub exploited: bool, pub title: Option<String>,
}

/// "2026-Dec" is 2026-12, the month an update came out as `YYYY-MM`, which sorts as text.
pub fn release_month(doc_id: &str) -> Option<String> {
    let (y, m) = doc_id.trim().split_once('-')?;
    let n = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"].iter().position(|x| m.to_lowercase().starts_with(x))? + 1;
    (y.len() == 4 && y.chars().all(|c| c.is_ascii_digit())).then(|| format!("{y}-{n:02}"))
}

/// A Windows release's build, for the .NET products named by release ("Windows 11 version 24H2", "Windows Server 2022").
fn windows_release_build(family: &str, label: &str) -> Option<i64> {
    let l = label.to_uppercase();
    Some(match (family, l.as_str()) {
        ("10", "1507") => 10240, ("10", "1607") => 14393, ("10", "1703") => 15063, ("10", "1709") => 16299, ("10", "1803") => 17134, ("10", "1809") => 17763,
        ("10", "1903") => 18362, ("10", "1909") => 18363, ("10", "2004") => 19041, ("10", "20H2") => 19042, ("10", "21H1") => 19043, ("10", "21H2") => 19044,
        ("10", "22H2") => 19045, ("11", "21H2") => 22000, ("11", "22H2") => 22621, ("11", "23H2") => 22631, ("11", "24H2") => 26100, ("11", "25H2") => 26200,
        ("11", "26H1") => 28000,
        _ => return None,
    })
}

/// A .NET Framework product's Windows: (server, build). The build is the static table's, or the one Microsoft's own Windows
/// products in the same month give for that release (`from_doc`, keyed "11 26H2"), so a release the table doesn't know yet
/// still maps. None for anything that isn't the Framework on a Windows release this knows.
pub fn dotnet_os(product: &str, from_doc: &BTreeMap<String, i64>) -> Option<(bool, i64)> {
    static P: OnceLock<Regex> = OnceLock::new();
    static SRV: OnceLock<Regex> = OnceLock::new();
    static CLI: OnceLock<Regex> = OnceLock::new();
    let on = re(&P, r"(?i)^Microsoft \.NET Framework\b.*? on (Windows [^(]+?)\s*(?:\(Server Core installation\))?$").captures(product.trim())?[1].to_string();
    if let Some(c) = re(&SRV, r"(?i)^Windows Server (2008 R2|2012 R2|2012|2016|2019|2022|2025)$").captures(&on) {
        let b = match c[1].to_uppercase().as_str() { "2008 R2" => 7601, "2012" => 9200, "2012 R2" => 9600, "2016" => 14393, "2019" => 17763, "2022" => 20348, "2025" => 26100, _ => return None };
        return Some((true, b));
    }
    if let Some(c) = re(&CLI, r"(?i)^Windows (10|11) version (\w+)$").captures(&on) {
        let b = windows_release_build(&c[1], &c[2]).or_else(|| from_doc.get(&format!("{} {}", &c[1], c[2].to_uppercase())).copied())?;
        return Some((false, b));
    }
    match on.to_lowercase().as_str() { "windows 8.1" => Some((false, 9600)), "windows 7" | "windows 7 sp1" => Some((false, 7601)), _ => None }
}

/// The build of each Windows release in one month, from Microsoft's own Windows fixes in it: "11 26H2" is 26200 or whatever it says.
fn release_builds(windows: &[Fix]) -> BTreeMap<String, i64> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = re(&R, r"(?i)^Windows (10|11) Version (\w+)\b");
    windows.iter().filter(|f| !f.server).filter_map(|f| { let c = r.captures(&f.product)?; Some((format!("{} {}", &c[1], c[2].to_uppercase()), f.build_major)) }).collect()
}

/// One CVRF month into one row per (CVE, .NET product, KB). `release` is the month's `YYYY-MM`; `windows` is the same month's
/// Windows fixes (`msrc_fixes`), which say the build of a Windows release the static table lacks.
pub fn msrc_dotnet_fixes(doc: &Cvrf, release: &str, windows: &[Fix]) -> Vec<DotnetFix> {
    static EXPLOITED: OnceLock<Regex> = OnceLock::new();
    static KB: OnceLock<Regex> = OnceLock::new();
    static NET: OnceLock<Regex> = OnceLock::new();
    let exploited_re = re(&EXPLOITED, r"(?i)(^|;)\s*Exploited:\s*Yes");
    let kb_re = re(&KB, r"(?i)^(?:KB)?(\d{6,8})$");
    let net = re(&NET, r"(?i)^Microsoft \.NET Framework\b");
    let builds = release_builds(windows);
    let names: BTreeMap<&str, &str> = doc.product_tree.full_product_name.iter().map(|p| (p.product_id.0.as_str(), p.value.0.as_str())).collect();
    let mut out: BTreeMap<(String, String, String), DotnetFix> = BTreeMap::new();
    for v in &doc.vulnerability {
        let cve = v.cve.0.trim();
        if cve.is_empty() { continue; }
        let mut severity: BTreeMap<&str, String> = BTreeMap::new();
        let mut exploited: std::collections::BTreeSet<&str> = Default::default();
        // 2026-Dec's "Exploited:Yes" for the Framework's CVE names no product at all: it is the CVE's, so it is every product's.
        let mut exploited_all = false;
        for t in &v.threats {
            let text = t.description.as_ref().map(|d| d.value.0.as_str()).unwrap_or("");
            if t.kind == Some(THREAT_EXPLOIT) && t.product_id.is_empty() && exploited_re.is_match(text) { exploited_all = true; }
            for id in &t.product_id {
                if t.kind == Some(THREAT_SEVERITY) && !text.is_empty() { severity.insert(id.0.as_str(), text.to_lowercase()); }
                if t.kind == Some(THREAT_EXPLOIT) && exploited_re.is_match(text) { exploited.insert(id.0.as_str()); }
            }
        }
        for r in &v.remediations {
            if r.kind != Some(REM_VENDOR_FIX) { continue; }
            let Some(kb) = kb_re.captures(r.description.as_ref().map(|d| d.value.0.trim()).unwrap_or("")).map(|c| c[1].to_string()) else { continue };
            for id in &r.product_id {
                let id = id.0.as_str();
                let product = names.get(id).copied().unwrap_or("");
                if !net.is_match(product) { continue; }
                let Some((server, build_major)) = dotnet_os(product, &builds) else { continue };
                out.entry((cve.to_string(), id.to_string(), kb.clone())).or_insert_with(|| DotnetFix {
                    cve: cve.to_string(), product_id: id.to_string(), product: product.to_string(), server, build_major, kb: kb.clone(),
                    fixed_version: r.fixed_build.as_ref().map(|t| t.0.trim().to_string()).filter(|s| !s.is_empty()), release: release.to_string(),
                    severity: severity.get(id).cloned(), exploited: exploited_all || exploited.contains(id), title: v.title.as_ref().map(|t| t.value.0.clone()).filter(|s| !s.is_empty()),
                });
            }
        }
    }
    out.into_values().collect()
}

/// The month ("2026-12") a NinjaOne update name starts with: "2026-12 Cumulative Update for .NET Framework ...".
pub fn name_release(name: &str) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"^\s*(\d{4})-(0[1-9]|1[0-2])\b").captures(name).map(|c| format!("{}-{}", &c[1], &c[2]))
}

/// Whether a NinjaOne patch name is the Framework's (an OS patch row of that kind is kept apart from the Windows ones).
pub fn is_dotnet_name(name: &str) -> bool { static R: OnceLock<Regex> = OnceLock::new(); re(&R, r"(?i)\.NET").is_match(name) }

/// A .NET Framework cumulative update (or the older security and quality rollup) that installed, from one row of NinjaOne's
/// os-patch-installs: (device, KB without its prefix, when, the month its name says). The .NET (Core) runtimes are not the
/// Framework and the Windows match never sees these.
pub fn dotnet_update_row(p: &serde_json::Value) -> Option<(i64, String, chrono::DateTime<chrono::Utc>, Option<String>)> {
    static OS: OnceLock<Regex> = OnceLock::new();
    static KB_IN: OnceLock<Regex> = OnceLock::new();
    static KB_OK: OnceLock<Regex> = OnceLock::new();
    let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let device = p.get("deviceId").and_then(|v| v.as_i64()).filter(|d| *d > 0)?;
    if !re(&OS, r"(?i)\.NET Framework").is_match(name) || !name.to_lowercase().contains("cumulative update") && !name.to_lowercase().contains("rollup") { return None; }
    if p.get("status").and_then(|v| v.as_str()).is_some_and(|s| s.eq_ignore_ascii_case("FAILED")) { return None; }
    let at = epoch(p.get("installedAt")).or_else(|| epoch(p.get("timestamp")))?;
    let from_field = p.get("kbNumber").and_then(|v| v.as_str()).map(|k| strip_kb(k).trim().to_string()).filter(|k| !k.is_empty());
    let kb = from_field.or_else(|| re(&KB_IN, r"(?i)\bKB(\d{6,8})\b").captures(name).map(|c| c[1].to_string()))?;
    re(&KB_OK, r"^\d{6,8}$").is_match(&kb).then(|| (device, kb, at, name_release(name)))
}

/// What a device has for .NET from NinjaOne: the cumulative updates it installed, has waiting, and has failed, each with the
/// month it came out (Microsoft's, where the KB is one of its fixes; else the month NinjaOne's name starts with).
#[derive(Debug, Clone, Default)]
pub struct DotnetUpdates { pub installed: Vec<(String, Option<String>)>, pub pending: Vec<(String, Option<String>)>, pub failed: Vec<(String, String, Option<String>)> }

/// A device's .NET state, the dotnet_* columns of sec_windows_device.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DotnetDevice {
    pub dotnet_state: Option<&'static str>, pub dotnet_cve_count: Option<i64>, pub dotnet_exploited_count: Option<i64>, pub dotnet_critical_count: Option<i64>,
    pub dotnet_needed_kb: Option<String>, pub dotnet_pending_kb: Option<String>, pub dotnet_failed_kb: Option<String>, pub dotnet_failed_at: Option<String>,
    pub dotnet_assumed_kb: Option<String>,
}
/// An open (or unreadable) .NET CVE on a device, and the update(s) that close it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DotnetFinding { pub device_id: i64, pub cve: String, pub state: &'static str, pub kb: String, pub severity: Option<String>, pub exploited: bool, pub title: Option<String>, pub release: String }

/// One device against the .NET CVEs held for its own (build, server): `fixes` are those, `windows_fixes` the Windows fixes for the
/// same key (a .NET KB that is also one of those is a Windows update), `rev` the device's Windows revision, `windows_installed`
/// its installed Windows cumulative updates. A CVE is closed when, for any product of it:
///   - the named KB is installed (a .NET update, or the Windows update that carries it), or
///   - a .NET cumulative update of that Windows release came out in that month or later, or
///   - the update is a Windows one and the device's revision is at or past it.
///
/// Otherwise `vulnerable`, except that a device with no install data at all (no Windows or .NET update read from NinjaOne, no revision), or
/// a .NET update installed whose month can't be told, is `unknown`: never fixed. No fixes held for its build: no state.
/// `assumed_kb`: closed only through the Windows update while a .NET-only update of the same CVE isn't installed: the device is
/// fixed if it runs the .NET version the Windows update serves (4.6.2 or older on 14393), and still needs this KB if it runs 4.8.
/// Which it runs isn't known, so the CVE is a finding with state `unknown` (keeping this note), never `patched`.
pub fn dotnet_device(device_id: i64, rev: Option<i64>, windows_installed: &[String], u: &DotnetUpdates, fixes: &[DotnetFix], windows_fixes: &[Fix]) -> (DotnetDevice, Vec<DotnetFinding>) {
    let mut d = DotnetDevice { dotnet_state: None, dotnet_cve_count: None, dotnet_exploited_count: None, dotnet_critical_count: None, dotnet_needed_kb: None,
        dotnet_pending_kb: None, dotnet_failed_kb: None, dotnet_failed_at: None, dotnet_assumed_kb: None };
    if fixes.is_empty() { return (d, vec![]); }
    let installed: std::collections::BTreeSet<String> = u.installed.iter().map(|(k, _)| strip_kb(k).to_string()).chain(windows_installed.iter().map(|k| strip_kb(k).to_string())).collect();
    let embedded = |kb: &str| windows_fixes.iter().filter(|f| f.kb == kb).map(|f| f.fixed_rev).min();
    let unresolved = u.installed.iter().any(|(_, r)| r.is_none());
    let has_data = rev.is_some() || !u.installed.is_empty() || !windows_installed.is_empty();
    let mut by_cve: BTreeMap<&str, Vec<&DotnetFix>> = BTreeMap::new();
    for f in fixes { by_cve.entry(f.cve.as_str()).or_default().push(f); }
    let mut findings = Vec::new();
    let mut assumed: Option<String> = None;
    for (cve, list) in &by_cve {
        let (mut by_kb, mut later, mut by_windows) = (false, false, false);
        for f in list {
            let own = embedded(&f.kb);
            if own.is_none() && installed.contains(&f.kb) { by_kb = true; }
            if u.installed.iter().any(|(_, r)| r.as_deref().is_some_and(|r| r >= f.release.as_str())) { later = true; }
            if own.is_some_and(|need| installed.contains(&f.kb) || rev.is_some_and(|have| have >= need)) { by_windows = true; }
        }
        let mut kbs: Vec<&str> = list.iter().map(|f| f.kb.as_str()).collect();
        kbs.sort(); kbs.dedup();
        // Closed only through the Windows update while a .NET-only update of the CVE isn't installed: which Framework the device runs
        // isn't known, so this is `unknown` with the KB it may still need, never `patched`.
        let mut only_windows: Option<String> = None;
        if by_windows && !by_kb && !later {
            let only: Vec<&str> = kbs.iter().copied().filter(|k| embedded(k).is_none()).collect();
            if !only.is_empty() { only_windows = Some(only.join(" or ")); assumed = Some(only.join(" or ")); }
        }
        if by_kb || later || (by_windows && only_windows.is_none()) { continue; }
        let exploited = list.iter().any(|f| f.exploited);
        let severity = if list.iter().any(|f| f.severity.as_deref() == Some("critical")) { Some("critical".to_string()) } else { list[0].severity.clone() };
        findings.push(DotnetFinding { device_id, cve: cve.to_string(), state: if unresolved || !has_data || only_windows.is_some() { "unknown" } else { "vulnerable" }, kb: only_windows.clone().unwrap_or_else(|| kbs.join(" or ")),
            severity, exploited, title: list[0].title.clone(), release: list.iter().map(|f| f.release.clone()).min().unwrap_or_default() });
    }
    let crit = |f: &DotnetFinding| f.severity.as_deref() == Some("critical");
    findings.sort_by(|a, b| b.exploited.cmp(&a.exploited).then(crit(b).cmp(&crit(a))).then(a.cve.cmp(&b.cve)));
    let open: Vec<&DotnetFinding> = findings.iter().filter(|f| f.state == "vulnerable").collect();
    d.dotnet_state = Some(if !open.is_empty() { "vulnerable" } else if !findings.is_empty() { "unknown" } else { "patched" });
    d.dotnet_cve_count = Some(open.len() as i64);
    d.dotnet_exploited_count = Some(open.iter().filter(|f| f.exploited).count() as i64);
    d.dotnet_critical_count = Some(open.iter().filter(|f| crit(f)).count() as i64);
    d.dotnet_assumed_kb = assumed;
    // The update that closes the newest open CVE closes the older ones too (the updates are cumulative).
    let target: Vec<&DotnetFinding> = if open.is_empty() { findings.iter().collect() } else { open.clone() };
    if let Some(newest) = target.iter().max_by(|a, b| a.release.cmp(&b.release).then(b.cve.cmp(&a.cve))) {
        if !open.is_empty() { d.dotnet_needed_kb = Some(newest.kb.clone()); }
        let need_kbs: Vec<&str> = newest.kb.split(" or ").collect();
        let need_rel = newest.release.as_str();
        let reaches = |kb: &str, rel: &Option<String>| need_kbs.contains(&strip_kb(kb)) || rel.as_deref().is_some_and(|r| r >= need_rel);
        let mut pending: Vec<&(String, Option<String>)> = u.pending.iter().filter(|(k, r)| reaches(k, r)).collect();
        pending.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.cmp(&a.0)));
        d.dotnet_pending_kb = pending.first().map(|p| strip_kb(&p.0).to_string());
        let mut failed: Vec<&(String, String, Option<String>)> = u.failed.iter().filter(|(k, _, r)| reaches(k, r)).collect();
        failed.sort_by(|a, b| b.1.cmp(&a.1));
        d.dotnet_failed_kb = failed.first().map(|f| strip_kb(&f.0).to_string());
        d.dotnet_failed_at = failed.first().map(|f| f.1.clone());
    }
    (d, findings)
}
