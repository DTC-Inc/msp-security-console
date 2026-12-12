//! The .NET Framework: Microsoft's per-CVE updates for it against what each device installed. The CVRF here is Microsoft's real
//! 2026-Dec document, cut down (tests/fixtures/msrc-2026-dec-dotnet.json: the .NET Framework RCE CVE-2026-142748, exploited, and the
//! Windows CVE-2026-88108, which carries build 14393's cumulative update KB5134786). NinjaOne's rows have the shape its os-patch
//! queries answer with, named as Microsoft's update catalog titles those updates; the device ids and KBs outside Microsoft's data
//! are made up. Pinned below: a later update supersedes by the month it came out, the 1607 / Server 2016 update that is both a
//! Windows and a .NET fix, Server 2025 and Windows 11 24H2 sharing build 26100, and a device with nothing read staying unknown.
mod common;
use axum::extract::{Path, Query};
use axum::routing::{get, post};
use axum::{Json, Router};
use common::*;
use msp_console::connectors::msrc::Msrc;
use msp_console::connectors::ninja::Ninja;
use msp_console::connectors::ninja_os::NinjaOs;
use msp_console::contract::EvidenceRequest;
use msp_console::ops::Store;
use msp_console::windows::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

both!(the_jobs_match_the_framework_and_the_ops_open_each_count);

const DEC: &str = include_str!("fixtures/msrc-2026-dec-dotnet.json");
const NET_CVE: &str = "CVE-2026-142748";

fn dec() -> (Vec<Fix>, Vec<DotnetFix>) {
    let doc: Cvrf = serde_json::from_str(DEC).expect("the fixture is Microsoft's CVRF shape");
    let windows = msrc_fixes(&doc);
    let net = msrc_dotnet_fixes(&doc, "2026-12", &windows);
    (windows, net)
}
fn key(build: i64, server: bool) -> (Vec<DotnetFix>, Vec<Fix>) {
    let (w, n) = dec();
    (n.into_iter().filter(|f| f.build_major == build && f.server == server).collect(), w.into_iter().filter(|f| f.build_major == build && f.server == server).collect())
}
fn upd(installed: &[(&str, &str)]) -> DotnetUpdates {
    DotnetUpdates { installed: installed.iter().map(|(k, r)| (k.to_string(), (!r.is_empty()).then(|| r.to_string()))).collect(), ..Default::default() }
}
fn run(build: i64, server: bool, rev: Option<i64>, windows: &[&str], u: &DotnetUpdates) -> (DotnetDevice, Vec<DotnetFinding>) {
    let (n, w) = key(build, server);
    dotnet_device(7, rev, &windows.iter().map(|k| k.to_string()).collect::<Vec<_>>(), u, &n, &w)
}

// ---------------------------------------------------------------- 1. Microsoft's data

#[test]
fn the_december_cvrf_names_the_framework_products_and_the_windows_each_runs_on() {
    assert_eq!(release_month("2026-Dec").as_deref(), Some("2026-12"));
    assert_eq!(release_month("2026-Jan").as_deref(), Some("2026-01"));
    assert!(release_month("nonsense").is_none() && release_month("26-Dec").is_none());
    let (windows, net) = dec();
    assert_eq!(net.len(), 20, "one row per .NET product of the CVE, each with its KB: the Windows ones are not these");
    assert!(net.iter().all(|f| f.cve == NET_CVE && f.release == "2026-12" && f.exploited && f.severity.as_deref() == Some("critical")), "{net:?}");
    let by = |id: &str| net.iter().find(|f| f.product_id == id).unwrap_or_else(|| panic!("{id}"));
    // Where each product runs: (server, build). 24H2 and Server 2025 share 26100 and are told apart by `server`.
    for (id, os) in [("12079-21985", (false, 26100)), ("12079-12436", (true, 26100)), ("12079-21986", (false, 26200)), ("12079-21984", (false, 19045)),
                     ("11676-21983", (false, 19044)), ("11676-22029", (false, 17763)), ("11676-11571", (true, 17763)), ("12079-11923", (true, 20348)),
                     ("11650-22028", (false, 14393)), ("11650-10816", (true, 14393)), ("12078-21987", (false, 28000))] {
        assert_eq!((by(id).server, by(id).build_major), os, "{}", by(id).product);
    }
    assert_eq!(by("12079-21989").build_major, 26300, "26H2: a release the console's table doesn't hold has the build Microsoft's own Windows rows of that month give");
    assert_eq!(windows.iter().find(|f| f.product.contains("26H2")).map(|f| f.build_major), Some(26300));
    // The KB, and the Framework's own version, which is not a build.
    assert_eq!((by("11650-10816").kb.as_str(), by("11650-10816").fixed_version.as_deref()), ("5137295", Some("4.8.4813.0")));
    assert_eq!((by("11723-10816").kb.as_str(), by("11723-10816").fixed_version.as_deref()), ("5134786", Some("2.0.50727.8990 AND 4.7.4152.0")));
    assert_eq!(by("12079-21985").kb, "5137282");
    assert_eq!(by("12079-12436").kb, "5137282", "the same update serves 24H2 and Server 2025");
    // The exploitation threat of 2026-Dec's .NET CVE names no product: it is read as the CVE's, so every row says it (a threat naming no product is not one for none).
    // MSRC gives no Supercedence for these updates: the CVRF's .NET rows never carry one, which is why "later" is by month.
    let doc: Value = serde_json::from_str(DEC).unwrap();
    let carries = |v: &Value| v["Remediations"].as_array().unwrap().iter().any(|r| r.get("Supercedence").is_some());
    let net_cve = doc["Vulnerability"].as_array().unwrap().iter().find(|v| v["CVE"] == NET_CVE).unwrap();
    assert!(!carries(net_cve));
    // Not the Framework's: Dynamics running on it, and a Framework product on a Windows this console doesn't know.
    let odd = json!({ "ProductTree": { "FullProductName": [
        { "ProductID": "1", "Value": "Microsoft Dynamics 365 (on-premises) version 9.1 on Microsoft .NET Framework 3.5 AND 4.8.1" },
        { "ProductID": "2", "Value": "Microsoft .NET Framework 4.8 on Windows 11 version 99H9" },
        { "ProductID": "3", "Value": "Microsoft .NET Framework 4.8 on Windows Server 2022 (Server Core installation)" } ] },
        "Vulnerability": [{ "CVE": "CVE-2026-1", "Remediations": [{ "Description": { "Value": "5100000" }, "ProductID": ["1", "2", "3"], "Type": 2, "FixedBuild": "4.8.1.0" }] }] });
    let odd: Cvrf = serde_json::from_value(odd).unwrap();
    let got = msrc_dotnet_fixes(&odd, "2026-12", &[]);
    assert_eq!(got.iter().map(|f| (f.product_id.as_str(), f.server, f.build_major)).collect::<Vec<_>>(), [("3", true, 20348)]);
}

#[test]
fn a_build_key_is_build_and_server_for_the_framework_too() {
    let (client, cw) = key(26100, false);
    let (server, sw) = key(26100, true);
    assert_eq!(client.iter().map(|f| f.product_id.as_str()).collect::<Vec<_>>(), ["12079-21985"], "24H2 is the one client release on 26100");
    assert_eq!(server.iter().map(|f| f.product_id.as_str()).collect::<Vec<_>>(), ["12079-12436"]);
    assert!(cw.iter().all(|f| !f.server) && sw.iter().all(|f| f.server) && cw.iter().all(|f| f.kb != "5134633") && sw.iter().any(|f| f.kb == "5134633"), "the Windows fixes differ by key");
    // The same KB closes it on both, and each device is judged on its own key.
    let u = upd(&[("5137282", "2026-12")]);
    assert_eq!(run(26100, false, None, &[], &u).0.dotnet_state, Some("patched"));
    assert_eq!(run(26100, true, None, &[], &u).0.dotnet_state, Some("patched"));
    // Server 2025 with only November's update is open, 24H2 with December's is closed: no device inherits the other's.
    let old = upd(&[("5136000", "2026-11")]);
    assert_eq!(run(26100, true, None, &[], &old).0.dotnet_state, Some("vulnerable"));
    // A build with no .NET CVE held has no .NET state at all.
    assert_eq!(run(22631, false, None, &[], &old).0.dotnet_state, None, "23H2 isn't in this month's data");
}

// ---------------------------------------------------------------- 2. one device against the CVE

#[test]
fn a_later_update_for_the_same_windows_closes_it_and_an_earlier_one_does_not() {
    // Windows 10 22H2: the 3.5 and 4.8 update is KB5137288, the 3.5 and 4.8.1 one KB5137285; the device's version isn't known, so either closes it.
    let open = run(19045, false, Some(7940), &[], &upd(&[("5136000", "2026-11")]));
    assert_eq!((open.0.dotnet_state, open.0.dotnet_cve_count, open.0.dotnet_exploited_count, open.0.dotnet_critical_count), (Some("vulnerable"), Some(1), Some(1), Some(1)));
    assert_eq!((open.1[0].cve.as_str(), open.1[0].kb.as_str(), open.1[0].state, open.1[0].exploited), (NET_CVE, "5137285 or 5137288", "vulnerable", true));
    assert_eq!(open.0.dotnet_needed_kb.as_deref(), Some("5137285 or 5137288"));
    for (what, u) in [("the named update, the 4.8 one", upd(&[("5137288", "2026-12")])), ("the named update, the 4.8.1 one", upd(&[("KB5137285", "")])),
                      ("a January update that supersedes it", upd(&[("5199001", "2027-01")])), ("a December preview, released in the same month", upd(&[("5138888", "2026-12")]))] {
        let (d, f) = run(19045, false, Some(7940), &[], &u);
        assert_eq!((d.dotnet_state, f.len(), d.dotnet_cve_count), (Some("patched"), 0, Some(0)), "{what}");
    }
    // Updates are cumulative, so the newest of several is the one that counts.
    assert_eq!(run(19045, false, None, &[], &upd(&[("5136000", "2026-11"), ("5199001", "2027-01")])).0.dotnet_state, Some("patched"));
    assert!(run(19045, false, None, &[], &upd(&[("5136000", "2026-11"), ("5135000", "2026-10")])).1.iter().all(|f| f.state == "vulnerable"));
}

#[test]
fn build_14393s_dotnet_fix_is_the_windows_cumulative_update() {
    let (n, w) = key(14393, true);
    assert_eq!(n.iter().map(|f| (f.kb.as_str(), f.fixed_version.as_deref().unwrap())).collect::<std::collections::BTreeSet<_>>(),
               [("5134786", "2.0.50727.8990 AND 4.7.4152.0"), ("5137295", "4.8.4813.0")].into_iter().collect(), "3.5 and 4.6.2 to 4.7.2 in the Windows update, 4.8 in its own");
    assert!(w.iter().any(|f| f.kb == "5134786" && f.fixed_rev == 9782), "the same KB is Microsoft's Windows fix for 14393");
    // A revision at or past it counts, from the build or from the Windows update it installed; one below doesn't.
    for (what, rev, win) in [("revision from the build", Some(9782), vec![]), ("a later revision", Some(9900), vec![]), ("the Windows update installed", None, vec!["5134786"])] {
        let (d, f) = run(14393, true, rev, &win, &DotnetUpdates::default());
        // The 4.8 update is a separate KB and which Framework the device runs isn't known: a finding with state `unknown` naming that
        // KB, never `patched`, and never counted as open.
        assert_eq!((d.dotnet_state, d.dotnet_cve_count, d.dotnet_needed_kb.as_deref()), (Some("unknown"), Some(0), None), "{what}");
        assert_eq!(f.iter().map(|x| (x.state, x.kb.as_str())).collect::<Vec<_>>(), [("unknown", "5137295")], "{what}");
        assert_eq!(d.dotnet_assumed_kb.as_deref(), Some("5137295"), "{what}");
    }
    let below = run(14393, true, Some(9781), &[], &upd(&[("5136000", "2026-11")]));
    assert_eq!((below.0.dotnet_state, below.0.dotnet_needed_kb.as_deref(), below.0.dotnet_assumed_kb), (Some("vulnerable"), Some("5134786 or 5137295"), None));
    // With the 4.8 update installed there is nothing to assume.
    let both = run(14393, true, Some(9782), &["5134786"], &upd(&[("5137295", "2026-12")]));
    assert_eq!((both.0.dotnet_state, both.0.dotnet_assumed_kb), (Some("patched"), None));
    // The client release on 14393 (Windows 10 1607) is the same.
    assert_eq!(run(14393, false, Some(9782), &[], &DotnetUpdates::default()).0.dotnet_state, Some("unknown"));
}

#[test]
fn a_device_nothing_was_read_for_is_unknown_never_fixed() {
    let (d, f) = run(19045, false, None, &[], &DotnetUpdates::default());
    assert_eq!((d.dotnet_state, d.dotnet_cve_count, f.len(), f[0].state), (Some("unknown"), Some(0), 1, "unknown"), "no revision and no update read: unknown, and not counted as open");
    assert_eq!(d.dotnet_needed_kb, None);
    // An update installed whose month can't be told, and that isn't one of Microsoft's: the same.
    let (d, f) = run(19045, false, Some(7940), &[], &upd(&[("5100001", "")]));
    assert_eq!((d.dotnet_state, f[0].state), (Some("unknown"), "unknown"));
    // Windows updates read, no .NET one: that is what a device missing the update looks like, so open.
    assert_eq!(run(19045, false, None, &["5134642"], &DotnetUpdates::default()).0.dotnet_state, Some("vulnerable"));
    // One that is read and known to be older is open, however many.
    assert_eq!(run(19045, false, None, &[], &upd(&[("5136000", "2026-11"), ("5100001", "")])).0.dotnet_state, Some("unknown"));
}

#[test]
fn ninjaones_waiting_and_failed_updates_say_what_would_close_it() {
    let mut u = upd(&[("5136000", "2026-11")]);
    u.pending = vec![("5136001".into(), Some("2026-11".into())), ("5137288".into(), None)];
    u.failed = vec![("KB5137285".into(), "2026-12-03T03:00:00.000Z".into(), None), ("5137288".into(), "2026-12-01T03:00:00.000Z".into(), None), ("5100000".into(), "2026-12-05T03:00:00.000Z".into(), Some("2026-10".into()))];
    let (n, w) = key(19045, false);
    let (d, _) = dotnet_device(7, Some(7940), &[], &u, &n, &w);
    assert_eq!((d.dotnet_state, d.dotnet_pending_kb.as_deref()), (Some("vulnerable"), Some("5137288")), "an older update waiting isn't the fix");
    assert_eq!((d.dotnet_failed_kb.as_deref(), d.dotnet_failed_at.as_deref()), (Some("5137285"), Some("2026-12-03T03:00:00.000Z")), "the newest failure of an update that reaches it; an October one doesn't");
    // A later update waiting or failing counts, by the month it came out.
    let mut u = upd(&[("5136000", "2026-11")]);
    u.pending = vec![("5199002".into(), Some("2027-01".into()))];
    assert_eq!(dotnet_device(7, Some(7940), &[], &u, &n, &w).0.dotnet_pending_kb.as_deref(), Some("5199002"));
}

// ---------------------------------------------------------------- 3. NinjaOne's rows

fn inst(name: &str, extra: Value) -> Value {
    let mut v = json!({ "id": "1", "deviceId": 701, "name": name, "status": "INSTALLED", "installedAt": 1796000000 });
    v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    v
}

#[test]
fn only_the_frameworks_cumulative_updates_that_installed_are_read() {
    let r = dotnet_update_row(&inst("2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 24H2 for x64 (KB5137282)", json!({}))).unwrap();
    assert_eq!((r.0, r.1.as_str(), r.3.as_deref()), (701, "5137282", Some("2026-12")), "the KB and the month from the name");
    assert_eq!(dotnet_update_row(&inst("2026-12 Cumulative Update for .NET Framework 3.5 and 4.8 for Windows 10 Version 22H2 for ARM64 (KB5139773)", json!({ "kbNumber": "KB5139773" }))).unwrap().1, "5139773");
    assert_eq!(dotnet_update_row(&inst("2024-05 Security and Quality Rollup for .NET Framework 3.5, 4.7.2 for Windows Server 2019 (KB5037000)", json!({}))).unwrap().3.as_deref(), Some("2024-05"));
    assert_eq!(dotnet_update_row(&inst("Cumulative Update for .NET Framework 3.5 and 4.8.1 (KB5137282)", json!({}))).unwrap().3, None, "no month in the name: none, never guessed");
    assert!(dotnet_update_row(&inst("2026-12 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5135566)", json!({}))).is_none(), "Windows' own");
    assert!(dotnet_update_row(&inst("2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 24H2 for x64 (KB5137282)", json!({ "status": "FAILED" }))).is_none());
    assert!(dotnet_update_row(&inst("2026-12 Update for Microsoft .NET 8.0.12 (KB5100000)", json!({}))).is_none(), ".NET (Core) isn't the Framework");
    assert!(dotnet_update_row(&inst("2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 (KB5137282)", json!({ "deviceId": null }))).is_none());
    // And the Windows rows stay the Windows match's: the same title is not one of its updates.
    assert!(os_update_row(&inst("2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 24H2 for x64 (KB5137282)", json!({}))).is_none());
    assert!(is_dotnet_name("2026-12 Cumulative Update for .NET Framework 4.8") && !is_dotnet_name("2026-12 Cumulative Update for Windows 11 Version 24H2"));
    assert_eq!(name_release("2026-12 Cumulative Update").as_deref(), Some("2026-12"));
    assert_eq!(name_release("2026-13 nonsense"), None);
}

// ---------------------------------------------------------------- 4. the jobs end to end, and the ops

type H = Arc<std::sync::Mutex<HashMap<String, u32>>>;

/// MSRC (one month, Microsoft's real December data) and NinjaOne, made up. Windows devices:
///   801 Windows 10 22H2, its Windows update installed, no .NET update; the 3.5 and 4.8 one is approved and waiting, the 4.8.1 one failed
///   802 Windows 11 24H2 with December's Windows and .NET updates
///   803 Server 2025 on the same build 26100, nothing read at all
///   804 Server 2016: its Windows update installed, which is also the 3.5 and 4.6.2 .NET fix
///   805 Windows 11 24H2 with only November's .NET update, and a Windows update Microsoft's data doesn't name
async fn vendors() -> String {
    let h: H = Default::default();
    let index = json!({ "value": [{ "ID": "2026-Dec", "InitialReleaseDate": "2026-12-08T08:00:00Z", "CurrentReleaseDate": "2026-12-09T08:00:00Z" }] });
    let dec: Value = serde_json::from_str(DEC).unwrap();
    let at = chrono::Utc::now().timestamp();
    let r = Router::new()
        .route("/msrc/updates", get(move || { let i = index.clone(); async move { Json(i) } }))
        .route("/msrc/cvrf/{id}", get(move |Path(_): Path<String>| { let d = dec.clone(); async move { Json(d) } }))
        .route("/ninja/ws/oauth/token", post(|| async { Json(json!({ "access_token": "b", "expires_in": 3600 })) }))
        .route("/ninja/v2/queries/os-patch-installs", get(move |Query(q): Query<HashMap<String, String>>| async move {
            let row = |d: i64, name: &str, kb: &str| json!({ "id": format!("{d}-{kb}"), "deviceId": d, "name": name, "kbNumber": format!("KB{kb}"), "status": "INSTALLED", "installedAt": at });
            if q.get("status").map(String::as_str) == Some("FAILED") {
                return Json(json!({ "results": [{ "id": "f1", "deviceId": 801, "name": "2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 10 Version 22H2 for x64 (KB5137285)",
                    "kbNumber": "KB5137285", "status": "FAILED", "installedAt": at }], "cursor": null }));
            }
            Json(json!({ "results": [
                row(801, "2026-12 Cumulative Update for Windows 10 Version 22H2 for x64-based Systems (KB5134642)", "5134642"),
                row(802, "2026-12 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5135659)", "5135659"),
                row(802, "2026-12 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 24H2 for x64 (KB5137282)", "5137282"),
                row(804, "2026-12 Cumulative Update for Windows Server 2016 for x64-based Systems (KB5134786)", "5134786"),
                row(805, "2026-11 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5131111)", "5131111"),
                row(805, "2026-11 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 24H2 for x64 (KB5136000)", "5136000")], "cursor": null }))
        }))
        .route("/ninja/v2/queries/os-patches", get(move |Query(q): Query<HashMap<String, String>>| async move {
            Json(json!({ "results": if q.get("status").map(String::as_str) == Some("APPROVED") { json!([{ "id": "a1", "deviceId": 801,
                "name": "2026-12 Cumulative Update for .NET Framework 3.5 and 4.8 for Windows 10 Version 22H2 for x64 (KB5137288)", "timestamp": at }]) } else { json!([]) }, "cursor": null }))
        }))
        .with_state(h);
    serve(r).await
}

async fn seed_devices(pool: &msp_console::db::Pool) {
    msp_console::on_pool!(pool, p, _ => {
        sqlx::query("INSERT INTO client (org_id, name, name_key) VALUES (7, 'Alpha Dental', 'alpha dental'), (8, 'Bravo Ortho', 'bravo ortho')").execute(p).await.unwrap();
        for (id, org, name, class, os, build) in [(801, 7, "ALPHA-1", "desktop", "Windows 10 Pro", "19045"), (802, 8, "BRAVO-1", "desktop", "Windows 11 Pro", "26100"),
            (803, 7, "ALPHA-DC", "server", "Windows Server 2025 Standard", "26100"), (804, 8, "BRAVO-SRV", "server", "Windows Server 2016 Standard", "14393"),
            (805, 7, "ALPHA-5", "desktop", "Windows 11 Pro", "26100"), (806, 8, "BRAVO-MAC", "laptop", "macOS 15", "15.1")] {
            sqlx::query("INSERT INTO device (device_id, org_id, name, device_class, os_name, os_build) VALUES ($1, $2, $3, $4, $5, $6)")
                .bind(id as i64).bind(org as i64).bind(name).bind(class).bind(os).bind(build).execute(p).await.unwrap();
        }
    });
}

async fn op(store: &Store, body: Value) -> Value {
    let (code, a) = store.call(&EvidenceRequest::parse(body.to_string().as_bytes()).unwrap()).await;
    assert_eq!(code, 200, "{a}");
    a
}

async fn the_jobs_match_the_framework_and_the_ops_open_each_count(db: TestDb) {
    let base = vendors().await;
    seed_devices(&db.pool).await;
    let http = msp_console::http_client();
    let ninja = Arc::new(Ninja::new(&format!("{base}/ninja"), "id", "secret", http.clone()));
    let os = NinjaOs::new(ninja.clone()).sync(&db.pool).await.unwrap();
    assert_eq!(os.detail["dotnet_updates"].as_i64(), Some(2), "{}", os.detail);
    assert_eq!(count(&db.pool, "SELECT count(*) FROM os_update_installed").await, 4, "the Windows updates, and none of the Framework's");
    assert_eq!(count(&db.pool, "SELECT count(*) FROM os_dotnet_installed").await, 2);
    assert_eq!(count(&db.pool, "SELECT count(*) FROM os_patch WHERE kind = 'dotnet'").await, 2, "the waiting one and the failed one, beside the OS rows");
    let m = Msrc::new(&format!("{base}/msrc"), http.clone());
    let o = m.sync(&db.pool).await.unwrap();
    assert_eq!(o.detail["match"]["dotnet_by_state"], json!({ "vulnerable": 2, "unknown": 2, "patched": 1 }), "{}", o.detail);
    assert_eq!(o.detail["match"]["by_state"], json!({ "patched": 3, "unknown": 2 }), "the Windows states are the Windows match's, unchanged: {}", o.detail);
    assert_eq!(count(&db.pool, "SELECT count(*) FROM sec_msrc_dotnet_fix WHERE cve = 'CVE-2026-142748' AND release = '2026-12'").await, 20);
    // Read again: the same, and a second NinjaOne sweep (the two-day overlap) changes nothing.
    NinjaOs::new(ninja).sync(&db.pool).await.unwrap();
    let again = m.sync(&db.pool).await.unwrap();
    assert_eq!(again.detail["match"]["dotnet_by_state"], o.detail["match"]["dotnet_by_state"]);
    // An instance that loaded the month before this change holds its Windows rows and no Framework ones, and Microsoft hasn't
    // revised the month since: only migration 0033's reset makes the next sweep read it once more.
    msp_console::on_pool!(&db.pool, p, _ => { sqlx::query("DELETE FROM sec_msrc_dotnet_fix").execute(p).await.unwrap(); });
    let stale = m.sync(&db.pool).await.unwrap();
    assert_eq!(stale.detail["months_loaded"].as_i64(), Some(0), "an already-read month isn't read again: {}", stale.detail);
    assert_eq!(count(&db.pool, "SELECT count(*) FROM sec_msrc_dotnet_fix").await, 0);
    let reset = include_str!("../migrations/sqlite/0033_dotnet.sql").lines().find(|l| l.starts_with("UPDATE sec_msrc_doc")).expect("the migration resets the loaded months");
    assert_eq!(Some(reset), include_str!("../migrations/postgres/0033_dotnet.sql").lines().find(|l| l.starts_with("UPDATE sec_msrc_doc")));
    msp_console::on_pool!(&db.pool, p, _ => { sqlx::query(reset).execute(p).await.unwrap(); });
    let after = m.sync(&db.pool).await.unwrap();
    assert_eq!(after.detail["months_loaded"].as_i64(), Some(1), "{}", after.detail);
    assert_eq!(count(&db.pool, "SELECT count(*) FROM sec_msrc_dotnet_fix WHERE cve = 'CVE-2026-142748' AND release = '2026-12'").await, 20);
    assert_eq!(after.detail["match"]["dotnet_by_state"], o.detail["match"]["dotnet_by_state"]);

    let store = Store::new(db.pool.clone());
    let a = op(&store, json!({ "op": "windows.devices", "params": {} })).await;
    assert_eq!(a["totals"], json!({ "devices": 5, "vulnerable": 0, "unknown": 2, "patched": 3, "untracked": 0 }), "{a}");
    assert_eq!(a["dotnet_totals"], json!({ "vulnerable": 2, "unknown": 2, "patched": 1 }), "{a}");
    let rows = a["data"].as_array().unwrap();
    assert_eq!(rows.iter().map(|r| r["device_id"].as_i64().unwrap()).collect::<Vec<_>>(), [801, 805, 803, 804, 802], "worst first, by the worse of Windows and .NET: {a}");
    let by = |id: i64| rows.iter().find(|r| r["device_id"] == id).unwrap();
    let d = by(801);
    assert_eq!((d["state"].as_str(), d["dotnet_state"].as_str(), d["dotnet_needed_kb"].as_str(), d["dotnet_pending_kb"].as_str(), d["dotnet_failed_kb"].as_str(), d["dotnet_cve_count"].as_i64()),
               (Some("patched"), Some("vulnerable"), Some("5137285 or 5137288"), Some("5137288"), Some("5137285"), Some(1)), "{d}");
    assert!(d["update_pending_kb"].is_null() && d["update_failed_kb"].is_null(), "the Framework's waiting update isn't a Windows one: {d}");
    assert_eq!((by(802)["dotnet_state"].as_str(), by(802)["dotnet_assumed_kb"].is_null()), (Some("patched"), true));
    assert_eq!((by(804)["dotnet_state"].as_str(), by(804)["dotnet_assumed_kb"].as_str()), (Some("unknown"), Some("5137295")), "the Windows update closes the 3.5 and 4.6.2 fix; 4.8 may still need its own, so unknown");
    assert_eq!((by(803)["state"].as_str(), by(803)["dotnet_state"].as_str(), by(803)["dotnet_cve_count"].as_i64()), (Some("unknown"), Some("unknown"), Some(0)), "Server 2025 with nothing read: unknown, not fixed");
    assert_eq!((by(805)["state"].as_str(), by(805)["dotnet_state"].as_str()), (Some("unknown"), Some("vulnerable")), "24H2 on the same build 26100 with only November's update");
    // A state narrows to the .NET one, and a CVE's device count opens exactly its devices.
    let a = op(&store, json!({ "op": "windows.devices", "params": { "state": "dotnet_vulnerable" } })).await;
    assert_eq!(a["data"].as_array().unwrap().iter().map(|r| r["device_id"].as_i64().unwrap()).collect::<Vec<_>>(), [801, 805]);
    let a = op(&store, json!({ "op": "windows.cves", "params": {} })).await;
    let cves = a["data"].as_array().unwrap();
    assert_eq!(cves.len(), 1, "{a}");
    assert_eq!((cves[0]["cve_id"].as_str(), cves[0]["devices"].as_i64(), cves[0]["exploited"].as_bool()), (Some(NET_CVE), Some(2), Some(true)));
    assert_eq!(cves[0]["dotnet_kbs"], json!([{ "kb": "5137282", "devices": 1 }, { "kb": "5137285 or 5137288", "devices": 1 }]), "24H2 has one update, 22H2 two (3.5 and 4.8 or 4.8.1)");
    assert_eq!(cves[0]["kbs"], json!([]));
    let d = op(&store, json!({ "op": "windows.devices", "params": { "cve_id": NET_CVE } })).await;
    assert_eq!((d["totals"]["devices"].as_i64(), d["data"].as_array().map(Vec::len)), (Some(2), Some(2)), "{d}");
    let a = op(&store, json!({ "op": "windows.cves", "params": { "device_id": 801 } })).await;
    assert_eq!(a["data"].as_array().unwrap().len() as i64, by(801)["dotnet_cve_count"].as_i64().unwrap() + by(801)["cve_count"].as_i64().unwrap(), "the device's counts are its rows");
    let a = op(&store, json!({ "op": "windows.cves", "params": { "org_id": 8 } })).await;
    assert_eq!(a["data"].as_array().unwrap().len(), 0, "Bravo's devices are patched");
    // The evidence model: the Framework is product msrc:dotnet, and the CVE is on the two devices that need the update.
    assert_eq!(count(&db.pool, "SELECT count(*) FROM sec_evidence WHERE source = 'msrc' AND product_key = 'msrc:dotnet'").await, 5);
    assert_eq!(count(&db.pool, "SELECT count(*) FROM sec_evidence_cve WHERE source = 'msrc' AND product_key = 'msrc:dotnet'").await, 2);
    let a = op(&store, json!({ "op": "cve.get", "params": { "cve_id": NET_CVE } })).await;
    assert_eq!(a["data"]["devices_by_source"]["msrc"].as_i64(), Some(2), "{a}");
}
