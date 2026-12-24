//! The `processes` section: the sample's process tree, each process with
//! what is known about it and what it did, in the process-tree conventions of
//! the report: `name (PID n)` labels, details in `meta`, and leaf children
//! `what -> target` for its actions.
//!
//! Process `meta` keys: `path`, `commandline`, `timestamp` and `ended` (`+1.2s`
//! from the start of the detonation), `user`, `integrity`, `sha256`,
//! `working_directory`, `parent` (`name (PID n)`, only for a process whose
//! parent is not in the tree), `events` and `files` (paths it created).
//! Action `meta` keys: `timestamp`, `severity` (the rule level) and
//! `technique`.

use crate::event::{Event, Kind, basename, value_text};
use crate::report::{Analysis, display, domain, public_ip, technique};
use crate::scope::Member;
use crate::score::Level;
use malbox::prelude::TreeNode;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Processes in the tree.
const NODE_LIMIT: usize = 1000;
// Each node adds an object and a children array to the JSON nesting.
const DEPTH_LIMIT: usize = 24;
/// Detections shown per process, worst first.
const DETECTIONS_PER_PROCESS: usize = 50;
/// Network destinations shown per process.
const DESTINATIONS_PER_PROCESS: usize = 25;
/// Created files listed per process.
const FILES_PER_PROCESS: usize = 50;

/// Something a process did: a rule match or a network destination.
#[derive(Debug)]
struct Action {
    ts_ms: i64,
    what: String,
    target: Option<String>,
    level: Option<Level>,
    technique: Option<String>,
}

impl Action {
    fn node(&self, base_ms: i64) -> TreeNode {
        let mut meta = Map::new();
        meta.insert("timestamp".into(), offset(self.ts_ms, base_ms).into());
        if let Some(level) = self.level {
            meta.insert("severity".into(), level.as_str().into());
        }
        if let Some(technique) = &self.technique {
            meta.insert("technique".into(), technique.clone().into());
        }
        // The arrow marks an action even without a target, so a rule title that
        // names a program is not read as a process.
        let label = match &self.target {
            Some(target) => format!("{} -> {target}", self.what),
            None => format!("{} ->", self.what),
        };
        TreeNode {
            label,
            children: Vec::new(),
            meta: Value::Object(meta),
        }
    }
}

/// What the events say about one process of the set.
#[derive(Debug, Default)]
struct Details {
    created_ms: Option<i64>,
    first_ms: Option<i64>,
    exited_ms: Option<i64>,
    command_line: Option<String>,
    user: Option<String>,
    integrity: Option<String>,
    sha256: Option<String>,
    working_directory: Option<String>,
    parent: Option<u32>,
    parent_image: Option<String>,
    events: u64,
    files: Vec<String>,
    destinations: HashSet<String>,
    actions: Vec<Action>,
}

/// `+1.2s` after `base_ms`; earlier times are shown as `+0.0s`.
fn offset(ts_ms: i64, base_ms: i64) -> String {
    let ms = ts_ms.saturating_sub(base_ms).max(0);
    format!("+{}.{}s", ms / 1000, (ms % 1000) / 100)
}

/// The process a creation event creates.
fn created_pid(e: &Event) -> Option<u32> {
    e.pid_field("ProcessId").or(e.pid)
}

fn field(e: &Event, name: &str) -> Option<String> {
    e.fields
        .get(name)
        .and_then(value_text)
        .filter(|v| !v.is_empty())
        .map(|v| display(&v).into_owned())
}

/// The SHA-256 of a Sysmon `Hashes` field (`MD5=…,SHA256=…`).
fn sha256(hashes: &str) -> Option<String> {
    hashes.split(',').find_map(|part| {
        let (name, value) = part.split_once('=')?;
        (name.trim().eq_ignore_ascii_case("sha256")
            && value.len() == 64
            && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase())
    })
}

/// `host:port` (`[v6]:port`) of a connection, or the queried name of a DNS
/// event; `None` for private, loopback and similar addresses.
fn destination(e: &Event) -> Option<String> {
    let host = match e.kind {
        Kind::NetworkConnection => ["DestinationHostname", "DestinationIp"]
            .iter()
            .find_map(|n| e.text(n).filter(|v| !v.is_empty()))?,
        Kind::DnsQuery => return e.text("QueryName").as_deref().and_then(domain),
        _ => return None,
    };
    let host = match host.trim().parse::<IpAddr>() {
        Ok(ip) if !public_ip(ip) => return None,
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Err(_) => domain(&host)?,
    };
    Some(match e.text("DestinationPort").filter(|p| !p.is_empty()) {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// Labels of the tree's processes, and of other processes the events name.
struct Names {
    members: HashMap<u32, String>,
    images: HashMap<u32, String>,
}

impl Names {
    fn new(members: &[Member], events: &[Event]) -> Self {
        let mut images = HashMap::new();
        for e in events {
            if let (Some(pid), Some(image)) = (e.pid, e.text("Image")) {
                images.entry(pid).or_insert(image);
            }
        }
        let members = members
            .iter()
            .map(|m| {
                let image = m
                    .image
                    .as_deref()
                    .or(images.get(&m.pid).map(String::as_str));
                (m.pid, label(image, m.pid))
            })
            .collect();
        Self { members, images }
    }

    /// `name (PID n)`, preferring `image` when the process is not a member.
    fn of(&self, pid: u32, image: Option<&str>) -> String {
        self.members
            .get(&pid)
            .cloned()
            .unwrap_or_else(|| label(image.or(self.images.get(&pid).map(String::as_str)), pid))
    }
}

fn label(image: Option<&str>, pid: u32) -> String {
    format!("{} (PID {pid})", display(image.map_or("unknown", basename)))
}

/// Who a rule match is about and what it acted on.
fn subject(e: &Event, pid: Option<u32>, names: &Names) -> (Option<u32>, Option<String>) {
    match e.kind {
        Kind::ProcessCreation => {
            let child = created_pid(e);
            match (e.pid_field("ParentProcessId"), child) {
                (Some(parent), Some(child)) if parent != child => (
                    Some(parent),
                    Some(names.of(child, e.text("Image").as_deref())),
                ),
                _ => (child.or(pid), None),
            }
        }
        Kind::CreateRemoteThread | Kind::ProcessAccess => (
            pid,
            e.pid_field("TargetProcessId")
                .map(|t| names.of(t, e.text("TargetImage").as_deref())),
        ),
        Kind::NetworkConnection | Kind::DnsQuery => (pid, destination(e)),
        Kind::FileEvent => (pid, field(e, "TargetFilename")),
        Kind::RegistryEvent => (pid, field(e, "TargetObject")),
        _ => (pid, None),
    }
}

/// The most specific ATT&CK technique of a rule's tags.
fn attack(tags: &[String]) -> Option<String> {
    let ids: Vec<String> = tags.iter().filter_map(|t| technique(t)).collect();
    ids.iter()
        .find(|id| id.contains('.'))
        .or(ids.first())
        .cloned()
}

fn details(a: &Analysis<'_>, in_scope: &[&Event], names: &Names) -> HashMap<u32, Details> {
    let mut by_pid: HashMap<u32, Details> = a
        .scope
        .members
        .iter()
        .map(|m| (m.pid, Details::default()))
        .collect();
    for e in in_scope {
        if let Some(d) = e.pid.and_then(|pid| by_pid.get_mut(&pid)) {
            d.events = d.events.saturating_add(1);
            d.first_ms = Some(d.first_ms.map_or(e.ts_ms, |t| t.min(e.ts_ms)));
            match e.kind {
                Kind::ProcessExit => {
                    d.exited_ms.get_or_insert(e.ts_ms);
                }
                Kind::FileEvent if e.has_route("file_create") => {
                    if let Some(path) = field(e, "TargetFilename")
                        && d.files.len() < FILES_PER_PROCESS
                        && !d.files.contains(&path)
                    {
                        d.files.push(path);
                    }
                }
                Kind::NetworkConnection | Kind::DnsQuery => {
                    if let Some(target) = destination(e)
                        && d.destinations.len() < DESTINATIONS_PER_PROCESS
                        && d.destinations.insert(target.clone())
                    {
                        let what = if e.kind == Kind::DnsQuery {
                            "DNS lookup"
                        } else {
                            "Connection"
                        };
                        d.actions.push(Action {
                            ts_ms: e.ts_ms,
                            what: what.into(),
                            target: Some(target),
                            level: None,
                            technique: None,
                        });
                    }
                }
                _ => {}
            }
        }
        if e.kind == Kind::ProcessCreation
            && let Some(d) = created_pid(e).and_then(|pid| by_pid.get_mut(&pid))
        {
            d.created_ms = Some(d.created_ms.map_or(e.ts_ms, |t| t.min(e.ts_ms)));
            d.command_line = d.command_line.take().or_else(|| field(e, "CommandLine"));
            d.user = d.user.take().or_else(|| field(e, "User"));
            d.integrity = d.integrity.take().or_else(|| field(e, "IntegrityLevel"));
            d.sha256 = d
                .sha256
                .take()
                .or_else(|| e.text("Hashes").as_deref().and_then(sha256));
            d.working_directory = d
                .working_directory
                .take()
                .or_else(|| field(e, "CurrentDirectory"));
            d.parent = d.parent.or_else(|| e.pid_field("ParentProcessId"));
            d.parent_image = d.parent_image.take().or_else(|| e.text("ParentImage"));
        }
    }
    add_detections(a, &mut by_pid, names);
    by_pid
}

fn add_detections(a: &Analysis<'_>, by_pid: &mut HashMap<u32, Details>, names: &Names) {
    // One action per rule, actor and target; Sigma reports every matching event.
    let mut seen = HashSet::new();
    let mut detections: Vec<(u32, Action)> = Vec::new();
    for hit in a.sigma.hits.iter().filter(|h| h.in_scope) {
        // Kept events are in `seq` order; events not kept leave gaps.
        let event = a
            .bundle
            .events
            .binary_search_by_key(&hit.event_seq, |e| e.seq)
            .ok()
            .map(|i| &a.bundle.events[i]);
        let (actor, target) = match event {
            Some(e) => subject(e, hit.pid, names),
            None => (hit.pid, None),
        };
        let Some(actor) = actor.filter(|p| by_pid.contains_key(p)) else {
            continue;
        };
        if seen.insert((hit.rule_id.as_str(), actor, target.clone())) {
            detections.push((
                actor,
                Action {
                    ts_ms: hit.ts_ms,
                    what: display(&hit.title).into_owned(),
                    target,
                    level: Some(hit.level),
                    technique: attack(&hit.tags),
                },
            ));
        }
    }
    for hit in a.sequence {
        let Some(&actor) = hit.pids.first().filter(|p| by_pid.contains_key(p)) else {
            continue;
        };
        let target = hit
            .pids
            .iter()
            .find(|&&p| p != actor && by_pid.contains_key(&p))
            .map(|&p| names.of(p, None));
        detections.push((
            actor,
            Action {
                ts_ms: hit.first_ts,
                what: display(&hit.title).into_owned(),
                target,
                level: Some(hit.level),
                technique: attack(&hit.tags),
            },
        ));
    }
    // Worst first, so the per-process limit drops the least severe.
    detections.sort_by(|(_, x), (_, y)| y.level.cmp(&x.level).then(x.ts_ms.cmp(&y.ts_ms)));
    let mut shown: HashMap<u32, usize> = HashMap::new();
    for (actor, action) in detections {
        let count = shown.entry(actor).or_default();
        if *count < DETECTIONS_PER_PROCESS
            && let Some(d) = by_pid.get_mut(&actor)
        {
            *count += 1;
            d.actions.push(action);
        }
    }
}

fn process_meta(
    member: &Member,
    d: &Details,
    in_tree: &HashSet<u32>,
    names: &Names,
    base_ms: i64,
) -> Value {
    let mut meta = Map::new();
    let mut put = |key: &str, value: Option<String>| {
        if let Some(value) = value {
            meta.insert(key.into(), Value::String(value));
        }
    };
    put(
        "path",
        member.image.as_deref().map(|p| display(p).into_owned()),
    );
    put("commandline", d.command_line.clone());
    put(
        "timestamp",
        d.created_ms.or(d.first_ms).map(|t| offset(t, base_ms)),
    );
    put("ended", d.exited_ms.map(|t| offset(t, base_ms)));
    put("user", d.user.clone());
    put("integrity", d.integrity.clone());
    put("sha256", d.sha256.clone());
    put("working_directory", d.working_directory.clone());
    let parent = member.parent.or(d.parent).filter(|p| *p != member.pid);
    put(
        "parent",
        parent
            .filter(|p| !in_tree.contains(p))
            .map(|p| names.of(p, d.parent_image.as_deref())),
    );
    meta.insert("events".into(), d.events.into());
    if !d.files.is_empty() {
        meta.insert("files".into(), d.files.clone().into());
    }
    Value::Object(meta)
}

/// The sample's process tree and how many processes it holds.
pub fn tree(a: &Analysis<'_>, in_scope: &[&Event]) -> (Vec<TreeNode>, usize) {
    let members = &a.scope.members[..a.scope.members.len().min(NODE_LIMIT)];
    let names = Names::new(members, &a.bundle.events);
    let mut details = details(a, in_scope, &names);
    // Times count from the sample's start, not from when this collector
    // started recording, so every collector's tree of a run lines up.
    let base_ms = a
        .bundle
        .meta
        .roots
        .iter()
        .filter_map(|r| details.get(&r.pid))
        .filter_map(|d| d.created_ms.or(d.first_ms))
        .min()
        .or_else(|| a.bundle.meta.started_ms())
        .or_else(|| a.bundle.events.iter().map(|e| e.ts_ms).min())
        .unwrap_or_default();

    let pids: HashSet<u32> = members.iter().map(|m| m.pid).collect();
    let mut children: HashMap<u32, Vec<&Member>> = HashMap::new();
    let mut roots = Vec::new();
    for member in members {
        match member
            .parent
            .filter(|p| pids.contains(p) && *p != member.pid)
        {
            Some(parent) => children.entry(parent).or_default().push(member),
            None => roots.push(member),
        }
    }
    // Walk iteratively and assemble children bottom-up. Bound nesting for
    // downstream serializers and renderers as well as this traversal.
    let mut stack: Vec<_> = roots.into_iter().map(|m| (m, 1)).collect();
    let mut seen = HashSet::new();
    let mut order = Vec::new();
    while let Some((member, depth)) = stack.pop() {
        if !seen.insert(member.pid) {
            continue;
        }
        order.push((member, depth));
        if depth < DEPTH_LIMIT
            && let Some(kids) = children.remove(&member.pid)
        {
            stack.extend(kids.into_iter().map(|m| (m, depth + 1)));
        }
    }
    // A parent outside the drawn tree is named in `meta.parent` instead.
    let in_tree: HashSet<u32> = seen.iter().copied().collect();
    let mut tree = Vec::new();
    let mut built: HashMap<u32, Vec<TreeNode>> = HashMap::new();
    for (member, depth) in order.into_iter().rev() {
        let mut label = names.of(member.pid, None);
        if member.injected {
            label.push_str(" [injected]");
        }
        let mut d = details.remove(&member.pid).unwrap_or_default();
        let mut nodes = built.remove(&member.pid).unwrap_or_default();
        nodes.sort_by_key(|n| n.label.clone());
        d.actions.sort_by_key(|x| x.ts_ms);
        nodes.extend(d.actions.iter().map(|x| x.node(base_ms)));
        let node = TreeNode {
            label,
            meta: process_meta(member, &d, &in_tree, &names, base_ms),
            children: nodes,
        };
        if let Some(parent) = member.parent
            && depth > 1
        {
            built.entry(parent).or_default().push(node);
        } else {
            tree.push(node);
        }
    }
    (tree, seen.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Bundle, Meta, Route, Source, Stats};
    use crate::scope::Scope;
    use crate::scope::tests::event;
    use crate::score::Score;
    use crate::sequence::SeqHit;
    use crate::sigma::{LoadStats, SigmaHit, SigmaMatches};
    use malbox::prelude::Confidence;
    use serde_json::json;

    fn member(pid: u32, image: &str, parent: Option<u32>, injected: bool) -> Member {
        Member {
            pid,
            image: Some(image.into()),
            parent,
            injected,
        }
    }

    fn render(
        events: Vec<Event>,
        members: Vec<Member>,
        sigma: &SigmaMatches,
        sequence: &[SeqHit],
    ) -> Value {
        let bundle = Bundle {
            source: Source::Rustinel,
            meta: Meta::default(),
            events,
            notes: vec![],
            stats: Stats::default(),
        };
        let scope = Scope {
            in_scope: vec![true; bundle.events.len()],
            fallback: false,
            members,
        };
        let analysis = Analysis {
            bundle: &bundle,
            scope: &scope,
            sigma_stats: LoadStats::default(),
            sequence_rules: 0,
            sigma,
            sequence,
            score: Score {
                score: 0,
                classification: None,
                confidence: Confidence::Medium,
            },
            list_out_of_scope: false,
            notes: &[],
        };
        let in_scope: Vec<&Event> = bundle.events.iter().collect();
        serde_json::to_value(tree(&analysis, &in_scope).0).unwrap()
    }

    fn hit(rule: &str, level: Level, tags: &[&str], e: &Event) -> SigmaHit {
        SigmaHit {
            rule_id: rule.into(),
            title: rule.into(),
            level,
            tags: tags.iter().map(|t| (*t).into()).collect(),
            event_seq: e.seq,
            pid: e.pid,
            ts_ms: e.ts_ms,
            in_scope: true,
        }
    }

    #[test]
    fn processes_carry_their_details_and_outside_parent() {
        let events = vec![
            event(
                0,
                Kind::ProcessCreation,
                100,
                json!({"Image": "C:\\s\\sample.exe", "ProcessId": 100, "ParentProcessId": 40,
                       "ParentImage": "C:\\Windows\\explorer.exe", "CommandLine": "sample.exe -x",
                       "User": "WIN\\admin", "IntegrityLevel": "High",
                       "Hashes": format!("MD5={},SHA256={}", "a".repeat(32), "B".repeat(64))}),
            ),
            event(
                2,
                Kind::ProcessCreation,
                200,
                json!({"Image": "C:\\x\\child.exe", "ProcessId": 200, "ParentProcessId": 100}),
            ),
            event(3, Kind::ProcessExit, 200, json!({})),
        ];
        let mut create = event(
            1,
            Kind::FileEvent,
            100,
            json!({"TargetFilename": "C:\\x\\child.exe"}),
        );
        create.routes = vec![Route::category("file_create")];
        let mut events = events;
        events.insert(1, create);
        for (i, e) in events.iter_mut().enumerate() {
            e.seq = u64::try_from(i).unwrap();
        }
        let tree = render(
            events,
            vec![
                member(100, "C:\\s\\sample.exe", None, false),
                member(200, "C:\\x\\child.exe", Some(100), false),
            ],
            &SigmaMatches::default(),
            &[],
        );
        let root = &tree[0];
        assert_eq!(root["label"], "sample.exe (PID 100)");
        assert_eq!(
            root["meta"],
            json!({
                "path": "C:\\s\\sample.exe",
                "commandline": "sample.exe -x",
                "timestamp": "+0.0s",
                "user": "WIN\\admin",
                "integrity": "High",
                "sha256": "b".repeat(64),
                "parent": "explorer.exe (PID 40)",
                "events": 2,
                "files": ["C:\\x\\child.exe"],
            })
        );
        let child = &root["children"][0];
        assert_eq!(child["label"], "child.exe (PID 200)");
        assert_eq!(child["meta"]["timestamp"], "+2.0s");
        assert_eq!(child["meta"]["ended"], "+3.0s");
        assert!(child["meta"].get("parent").is_none(), "its parent is drawn");
    }

    #[test]
    fn detections_and_destinations_become_actions() {
        let creation = event(
            0,
            Kind::ProcessCreation,
            200,
            json!({"Image": "C:\\Windows\\System32\\whoami.exe", "ProcessId": 200, "ParentProcessId": 100}),
        );
        let connect = event(
            1,
            Kind::NetworkConnection,
            100,
            json!({"DestinationIp": "203.0.113.7", "DestinationPort": 443}),
        );
        let local = event(
            2,
            Kind::NetworkConnection,
            100,
            json!({"DestinationIp": "10.0.0.1", "DestinationPort": 445}),
        );
        let again = event(
            3,
            Kind::NetworkConnection,
            100,
            json!({"DestinationIp": "203.0.113.7", "DestinationPort": 443}),
        );
        let api = event(4, Kind::ApiCall, 100, json!({"Api": "IsDebuggerPresent"}));
        let sigma = SigmaMatches {
            hits: vec![
                hit(
                    "Whoami.EXE Execution",
                    Level::Medium,
                    &["attack.t1033"],
                    &creation,
                ),
                hit(
                    "Beacon",
                    Level::High,
                    &[
                        "attack.command-and-control",
                        "attack.t1071",
                        "attack.t1071.001",
                    ],
                    &connect,
                ),
                hit("Beacon", Level::High, &["attack.t1071.001"], &again),
                hit("Anti-debug", Level::Low, &[], &api),
            ],
            ..SigmaMatches::default()
        };
        let sequence = [SeqHit {
            rule_id: "mbx-seq-0002".into(),
            title: "Process hollowing".into(),
            level: Level::Critical,
            tags: vec!["attack.t1055.012".into()],
            pids: vec![100, 200],
            first_ts: 5000,
            last_ts: 5000,
            seqs: vec![],
            count: 1,
        }];
        let tree = render(
            vec![creation, connect, local, again, api],
            vec![
                member(100, "C:\\s\\sample.exe", None, false),
                member(200, "C:\\Windows\\System32\\whoami.exe", Some(100), false),
            ],
            &sigma,
            &sequence,
        );
        let children: Vec<(String, Value)> = tree[0]["children"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (c["label"].as_str().unwrap().to_string(), c["meta"].clone()))
            .collect();
        let labels: Vec<&str> = children.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(
            labels,
            [
                "whoami.exe (PID 200)",
                "Whoami.EXE Execution -> whoami.exe (PID 200)",
                "Connection -> 203.0.113.7:443",
                "Beacon -> 203.0.113.7:443",
                "Anti-debug ->",
                "Process hollowing -> whoami.exe (PID 200)",
            ]
        );
        let meta = |label: &str| &children.iter().find(|(l, _)| l == label).unwrap().1;
        assert_eq!(
            *meta("Beacon -> 203.0.113.7:443"),
            json!({"timestamp": "+1.0s", "severity": "high", "technique": "T1071.001"})
        );
        assert_eq!(
            meta("Process hollowing -> whoami.exe (PID 200)")["timestamp"],
            "+5.0s"
        );
        assert!(meta("Anti-debug ->").get("technique").is_none());
    }

    #[test]
    fn offsets_round_down_to_tenths_and_never_go_negative() {
        assert_eq!(offset(1_000_999, 1_000_000), "+0.9s");
        assert_eq!(offset(1_065_400, 1_000_000), "+65.4s");
        assert_eq!(offset(10, 1_000), "+0.0s");
    }
}
