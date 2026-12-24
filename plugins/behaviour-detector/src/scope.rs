//! The sample's process set: which events belong to the sample.

use crate::event::{Bundle, Event, Kind, Meta, Source, basename, value_u32};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// The Idle (0) and System (4) processes. ETW reports the kernel worker
/// threads a syscall starts in System, and the threads System starts in
/// every process (thread-pool workers), as remote threads. Neither is an
/// injection, and System in the set would pull in every process it starts
/// a thread in.
const KERNEL_PIDS: [u32; 2] = [0, 4];

/// capemon calls whose `ProcessId` argument names the process they write
/// code into or start a thread in: how a sample injects, and how capemon
/// follows it there.
const INJECTION_APIS: [&str; 10] = [
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtCreateThread",
    "NtCreateThreadEx",
    "RtlCreateUserThread",
    "NtQueueApcThread",
    "NtQueueApcThreadEx",
    "NtWriteVirtualMemory",
    "WriteProcessMemory",
    "NtMapViewOfSection",
];

/// Fields that name the file an event touched.
const PATH_FIELDS: [&str; 2] = ["TargetFilename", "ImageLoaded"];

/// One process of the sample's set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub pid: u32,
    pub image: Option<String>,
    pub parent: Option<u32>,
    /// Joined through a remote thread from a member.
    pub injected: bool,
}

/// Which events are in scope.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    /// Per event, by position in [`Bundle::events`].
    pub in_scope: Vec<bool>,
    /// Nothing identified the sample's processes: no event is attributable.
    pub fallback: bool,
    /// Members in the order they joined.
    pub members: Vec<Member>,
}

impl Scope {
    pub fn contains(&self, index: usize) -> bool {
        self.in_scope.get(index).copied().unwrap_or(false)
    }

    pub fn out_of_scope(&self) -> usize {
        self.in_scope.iter().filter(|s| !**s).count()
    }
}

pub fn compute(bundle: &Bundle) -> Scope {
    let mut scope = match bundle.source {
        Source::Capemon if !bundle.meta.roots.is_empty() => capemon(bundle),
        Source::Capemon => monitored(&bundle.events),
        Source::Rustinel => rustinel(bundle),
    };
    let tools = ToolPaths::new(&bundle.meta);
    if !tools.is_empty() {
        for (event, in_scope) in bundle.events.iter().zip(&mut scope.in_scope) {
            if *in_scope && tools.touches(event) {
                *in_scope = false;
            }
        }
    }
    scope
}

/// The directories of analysis tools (`Meta::tool_paths`): what an injected
/// monitor does under them inside the sample's process is not the sample's.
pub struct ToolPaths(Vec<String>);

impl ToolPaths {
    pub fn new(meta: &Meta) -> Self {
        Self(
            meta.tool_paths
                .iter()
                .map(|path| {
                    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
                    path.trim_end_matches(['\\', '/']).to_lowercase()
                })
                .filter(|path| !path.is_empty())
                .collect(),
        )
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether the event touched a file under one of the directories.
    pub fn touches(&self, event: &Event) -> bool {
        PATH_FIELDS.iter().any(|field| {
            event.text(field).is_some_and(|path| {
                let path = path.to_lowercase();
                self.0.iter().any(|tool| {
                    path.strip_prefix(tool.as_str())
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['\\', '/']))
                })
            })
        })
    }
}

/// The process a capemon event of stream `pid` leads to: a child it
/// created, or a process it injected into.
pub fn followed(event: &Event, pid: u32) -> Option<u32> {
    let next = match event.kind {
        Kind::ProcessCreation => event
            .pid
            .filter(|_| event.pid_field("ParentProcessId") == Some(pid)),
        Kind::ApiCall => injection_target(event),
        _ => None,
    }?;
    (next != pid && !KERNEL_PIDS.contains(&next)).then_some(next)
}

/// The process another one injected into, from a successful capemon call.
fn injection_target(event: &Event) -> Option<u32> {
    if event.fields.get("Status") != Some(&Value::Bool(true)) {
        return None;
    }
    let api = event.text("Api")?;
    if !INJECTION_APIS.contains(&api.as_str()) {
        return None;
    }
    event
        .fields
        .get("Arguments")?
        .get("ProcessId")
        .and_then(value_u32)
}

/// capemon also follows work the sample hands to other processes: CAPE
/// injects into services.exe and DcomLaunch when the sample asks them for a
/// service or COM object, then monitors everything they start. Like the
/// Rustinel set, this one is the roots, what members start and where
/// members inject; the other monitored processes stay out of scope.
fn capemon(bundle: &Bundle) -> Scope {
    let events = &bundle.events;
    let mut members = Vec::new();
    let mut index: HashMap<u32, usize> = HashMap::new();
    for root in &bundle.meta.roots {
        index.insert(root.pid, members.len());
        members.push(Member {
            pid: root.pid,
            image: root.image.clone(),
            parent: None,
            injected: false,
        });
    }
    let mut in_scope = Vec::with_capacity(events.len());
    for event in events {
        match event.kind {
            Kind::ProcessCreation => {
                if let Some(child) = event.pid {
                    let parent = event.pid_field("ParentProcessId");
                    if let Some(&slot) = index.get(&child) {
                        // A root announcing itself, or a member started again.
                        let member = &mut members[slot];
                        if member.parent.is_none() {
                            member.parent = parent;
                        }
                    } else if parent.is_some_and(|p| index.contains_key(&p)) {
                        index.insert(child, members.len());
                        members.push(Member {
                            pid: child,
                            image: None,
                            parent,
                            injected: false,
                        });
                    }
                }
            }
            Kind::ApiCall => {
                if let Some(source) = event.pid.filter(|pid| index.contains_key(pid))
                    && let Some(target) = injection_target(event)
                    && target != source
                    && !index.contains_key(&target)
                    && !KERNEL_PIDS.contains(&target)
                {
                    index.insert(target, members.len());
                    members.push(Member {
                        pid: target,
                        image: None,
                        parent: Some(source),
                        injected: true,
                    });
                }
            }
            _ => {}
        }
        let slot = event.pid.and_then(|pid| index.get(&pid).copied());
        in_scope.push(slot.is_some());
        if let Some(slot) = slot
            && members[slot].image.is_none()
        {
            members[slot].image = event.text("Image");
        }
    }
    Scope {
        in_scope,
        fallback: false,
        members,
    }
}

/// Without roots nothing tells the sample's processes apart: every
/// monitored process is in the set.
fn monitored(events: &[Event]) -> Scope {
    let mut members: Vec<Member> = Vec::new();
    let mut index = HashMap::new();
    for event in events {
        let Some(pid) = event.pid else { continue };
        let creation = event.kind == Kind::ProcessCreation;
        let slot = *index.entry(pid).or_insert_with(|| {
            members.push(Member {
                pid,
                image: None,
                parent: None,
                injected: false,
            });
            members.len() - 1
        });
        let member = &mut members[slot];
        if member.image.is_none() {
            member.image = event.text("Image");
        }
        if creation && member.parent.is_none() {
            member.parent = event.pid_field("ParentProcessId");
        }
    }
    Scope {
        in_scope: vec![true; events.len()],
        fallback: false,
        members,
    }
}

fn rustinel(bundle: &Bundle) -> Scope {
    let mut set = RustinelSet::new(&bundle.meta);
    let in_scope = bundle.events.iter().map(|e| set.observe(e)).collect();
    let (members, fallback) = set.finish();
    Scope {
        in_scope,
        fallback,
        members,
    }
}

/// The sample's processes in a Rustinel recording, followed event by event
/// in recording order, so a reader can tell each event apart as it reads.
pub struct RustinelSet {
    excluded: HashSet<u32>,
    sample_name: Option<String>,
    /// No roots: the sample's processes are found by image name.
    by_name: bool,
    members: Vec<Member>,
    /// Active members, by pid.
    active: HashMap<u32, usize>,
    /// Pids whose current membership came from a creation event the
    /// recording holds.
    created: HashSet<u32>,
}

impl RustinelSet {
    pub fn new(meta: &Meta) -> Self {
        let excluded: HashSet<u32> = meta.plugin_pids.iter().copied().collect();
        let mut set = Self {
            sample_name: meta.sample_name.clone().filter(|n| !n.is_empty()),
            by_name: true,
            members: Vec::new(),
            active: HashMap::new(),
            created: HashSet::new(),
            excluded,
        };
        for root in meta.roots.iter().filter(|r| !set.excluded.contains(&r.pid)) {
            set.by_name = false;
            set.active.insert(root.pid, set.members.len());
            set.members.push(Member {
                pid: root.pid,
                image: root.image.clone(),
                parent: None,
                injected: false,
            });
        }
        set
    }

    fn named(&self, event: &Event) -> bool {
        self.sample_name.as_deref().is_some_and(|name| {
            event
                .text("Image")
                .is_some_and(|image| basename(&image).eq_ignore_ascii_case(name))
        })
    }

    /// Whether `event` comes from the set, once the set took it in.
    pub fn observe(&mut self, event: &Event) -> bool {
        match event.kind {
            Kind::ProcessCreation => {
                if let Some(child) = event.pid.filter(|pid| !self.excluded.contains(pid)) {
                    let parent = event.pid_field("ParentProcessId");
                    let joins = parent.is_some_and(|p| self.active.contains_key(&p))
                        || (self.by_name && self.named(event));
                    if joins {
                        self.active.insert(child, self.members.len());
                        self.created.insert(child);
                        self.members.push(Member {
                            pid: child,
                            image: event.text("Image"),
                            parent,
                            injected: false,
                        });
                    } else if let Some(&slot) = self.active.get(&child) {
                        if self.created.contains(&child) {
                            // A new process reusing a member's pid.
                            self.active.remove(&child);
                            self.created.remove(&child);
                        } else {
                            // The root's own creation: learn its image and parent.
                            self.created.insert(child);
                            let member = &mut self.members[slot];
                            member.parent = parent;
                            if member.image.is_none() {
                                member.image = event.text("Image");
                            }
                        }
                    }
                }
            }
            Kind::CreateRemoteThread => {
                let source = event.pid_field("SourceProcessId").or(event.pid);
                let target = event.fields.get("TargetProcessId").and_then(value_u32);
                if let (Some(source), Some(target)) = (source, target)
                    && self.active.contains_key(&source)
                    && !self.active.contains_key(&target)
                    && !self.excluded.contains(&target)
                    && !KERNEL_PIDS.contains(&target)
                {
                    self.active.insert(target, self.members.len());
                    self.created.insert(target);
                    self.members.push(Member {
                        pid: target,
                        image: event.text("TargetImage"),
                        parent: Some(source),
                        injected: true,
                    });
                }
            }
            _ => {}
        }
        let member = event.pid.is_some_and(|pid| self.active.contains_key(&pid));
        if member
            && event.kind == Kind::ProcessExit
            && let Some(pid) = event.pid
        {
            self.active.remove(&pid);
            self.created.remove(&pid);
        }
        member
    }

    /// The members in the order they joined, and whether nothing identified
    /// the sample's processes.
    pub fn finish(self) -> (Vec<Member>, bool) {
        let fallback = self.by_name && self.members.is_empty();
        (self.members, fallback)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::event::{Meta, Root, Stats};
    use serde_json::{Map, Value, json};

    pub(crate) fn event(seq: u64, kind: Kind, pid: u32, fields: Value) -> Event {
        assert!(fields.is_object());
        Event {
            seq,
            ts_ms: i64::try_from(seq).unwrap() * 1000,
            source: Source::Rustinel,
            kind,
            product: "windows",
            routes: vec![],
            pid: Some(pid),
            tid: None,
            fields,
        }
    }

    pub(crate) fn bundle(meta: Meta, events: Vec<Event>) -> Bundle {
        Bundle {
            source: Source::Rustinel,
            meta,
            events,
            notes: vec![],
            stats: Stats::default(),
        }
    }

    fn creation(seq: u64, pid: u32, parent: u32, image: &str) -> Event {
        event(
            seq,
            Kind::ProcessCreation,
            pid,
            json!({"Image": image, "ProcessId": pid.to_string(), "ParentProcessId": parent.to_string()}),
        )
    }

    fn other(seq: u64, pid: u32) -> Event {
        event(seq, Kind::FileEvent, pid, Value::Object(Map::new()))
    }

    #[test]
    fn children_join_from_their_creation() {
        let meta = Meta {
            roots: vec![Root {
                pid: 100,
                image: Some("C:\\s.exe".into()),
            }],
            plugin_pids: vec![900],
            ..Meta::default()
        };
        let events = vec![
            other(0, 300), // 300 before its creation
            creation(1, 200, 100, "C:\\a.exe"),
            creation(2, 300, 200, "C:\\b.exe"),
            other(3, 300),
            creation(4, 400, 999, "C:\\c.exe"), // started by a non-member
            other(5, 400),
            other(6, 900), // the collector itself
            other(7, 100),
        ];
        let scope = compute(&bundle(meta, events));
        assert!(!scope.fallback);
        assert_eq!(
            scope.in_scope,
            [false, true, true, true, false, false, false, true]
        );
        let pids: Vec<_> = scope.members.iter().map(|m| m.pid).collect();
        assert_eq!(pids, [100, 200, 300]);
        assert_eq!(scope.members[2].parent, Some(200));
    }

    #[test]
    fn remote_threads_add_injected_targets() {
        let meta = Meta {
            roots: vec![Root {
                pid: 100,
                image: None,
            }],
            ..Meta::default()
        };
        let events = vec![
            event(
                0,
                Kind::CreateRemoteThread,
                100,
                json!({"SourceProcessId": "100", "TargetProcessId": "500", "TargetImage": "C:\\explorer.exe"}),
            ),
            other(1, 500),
        ];
        let scope = compute(&bundle(meta, events));
        assert_eq!(scope.in_scope, [true, true]);
        assert!(scope.members[1].injected);
    }

    #[test]
    fn kernel_threads_do_not_join_system() {
        let meta = Meta {
            roots: vec![Root {
                pid: 100,
                image: None,
            }],
            ..Meta::default()
        };
        let remote = |seq, source: u32, target: u32| {
            event(
                seq,
                Kind::CreateRemoteThread,
                source,
                json!({"SourceProcessId": source.to_string(), "TargetProcessId": target.to_string()}),
            )
        };
        let events = vec![
            remote(0, 100, 4), // a kernel worker started by the sample's syscall
            remote(1, 4, 600), // a thread-pool worker System starts elsewhere
            other(2, 4),
            other(3, 600),
        ];
        let scope = compute(&bundle(meta, events));
        assert_eq!(scope.in_scope, [true, false, false, false]);
        let pids: Vec<_> = scope.members.iter().map(|m| m.pid).collect();
        assert_eq!(pids, [100]);
    }

    fn capemon_event(seq: u64, kind: Kind, pid: u32, fields: Value) -> Event {
        Event {
            source: Source::Capemon,
            ..event(seq, kind, pid, fields)
        }
    }

    fn capemon_bundle(roots: &[u32], events: Vec<Event>) -> Bundle {
        Bundle {
            source: Source::Capemon,
            ..bundle(
                Meta {
                    roots: roots.iter().map(|&pid| Root { pid, image: None }).collect(),
                    ..Meta::default()
                },
                events,
            )
        }
    }

    #[test]
    fn capemon_set_leaves_out_processes_hooked_services_start() {
        let call = |seq, pid: u32, api: &str, target: u32| {
            capemon_event(
                seq,
                Kind::ApiCall,
                pid,
                json!({"Api": api, "Status": true, "Arguments": {"ProcessId": target}}),
            )
        };
        let created = |seq, pid: u32, parent: u32, image: &str| {
            capemon_event(
                seq,
                Kind::ProcessCreation,
                pid,
                json!({"Image": image, "ParentProcessId": parent}),
            )
        };
        let events = vec![
            created(0, 100, 50, "C:\\s.exe"),     // the sample announcing itself
            created(1, 764, 632, "svchost.exe"),  // DcomLaunch, hooked by CAPE
            created(2, 900, 764, "WmiPrvSE.exe"), // started by the service
            call(3, 100, "NtCreateThreadEx", 100), // a thread of its own
            call(4, 100, "NtQueueApcThread", 700), // injects into 700
            created(5, 200, 100, "C:\\child.exe"),
            capemon_event(6, Kind::FileEvent, 900, json!({})),
            capemon_event(
                7,
                Kind::FileEvent,
                700,
                json!({"Image": "C:\\explorer.exe"}),
            ),
        ];
        let scope = compute(&capemon_bundle(&[100], events));
        assert_eq!(
            scope.in_scope,
            [true, false, false, true, true, true, false, true]
        );
        let members: Vec<_> = scope
            .members
            .iter()
            .map(|m| (m.pid, m.parent, m.injected))
            .collect();
        assert_eq!(
            members,
            [
                (100, Some(50), false),
                (700, Some(100), true),
                (200, Some(100), false)
            ]
        );
        assert_eq!(scope.members[1].image.as_deref(), Some("C:\\explorer.exe"));
    }

    #[test]
    fn events_under_tool_paths_leave_the_scope() {
        let file =
            |seq, path: &str| event(seq, Kind::FileEvent, 100, json!({"TargetFilename": path}));
        let meta = Meta {
            roots: vec![Root {
                pid: 100,
                image: None,
            }],
            tool_paths: vec![r"\\?\C:\ncewx2mj\".into(), r"C:\XMQeMW".into()],
            ..Meta::default()
        };
        let events = vec![
            file(0, r"C:\ncewx2mj\data\yara\capemon.yac"),
            file(1, r"c:\xmqemw\CAPE\100_1"),
            file(2, r"C:\XMQeMW"),
            file(3, r"C:\XMQeMWx\other"), // only a name sharing the prefix
            event(
                4,
                Kind::ImageLoad,
                100,
                json!({"ImageLoaded": r"C:\ncewx2mj\dll\AWgQct.dll"}),
            ),
            file(5, r"C:\Users\u\payload.dll"),
        ];
        let scope = compute(&bundle(meta, events));
        assert_eq!(scope.in_scope, [false, false, false, true, false, true]);
    }

    #[test]
    fn reused_pid_leaves_the_set() {
        let meta = Meta {
            roots: vec![Root {
                pid: 100,
                image: None,
            }],
            ..Meta::default()
        };
        let events = vec![
            creation(0, 100, 4, "C:\\s.exe"), // the root's own creation
            creation(1, 200, 100, "C:\\a.exe"),
            event(2, Kind::ProcessExit, 200, json!({})),
            creation(3, 200, 4, "C:\\other.exe"),
            other(4, 200),
        ];
        let scope = compute(&bundle(meta, events));
        assert_eq!(scope.in_scope, [true, true, true, false, false]);
        assert_eq!(scope.members[0].parent, Some(4));
    }

    #[test]
    fn sample_name_identifies_roots_without_roots() {
        let meta = Meta {
            sample_name: Some("SAMPLE.exe".into()),
            ..Meta::default()
        };
        let events = vec![
            other(0, 700),
            creation(1, 700, 4, "C:\\Users\\u\\sample.exe"),
            other(2, 700),
        ];
        let scope = compute(&bundle(meta, events));
        assert!(!scope.fallback);
        assert_eq!(scope.in_scope, [false, true, true]);
    }

    #[test]
    fn no_roots_and_no_name_match_leaves_every_event_out_of_scope() {
        let meta = Meta {
            sample_name: Some("sample.exe".into()),
            ..Meta::default()
        };
        let scope = compute(&bundle(meta, vec![other(0, 1), other(1, 2)]));
        assert!(scope.fallback);
        assert_eq!(scope.out_of_scope(), 2);
    }
}
