//! Rustinel capture recordings (`rec.ndjson`, one canonical event per line)
//! into `malbox.behaviour/1` events.

use crate::bundle::Files;
use crate::event::{
    Bundle, Event, Intake, Kind, Meta, Note, Source, Stats, normalize_registry, parse_rfc3339_ms,
    value_u32,
};
use crate::routes;
use crate::scope::{RustinelSet, ToolPaths};
use malbox::prelude::CalloutLevel;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashMap;

/// Longest recording line read; longer lines are skipped and counted.
pub const MAX_LINE_BYTES: usize = 1 << 20;

/// One recording line; other keys are ignored.
#[derive(Deserialize)]
struct Record {
    #[serde(alias = "timestamp")]
    event_time: String,
    platform: String,
    category: String,
    event_id: u16,
    opcode: u8,
    #[serde(default)]
    fields: Map<String, Value>,
}

/// `rec.manifest.json`.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Manifest {
    status: String,
    events: Counts,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Counts {
    lost: u64,
    source_lost: u64,
}

pub fn normalize(files: &Files, intake: Intake<'_>) -> Result<Bundle, String> {
    let mut meta: Meta = match files.get("malbox.json") {
        Some(data) => serde_json::from_slice(data).map_err(|e| format!("malbox.json: {e}"))?,
        None => return Err("malbox.json missing from the bundle".into()),
    };
    meta.tool_paths.extend(intake.tool_paths);
    let mut notes = Vec::new();
    let mut stats = Stats {
        limits: intake.limits,
        ..Stats::default()
    };

    match files.get("rec.manifest.json") {
        None => notes.push(Note::new(
            CalloutLevel::Warn,
            "recording manifest missing: capture did not finish",
        )),
        Some(data) => {
            let manifest: Manifest = serde_json::from_slice(data).unwrap_or_default();
            stats.lost = Some(manifest.events.lost);
            stats.source_lost = Some(manifest.events.source_lost);
            if manifest.status != "complete" {
                notes.push(Note::new(
                    CalloutLevel::Warn,
                    format!(
                        "recording incomplete (status {}): {} events lost while writing, {} lost at the source",
                        if manifest.status.is_empty() { "unknown" } else { &manifest.status },
                        manifest.events.lost,
                        manifest.events.source_lost
                    ),
                ));
            }
            stats.capture_status = Some(manifest.status);
        }
    }
    match meta.stop_outcome.as_deref() {
        None | Some("clean") => {}
        Some("failed") => notes.push(Note::new(
            CalloutLevel::Warn,
            "monitor finish failed: recording may be incomplete",
        )),
        Some(outcome) => notes.push(Note::new(
            CalloutLevel::Error,
            format!("monitor stopped early ({outcome}): possible tampering"),
        )),
    }

    let mut events = Vec::new();
    match files.get("rec.ndjson") {
        Some(data) => read_lines(data, &meta, &mut events, &mut stats, intake.outside),
        None => notes.push(Note::new(
            CalloutLevel::Warn,
            "recording rec.ndjson missing",
        )),
    }
    if stats.oversized_lines > 0 || stats.unparsed_lines > 0 {
        notes.push(Note::new(
            CalloutLevel::Note,
            format!(
                "{} oversized and {} unreadable recording lines skipped",
                stats.oversized_lines, stats.unparsed_lines
            ),
        ));
    }

    Ok(Bundle {
        source: Source::Rustinel,
        meta,
        events,
        notes,
        stats,
    })
}

/// Keep the events of the sample's processes, decided in recording order;
/// hand every other event to `outside`. `seq` numbers every event read.
/// An event with a `ProcessId` but no `Image` (rustinel leaves it out of
/// most image loads) gets the image of that process's latest creation, as
/// Sysmon would report it, so rules filtering on `Image` see it.
fn read_lines(
    data: &[u8],
    meta: &Meta,
    events: &mut Vec<Event>,
    stats: &mut Stats,
    outside: &mut dyn FnMut(&Event),
) {
    let mut set = RustinelSet::new(meta);
    let tools = ToolPaths::new(meta);
    let mut images: HashMap<u32, String> = HashMap::new();
    let mut seq = 0u64;
    let mut last_ts = meta.started_ms().unwrap_or(0);
    for line in data.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        stats.lines += 1;
        if line.len() > MAX_LINE_BYTES {
            stats.oversized_lines += 1;
            continue;
        }
        let Ok(record) = serde_json::from_slice::<Record>(line) else {
            stats.unparsed_lines += 1;
            continue;
        };
        let ts_ms = parse_rfc3339_ms(&record.event_time).unwrap_or(last_ts);
        last_ts = ts_ms;
        let (kind, routes) = routes::rustinel(
            &record.platform,
            &record.category,
            record.event_id,
            record.opcode,
        );
        let mut fields = record.fields;
        fields
            .entry("EventID")
            .or_insert_with(|| Value::from(record.event_id));
        if let Some(Value::String(target)) = fields.get_mut("TargetObject") {
            *target = normalize_registry(target);
        }
        if let Some(process) = fields.get("ProcessId").and_then(value_u32) {
            match fields.get("Image") {
                Some(Value::String(image)) if kind == Kind::ProcessCreation => {
                    images.insert(process, image.clone());
                }
                None => {
                    if let Some(image) = images.get(&process) {
                        fields.insert("Image".into(), Value::String(image.clone()));
                    }
                }
                Some(_) => {}
            }
        }
        let pid = ["ProcessId", "SourceProcessId"]
            .iter()
            .find_map(|name| fields.get(*name).and_then(value_u32));
        let tid = fields.get("ThreadId").and_then(value_u32);
        let event = Event {
            seq,
            ts_ms,
            source: Source::Rustinel,
            kind,
            product: routes::product(&record.platform),
            routes,
            pid,
            tid,
            fields: Value::Object(fields),
        };
        seq += 1;
        if !set.observe(&event) || tools.touches(&event) {
            stats.dropped += 1;
            outside(&event);
            continue;
        }
        if !stats.admit(events.len(), &event) {
            break;
        }
        events.push(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Kind;

    fn files(ndjson: &[u8], manifest: Option<&str>) -> Files {
        let mut files = Files::new();
        files.insert(
            "malbox.json".into(),
            br#"{"schema":1,"collector":"rustinel","rustinel_version":"1.13.0","stop_outcome":"clean","roots":[{"pid":100,"image":"C:\\s.exe"}]}"#.to_vec(),
        );
        files.insert("rec.ndjson".into(), ndjson.to_vec());
        if let Some(m) = manifest {
            files.insert("rec.manifest.json".into(), m.as_bytes().to_vec());
        }
        files
    }

    #[test]
    fn normalises_lines_and_skips_oversized_ones() {
        let mut ndjson = Vec::new();
        ndjson.extend_from_slice(br#"{"event_time":"2026-12-21T10:00:00.100Z","ingest_seq":1,"platform":"windows","provider":"etw","category":"Process","event_id":1,"opcode":1,"fields":{"Image":"C:\\x\\evil.exe","ProcessId":"200","ParentProcessId":"100"}}"#);
        ndjson.push(b'\n');
        ndjson.extend_from_slice(br#"{"event_time":"2026-12-21T10:00:01.000Z","ingest_seq":2,"platform":"windows","provider":"etw","category":"Registry","event_id":13,"opcode":39,"fields":{"TargetObject":"\\REGISTRY\\MACHINE\\SOFTWARE\\x","Details":"1","ProcessId":"200"}}"#);
        ndjson.push(b'\n');
        let mut huge = br#"{"event_time":"2026-12-21T10:00:02.000Z","platform":"windows","category":"File","event_id":11,"opcode":64,"fields":{"TargetFilename":""#.to_vec();
        huge.resize(huge.len() + 2 * MAX_LINE_BYTES, b'a');
        huge.extend_from_slice(b"\"}}\n");
        ndjson.extend_from_slice(&huge);

        let manifest =
            r#"{"status":"complete","events":{"received":3,"written":3,"lost":0,"source_lost":0}}"#;
        let bundle = normalize(&files(&ndjson, Some(manifest)), Intake::test(&mut |_| {})).unwrap();
        assert_eq!(bundle.events.len(), 2);
        assert_eq!(bundle.stats.oversized_lines, 1);

        let process = &bundle.events[0];
        assert_eq!(process.kind, Kind::ProcessCreation);
        assert_eq!(process.pid, Some(200));
        assert_eq!(
            process.ts_ms,
            parse_rfc3339_ms("2026-12-21T10:00:00.100Z").unwrap()
        );

        let registry = &bundle.events[1];
        assert_eq!(registry.kind, Kind::RegistryEvent);
        assert_eq!(registry.seq, 1);
        assert_eq!(registry.fields["EventID"], 13);
        assert_eq!(registry.text("TargetObject").unwrap(), "HKLM\\SOFTWARE\\x");
        assert!(registry.has_route("registry_set"));
        assert!(
            bundle.notes.iter().all(|n| n.level == CalloutLevel::Note),
            "a complete, clean recording only notes the skipped line"
        );
    }

    #[test]
    fn other_processes_events_are_handed_over_not_kept() {
        let ndjson = [
            br#"{"event_time":"2026-12-21T10:00:00.000Z","platform":"windows","category":"Process","event_id":1,"opcode":1,"fields":{"Image":"C:\\a.exe","ProcessId":"200","ParentProcessId":"100"}}"#.as_slice(),
            br#"{"event_time":"2026-12-21T10:00:01.000Z","platform":"windows","category":"File","event_id":11,"opcode":64,"fields":{"TargetFilename":"C:\\other","ProcessId":"300"}}"#,
            br#"{"event_time":"2026-12-21T10:00:02.000Z","platform":"windows","category":"File","event_id":11,"opcode":64,"fields":{"TargetFilename":"C:\\tool\\x","ProcessId":"200"}}"#,
            br#"{"event_time":"2026-12-21T10:00:03.000Z","platform":"windows","category":"File","event_id":11,"opcode":64,"fields":{"TargetFilename":"C:\\mine","ProcessId":"200"}}"#,
        ]
        .join(&b'\n');
        let mut outside = Vec::new();
        let mut collect = |e: &Event| outside.push((e.pid, e.seq));
        let intake = Intake {
            tool_paths: vec![r"C:\tool".into()],
            ..Intake::test(&mut collect)
        };
        let bundle = normalize(&files(&ndjson, None), intake).unwrap();
        let kept: Vec<_> = bundle.events.iter().map(|e| (e.pid, e.seq)).collect();
        assert_eq!(kept, [(Some(200), 0), (Some(200), 3)]);
        assert_eq!(outside, [(Some(300), 1), (Some(200), 2)]);
        assert_eq!(bundle.stats.dropped, 2);
        assert_eq!(bundle.total_events(), 4);
    }

    #[test]
    fn events_without_an_image_get_their_process_image() {
        let ndjson = [
            br#"{"event_time":"2026-12-21T10:00:00.000Z","platform":"windows","category":"ImageLoad","event_id":7,"opcode":10,"fields":{"ImageLoaded":"C:\\early.dll","ProcessId":"300"}}"#.as_slice(),
            br#"{"event_time":"2026-12-21T10:00:01.000Z","platform":"windows","category":"Process","event_id":1,"opcode":1,"fields":{"Image":"C:\\u\\OneDrive.exe","ProcessId":"300","ParentProcessId":"50"}}"#,
            br#"{"event_time":"2026-12-21T10:00:02.000Z","platform":"windows","category":"ImageLoad","event_id":7,"opcode":10,"fields":{"ImageLoaded":"C:\\credui.dll","ProcessId":"300"}}"#,
            br#"{"event_time":"2026-12-21T10:00:03.000Z","platform":"windows","category":"ImageLoad","event_id":7,"opcode":10,"fields":{"ImageLoaded":"C:\\x.dll","Image":"C:\\own.exe","ProcessId":"300"}}"#,
            br#"{"event_time":"2026-12-21T10:00:04.000Z","platform":"windows","category":"Process","event_id":1,"opcode":1,"fields":{"Image":"C:\\reused.exe","ProcessId":"300","ParentProcessId":"50"}}"#,
            br#"{"event_time":"2026-12-21T10:00:05.000Z","platform":"windows","category":"ImageLoad","event_id":7,"opcode":10,"fields":{"ImageLoaded":"C:\\y.dll","ProcessId":"300"}}"#,
        ]
        .join(&b'\n');
        let mut images = Vec::new();
        let mut collect = |e: &Event| {
            if e.kind == Kind::ImageLoad {
                images.push(e.text("Image"));
            }
        };
        normalize(&files(&ndjson, None), Intake::test(&mut collect)).unwrap();
        assert_eq!(
            images,
            [
                None,
                Some(r"C:\u\OneDrive.exe".into()),
                Some(r"C:\own.exe".into()),
                Some(r"C:\reused.exe".into()),
            ]
        );
    }

    #[test]
    fn missing_manifest_and_unclean_stop_are_reported() {
        let mut files = files(b"", None);
        files.insert(
            "malbox.json".into(),
            br#"{"collector":"rustinel","stop_outcome":"killed"}"#.to_vec(),
        );
        let bundle = normalize(&files, Intake::test(&mut |_| {})).unwrap();
        let texts: Vec<_> = bundle
            .notes
            .iter()
            .map(|n| (n.level, n.text.as_str()))
            .collect();
        assert!(texts.contains(&(
            CalloutLevel::Warn,
            "recording manifest missing: capture did not finish"
        )));
        assert!(
            texts
                .iter()
                .any(|(level, text)| *level == CalloutLevel::Error
                    && text.starts_with("monitor stopped early"))
        );
    }

    #[test]
    fn failed_finish_is_not_reported_as_tampering() {
        let mut files = files(b"", Some(r#"{"status":"complete"}"#));
        files.insert(
            "malbox.json".into(),
            br#"{"collector":"rustinel","stop_outcome":"failed"}"#.to_vec(),
        );
        let bundle = normalize(&files, Intake::test(&mut |_| {})).unwrap();
        assert!(bundle.notes.iter().all(|n| n.level != CalloutLevel::Error));
        assert!(bundle.notes.iter().any(|n| n.level == CalloutLevel::Warn
            && n.text == "monitor finish failed: recording may be incomplete"));
    }

    #[test]
    fn incomplete_recording_reports_losses() {
        let manifest = r#"{"status":"incomplete","events":{"lost":7,"source_lost":3}}"#;
        let bundle = normalize(&files(b"", Some(manifest)), Intake::test(&mut |_| {})).unwrap();
        assert_eq!(bundle.stats.lost, Some(7));
        assert!(bundle.notes.iter().any(|n| n.level == CalloutLevel::Warn
            && n.text.contains("7 events lost")
            && n.text.contains("3 lost at the source")));
    }
}
