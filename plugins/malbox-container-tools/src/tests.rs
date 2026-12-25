//! Engine-free tests: tool files, output mapping, report combining, output
//! directory walking and datasets.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use malbox::Context;
use malbox::context::message::TaskResultMessage;
use malbox::report::{Block, CalloutLevel};
use malbox_plugin_core::data::{DatasetArchive, DatasetConfig};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::config::{Settings, Tool, ToolArtifactRelation, ToolFile, load_tools, validate};
use crate::output::{ToolOutcome, ToolResult, combine, compile_filter, into_report, run_filter};
use crate::{Paths, Tools, datasets, outdir};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

pub(crate) fn tools_dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tool-configs"))
}

/// Validate a tool file made of a minimal head plus `body`.
fn tool(body: &str) -> Result<Tool, String> {
    let text = format!("image = \"alpine\"\naccepts = \".*\"\n{body}");
    let file: ToolFile = toml::from_str(&text).map_err(|e| e.to_string())?;
    validate("t", file, &Settings::default(), tools_dir())
}

#[track_caller]
fn assert_reason(result: Result<Tool, String>, expected: &str) {
    match result {
        Ok(_) => panic!("accepted, expected {expected:?}"),
        Err(reason) => assert!(
            reason.starts_with(expected),
            "{reason:?} does not start with {expected:?}"
        ),
    }
}

const RUN: &str = "command = [\"t\", \"{sample}\"]\noutput = { format = \"report\" }\n";
const SERVED: &str = "lifetime = \"persistent\"\nready = { command = [\"probe\"] }\n";

#[test]
fn rejects_bad_placeholders() {
    assert_reason(
        tool("command = []\noutput = { format = \"text\" }\n"),
        "command must not be empty",
    );
    assert_reason(
        tool("command = [\"t\", \"{samp}\"]\noutput = { format = \"text\" }\n"),
        "command: unknown placeholder '{samp}' in '{samp}'",
    );
    assert_reason(
        tool("command = [\"t\", \"{param.level}\"]\noutput = { format = \"text\" }\n"),
        "command: unknown placeholder '{param.level}'",
    );
    assert_reason(
        tool("command = [\"t\", \"{sample\"]\noutput = { format = \"text\" }\n"),
        "command: unmatched '{' in '{sample'",
    );
    assert_reason(
        tool(&format!("{RUN}{SERVED}server = [\"s\", \"x}}\"]\n")),
        "server: unmatched '}'",
    );
    assert_reason(
        tool("command = [\"t\", \"{data.rules}\"]\noutput = { format = \"text\" }\n"),
        "command: {data.rules} names no [data.rules] dataset",
    );
    assert_reason(
        tool(&format!("{RUN}artifacts = \"{{out}}/{{data.nope}}\"\n")),
        "artifacts: {data.nope} names no [data.nope] dataset",
    );
    assert_reason(
        tool(&format!("{RUN}artifacts = \"{{out}}/{{type}}\"\n")),
        "artifacts: {type} is only available in command",
    );
    assert_reason(
        tool(
            "command = [\"t\"]\noutput = { from = \"file\", path = \"{out}/{type}\", format = \"text\" }\n",
        ),
        "output.path: {type} is only available in command",
    );
    assert_reason(
        tool(&format!("{RUN}{SERVED}server = [\"s\", \"{{type}}\"]\n")),
        "server: {type} is only available in command",
    );
    assert_reason(
        tool(&format!(
            "{RUN}lifetime = \"persistent\"\nserver = [\"s\"]\nready = {{ command = [\"p\", \"{{type}}\"] }}\n"
        )),
        "ready.command: {type} is only available in command",
    );
    tool("command = [\"t\", \"--type={type}\", \"{sample}\"]\noutput = { format = \"text\" }\n")
        .expect("{type} in command");
    for arg in ["{sample}", "{out}"] {
        assert_reason(
            tool(&format!("{RUN}{SERVED}server = [\"s\", \"{arg}\"]\n")),
            "server: only {data.*} placeholders are available",
        );
        assert_reason(
            tool(&format!(
                "{RUN}lifetime = \"persistent\"\nserver = [\"s\"]\nready = {{ command = [\"p\", \"{arg}\"] }}\n"
            )),
            "ready.command: only {data.*} placeholders are available",
        );
    }
}

#[test]
fn rejects_bad_output_and_server_settings() {
    assert_reason(
        tool(&format!("{RUN}success_exit_codes = []\n")),
        "success_exit_codes must not be empty",
    );
    for output in [
        "{ from = \"file\", format = \"text\" }",
        "{ from = \"file\", path = \"/tmp/r\", format = \"text\" }",
    ] {
        assert_reason(
            tool(&format!("command = [\"t\"]\noutput = {output}\n")),
            "output.from = \"file\" needs a path starting with \"{out}/\"",
        );
    }
    assert_reason(
        tool("command = [\"t\"]\noutput = { path = \"{out}/r\", format = \"text\" }\n"),
        "output.path is only valid with from = \"file\"",
    );
    assert_reason(
        tool("command = [\"t\"]\noutput = { format = \"report\", filter = \"capa.jq\" }\n"),
        "output.filter is only valid with format = \"json\"",
    );
    for filter in ["../f.jq", "/etc/f.jq"] {
        assert_reason(
            tool(&format!(
                "command = [\"t\"]\noutput = {{ format = \"json\", filter = \"{filter}\" }}\n"
            )),
            "output.filter must be a relative path inside the tools directory",
        );
    }
    assert_reason(
        tool("command = [\"t\"]\noutput = { format = \"json\", filter = \"missing.jq\" }\n"),
        "output.filter: ",
    );
    for artifacts in ["/tmp/x", "{out}x"] {
        assert_reason(
            tool(&format!("{RUN}artifacts = \"{artifacts}\"\n")),
            "artifacts must be \"{out}\" or start with \"{out}/\"",
        );
    }
    tool(&format!("{RUN}artifacts = \"{{out}}\"\n")).expect("artifacts = {out}");
    for body in [
        "artifact_relation = \"unpacked\"\n",
        "artifact_relations = { dropped = \"dropped\" }\n",
    ] {
        assert_reason(
            tool(&format!("{RUN}{body}")),
            "artifact_relation and artifact_relations need artifacts",
        );
    }
    for dir in ["a/b", "..", ""] {
        assert_reason(
            tool(&format!(
                "{RUN}artifacts = \"{{out}}\"\nartifact_relations = {{ \"{dir}\" = \"dropped\" }}\n"
            )),
            &format!("artifact_relations: '{dir}' must be a directory name"),
        );
    }
    // Root, memory dumps and the other dynamic-analysis relations are not a tool's to report.
    let Err(bad_relation) = tool(&format!(
        "{RUN}artifacts = \"{{out}}\"\nartifact_relation = \"memdump\"\n"
    )) else {
        panic!("artifact_relation = memdump accepted");
    };
    assert!(
        bad_relation.contains("unknown variant `memdump`"),
        "{bad_relation}"
    );
    let mixed = tool(&format!(
        "{RUN}artifacts = \"{{out}}\"\nartifact_relation = \"unpacked\"\nartifact_relations = {{ dropped = \"dropped\" }}\n"
    ))
    .expect("artifact_relation with artifact_relations");
    for (rel, expected) in [
        ("dropped/a.exe", ToolArtifactRelation::Dropped),
        ("dropped/x/y", ToolArtifactRelation::Dropped),
        ("carved/a.exe", ToolArtifactRelation::Unpacked),
        // A file named like the directory is not below it.
        ("dropped", ToolArtifactRelation::Unpacked),
    ] {
        assert_eq!(mixed.file.relation_of(rel), expected, "{rel}");
    }
    let plain = tool(&format!("{RUN}artifacts = \"{{out}}\"\n")).expect("artifacts only");
    assert_eq!(
        plain.file.relation_of("a/b"),
        ToolArtifactRelation::Extracted
    );
    assert_reason(
        tool(&format!(
            "{RUN}lifetime = \"persistent\"\nserver = [\"s\"]\n"
        )),
        "server and ready must be set together",
    );
    assert_reason(
        tool(&format!("{RUN}{SERVED}")),
        "server and ready must be set together",
    );
    assert_reason(
        tool(&format!(
            "{RUN}server = [\"s\"]\nready = {{ command = [\"probe\"] }}\n"
        )),
        "server needs lifetime = \"persistent\"",
    );
}

#[test]
fn rejects_bad_patterns_limits_and_datasets() {
    let with_patterns = |accepts: &str, rejects: &str| {
        let text =
            format!("image = \"alpine\"\naccepts = \"{accepts}\"\nrejects = \"{rejects}\"\n{RUN}");
        let file: ToolFile = toml::from_str(&text).expect("parses");
        validate("t", file, &Settings::default(), tools_dir())
    };
    assert_reason(with_patterns("(", "x"), "accepts is not a valid regex: ");
    assert_reason(with_patterns(".*", "("), "rejects is not a valid regex: ");
    for field in ["timeout_secs", "memory_mb", "cpus", "pids", "tmp_mb"] {
        assert_reason(
            tool(&format!("{RUN}{field} = 0\n")),
            &format!("{field} must be at least 1"),
        );
    }
    // A deadline this far out would overflow `Instant`.
    assert_reason(
        tool(&format!("{RUN}timeout_secs = 86401\n")),
        "timeout_secs must be at most 86400",
    );
    assert_reason(
        tool(&format!(
            "{RUN}lifetime = \"persistent\"\nserver = [\"s\"]\nready = {{ command = [\"p\"], timeout_secs = 18446744073709551615 }}\n"
        )),
        "ready.timeout_secs must be at most 86400",
    );
    let ds = |name: &str, url: &str, sha: &str| {
        tool(&format!(
            "{RUN}[data.\"{name}\"]\nurl = \"{url}\"\nsha256 = \"{sha}\"\n"
        ))
    };
    assert_reason(
        ds("a b", "https://x", SHA),
        "dataset 'a b': name must match [A-Za-z0-9_-]+",
    );
    assert_reason(
        ds("d", "https://x", &SHA.to_uppercase()),
        "dataset 'd': sha256 must be 64 lowercase hex characters",
    );
    assert_reason(
        ds("d", "http://x", SHA),
        "dataset 'd': url must start with https://",
    );
    ds("d", "https://x", SHA).expect("valid dataset");
}

#[test]
fn server_with_persistent_lifetime_is_accepted() {
    let served = tool(&format!(
        "{RUN}{SERVED}server = [\"srv\", \"--db={{data.db}}\"]\n[data.db]\nurl = \"https://x/db.tgz\"\nsha256 = \"{SHA}\"\n"
    ))
    .expect("valid server tool");
    assert_eq!(served.lifetime, crate::config::Lifetime::Persistent);
    // The settings' lifetime is the default.
    let file: ToolFile = toml::from_str(&format!(
        "image = \"i\"\naccepts = \".*\"\n{RUN}server = [\"s\"]\nready = {{ command = [\"p\"] }}\n"
    ))
    .unwrap();
    let settings = Settings {
        lifetime: crate::config::Lifetime::Persistent,
        ..Settings::default()
    };
    validate("t", file, &settings, tools_dir()).expect("persistent by default");
}

/// The shipped tool called `name`.
fn named<'a>(tools: &'a [Tool], name: &str) -> &'a Tool {
    tools
        .iter()
        .find(|t| t.name == name)
        .unwrap_or_else(|| panic!("no shipped tool {name}"))
}

#[test]
fn shipped_tool_files_are_valid() {
    let tools = load_tools(tools_dir(), &Settings::default());
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "capa",
            "clamav",
            "de4dot",
            "die",
            "dotnet",
            "elf",
            "email",
            "exiftool",
            "floss",
            "lnk",
            "oletools",
            "pdf",
            "pe",
            "refinery",
            "speakeasy",
            "suricata",
            "upx",
            "yara",
            "zeek"
        ]
    );
    assert!(
        tools.iter().all(|t| t.filter.is_some()),
        "every filter compiled"
    );
    for name in ["capa", "yara"] {
        assert_eq!(
            named(&tools, name).file.data["rules"].archive,
            DatasetArchive::TarGz
        );
    }
    assert_eq!(
        named(&tools, "yara").file.data["forge"].archive,
        DatasetArchive::None
    );
    // clamd serves every task from one persistent container.
    let clamav = named(&tools, "clamav");
    assert_eq!(clamav.lifetime, crate::config::Lifetime::Persistent);
    assert!(clamav.file.server.is_some() && clamav.file.ready.is_some());
}

#[test]
fn every_shipped_tool_has_a_toggle() {
    let manifest = malbox_plugin_core::manifest::parse_manifest(Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/plugin.toml"
    )))
    .expect("plugin.toml is a valid manifest");
    let tools = load_tools(tools_dir(), &Settings::default());
    let tool_names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    let toggles: Vec<&str> = manifest.parameters.keys().map(String::as_str).collect();
    assert_eq!(toggles, tool_names, "one parameter per shipped tool");
    for (name, p) in &manifest.parameters {
        assert_eq!(
            p.kind,
            malbox_plugin_core::manifest::ParameterKind::Bool,
            "{name} is a toggle"
        );
        assert_eq!(p.default.as_bool(), Some(true), "{name} is on by default");
        assert_eq!(
            p.scope,
            malbox_plugin_core::manifest::ParameterScope::Task,
            "{name} can be set per submission"
        );
    }
}

#[test]
fn tool_toggles_turn_off_only_tools_set_to_false() {
    let params = json!({"yara": false, "pe": true});
    let params = params.as_object().expect("an object");
    assert!(!crate::tool_wanted(params, "yara"));
    assert!(crate::tool_wanted(params, "pe"));
    assert!(
        crate::tool_wanted(params, "custom"),
        "a tool without a toggle runs"
    );
}

#[test]
fn shipped_tools_route_by_artifact_type() {
    let tools = load_tools(tools_dir(), &Settings::default());
    let routed = |kind: &str| -> Vec<&str> {
        tools
            .iter()
            .filter(|t| t.matches(kind))
            .map(|t| t.name.as_str())
            .collect()
    };
    assert_eq!(
        routed("executable/windows/pe32"),
        [
            "capa",
            "clamav",
            "die",
            "exiftool",
            "floss",
            "pe",
            "speakeasy",
            "upx",
            "yara"
        ]
    );
    assert_eq!(
        routed("executable/windows/dll64"),
        [
            "capa",
            "clamav",
            "die",
            "exiftool",
            "floss",
            "pe",
            "speakeasy",
            "upx",
            "yara"
        ]
    );
    for script in [
        "code/powershell",
        "code/javascript",
        "code/vbs",
        "code/batch",
        "code/hta",
        "code/html",
        "code/wsf",
    ] {
        assert_eq!(
            routed(script),
            ["clamav", "exiftool", "refinery", "yara"],
            "{script}"
        );
    }
    assert_eq!(routed("code/python"), ["clamav", "exiftool", "yara"]);
    assert_eq!(
        routed("executable/windows/dotnet"),
        [
            "capa", "clamav", "de4dot", "die", "dotnet", "exiftool", "floss", "pe", "yara"
        ]
    );
    assert_eq!(
        routed("shortcut/windows"),
        ["clamav", "exiftool", "lnk", "yara"]
    );
    assert_eq!(
        routed("executable/linux/elf64"),
        ["capa", "clamav", "die", "elf", "exiftool", "upx", "yara"]
    );
    assert_eq!(
        routed("document/office/word"),
        ["clamav", "exiftool", "oletools", "yara"]
    );
    assert_eq!(
        routed("document/office/onenote"),
        ["clamav", "exiftool", "yara"]
    );
    assert_eq!(
        routed("document/pdf"),
        ["clamav", "exiftool", "pdf", "yara"]
    );
    assert_eq!(
        routed("document/email"),
        ["clamav", "email", "exiftool", "yara"]
    );
    assert_eq!(routed("archive/zip"), ["clamav", "die", "exiftool", "yara"]);
    assert_eq!(
        routed("network/pcap"),
        ["clamav", "exiftool", "suricata", "yara", "zeek"]
    );
    assert_eq!(
        routed("network/pcapng"),
        ["clamav", "exiftool", "suricata", "yara", "zeek"]
    );
}

#[test]
fn shipped_tools_relate_artifacts_by_how_they_were_made() {
    let tools = load_tools(tools_dir(), &Settings::default());
    let relation = |name: &str, rel: &str| named(&tools, name).file.relation_of(rel);
    for (name, rel) in [
        ("de4dot", "Loader-cleaned.dll"),
        ("refinery", "layers/2-payload.exe"),
        ("speakeasy", "carved/api.VirtualAlloc-0x50000.exe"),
        ("speakeasy", "image/dropper.unpacked.exe"),
        ("speakeasy", "code/stage.bin"),
        ("upx", "sample.exe"),
    ] {
        assert_eq!(
            relation(name, rel),
            ToolArtifactRelation::Unpacked,
            "{name} {rel}"
        );
    }
    // Files the emulated sample wrote.
    assert_eq!(
        relation("speakeasy", "dropped/svc.dat"),
        ToolArtifactRelation::Dropped
    );
    // Resources, decompiled source and a shortcut's command line are taken out of the file as they are.
    for (name, rel) in [
        ("dotnet", "resources/Loader.payload.bin"),
        ("dotnet", "decompiled/Loader.cs"),
        ("lnk", "command-line.cmd"),
    ] {
        assert_eq!(
            relation(name, rel),
            ToolArtifactRelation::Extracted,
            "{name} {rel}"
        );
    }
}

#[test]
fn invalid_tool_files_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("tools.toml"), "memory_mb = 512\n").unwrap();
    std::fs::write(
        dir.path().join("good.toml"),
        format!("image = \"i\"\naccepts = \".*\"\n{RUN}"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("bad.toml"),
        "image = \"i\"\naccepts = \".*\"\ncommand = []\noutput = { format = \"text\" }\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("bad name.toml"),
        format!("image = \"i\"\naccepts = \".*\"\n{RUN}"),
    )
    .unwrap();
    std::fs::write(dir.path().join("notes.txt"), "ignored").unwrap();
    let settings = crate::config::load_settings(dir.path()).unwrap();
    assert_eq!(settings.memory_mb, 512);
    let tools = load_tools(dir.path(), &settings);
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["good"]);
}

#[test]
fn missing_settings_are_defaults_and_bad_settings_fail() {
    let dir = tempfile::tempdir().unwrap();
    let settings = crate::config::load_settings(dir.path()).unwrap();
    assert_eq!((settings.memory_mb, settings.max_out_mb), (1024, 1024));
    std::fs::write(dir.path().join("tools.toml"), "memroy_mb = 1\n").unwrap();
    let err = crate::config::load_settings(dir.path()).unwrap_err();
    assert!(err.starts_with("invalid "), "{err}");
}

#[test]
fn report_identity_is_injected_and_overwritten() {
    let report = into_report(
        json!({"summary": "ok", "plugin": {"id": "spoofed", "version": "0"}}),
        "capa",
        "0.1.0",
    )
    .expect("valid report");
    assert_eq!(report.plugin.id, "capa");
    assert_eq!(report.plugin.version, "0.1.0");
    assert_eq!(report.schema_version, malbox::SCHEMA_VERSION);
    assert_eq!(report.summary.as_deref(), Some("ok"));
}

#[test]
fn non_reports_are_rejected() {
    assert!(into_report(json!([1, 2]), "p", "1").is_err());
    let err = into_report(json!({"sections": "nope"}), "p", "1").expect_err("bad sections");
    assert!(
        err.starts_with("tool output is not a valid report: "),
        "{err}"
    );
}

#[test]
fn filter_must_yield_one_value() {
    let filter = compile_filter(".[]").expect("compiles");
    assert_eq!(
        run_filter(&filter, json!([])).expect_err("zero"),
        "filter produced no value"
    );
    assert_eq!(
        run_filter(&filter, json!([1, 2])).expect_err("two"),
        "filter produced more than one value"
    );
    assert_eq!(run_filter(&filter, json!([5])).expect("one"), json!(5));
    assert!(compile_filter(".[").is_err());
}

#[test]
fn filter_output_jaq_cannot_convert_is_an_error() {
    // jaq-json's own conversion panics on a number serde_json cannot hold.
    let filter = compile_filter(".size | tonumber").expect("compiles");
    assert_eq!(
        run_filter(&filter, json!({"size": "1e999"})).expect_err("out of range"),
        "filter output has a number out of range"
    );
    assert!(
        run_filter(&filter, json!({"size": "123456789012345678901234567890"}))
            .expect("a large number")
            .is_number()
    );
    let deep = compile_filter("reduce range(200) as $i (0; [.])").expect("compiles");
    assert!(
        run_filter(&deep, json!(null))
            .expect_err("too deep")
            .contains("deeper than 112 levels")
    );
}

#[test]
fn tool_reports_are_bounded_like_built_ones() {
    // A container's report cannot carry a score the database refuses.
    let report = into_report(
        json!({"verdict": {"classification": "malicious", "score": 255}}),
        "t",
        "0.1.0",
    )
    .unwrap();
    assert_eq!(report.verdict.and_then(|v| v.score), Some(100));
    // Nor nest deeper than the combined report can hold.
    let mut deep = json!(1);
    for _ in 0..120 {
        deep = json!([deep]);
    }
    let err = into_report(json!({"raw": deep}), "t", "0.1.0").unwrap_err();
    assert!(err.contains("deeper than 112 levels"), "{err}");
}

#[test]
fn combined_ids_stay_unique_across_tools() {
    let r = |sections: serde_json::Value, views: serde_json::Value, tool: &str| {
        into_report(json!({"sections": sections, "views": views}), tool, "0.1.0").unwrap()
    };
    let section =
        |id: &str, view: Option<&str>| json!({"id": id, "title": "T", "blocks": [], "view": view});
    let view = |id: &str| json!({"id": id, "title": "V"});
    let report = combine(
        "0.1.0",
        vec![
            result(
                "a",
                Ok(ToolOutcome::Report(Box::new(r(
                    json!([section("b-c", Some("v-w"))]),
                    json!([view("v-w")]),
                    "a",
                )))),
            ),
            result(
                "a-b",
                Ok(ToolOutcome::Report(Box::new(r(
                    json!([section("c", Some("w"))]),
                    json!([view("w")]),
                    "a-b",
                )))),
            ),
            // `a-b-c` is also this tool's own section id.
            result("a-b-c", Ok(ToolOutcome::Text(b"x".to_vec()))),
        ],
    );
    let ids: Vec<&str> = report.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["a-b-c", "a-b-c-2", "a-b-c-3"]);
    let views: Vec<&str> = report.views.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(views, ["a-v-w", "a-b-w"]);
    // Sections still point at their own tool's view.
    assert_eq!(report.sections[0].view.as_deref(), Some("a-v-w"));
    assert_eq!(report.sections[1].view.as_deref(), Some("a-b-w"));
}

#[test]
fn endless_filter_output_is_not_collected() {
    let filter = compile_filter("recurse(. + 1)").expect("compiles");
    assert_eq!(
        run_filter(&filter, json!(0)).expect_err("endless"),
        "filter produced more than one value"
    );
}

/// `outcome` of tool `name`, version unknown.
fn result(name: &str, outcome: Result<ToolOutcome, String>) -> ToolResult {
    ToolResult {
        name: name.into(),
        version: None,
        outcome,
    }
}

#[test]
fn combine_prefixes_sections_and_reports_failures() {
    let a = into_report(
        json!({
            "summary": "s",
            "verdict": {"classification": "suspicious", "score": 50},
            "ttps": [{"id": "T1059", "name": "x"}],
            "sections": [{"id": "x", "title": "X", "blocks": [], "collapsed": true}],
        }),
        "a",
        "0.1.0",
    )
    .unwrap();
    let report = combine(
        "0.1.0",
        vec![
            ToolResult {
                version: Some("1.2".into()),
                ..result("a", Ok(ToolOutcome::Report(Box::new(a))))
            },
            result("b", Err("boom".into())),
        ],
    );
    assert_eq!(report.plugin.id, "malbox-container-tools");
    let ids: Vec<&str> = report.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["a-x", "b"]);
    assert_eq!(report.sections[0].title, "X");
    // Sections belong to their tool's source and keep their collapsed state.
    assert_eq!(report.sections[0].source.as_deref(), Some("a"));
    assert!(report.sections[0].collapsed);
    assert_eq!(report.sections[1].source.as_deref(), Some("b"));
    // Each tool is a source with its own version, summary and verdict.
    let a = &report.sources[0];
    assert_eq!(
        (a.id.as_str(), a.version.as_deref(), a.summary.as_deref()),
        ("a", Some("1.2"), Some("s"))
    );
    assert_eq!(a.verdict.as_ref().and_then(|v| v.score), Some(50));
    assert!(!a.failed && report.sources[1].failed);
    // A failure is a note callout plus the reason, never a signal.
    assert!(matches!(
        &report.sections[1].blocks[..],
        [Block::Callout { level: CalloutLevel::Note, text }, Block::Code { text: reason, .. }]
            if text.starts_with("b failed") && reason == "boom"
    ));
    assert_eq!(report.summary.as_deref(), Some("a: s; b: failed"));
    assert_eq!(report.ttps.len(), 1);
}

#[test]
fn image_tags_are_versions() {
    use crate::output::image_tag;
    assert_eq!(image_tag("localhost/malbox-tool-capa:9.3.1"), Some("9.3.1"));
    assert_eq!(
        image_tag("localhost:5000/tools/pe:2024.8.26@sha256:ab"),
        Some("2024.8.26")
    );
    assert_eq!(image_tag("localhost:5000/tools/pe"), None);
    assert_eq!(image_tag("alpine@sha256:ab"), None);
}

#[test]
fn combine_keeps_the_highest_verdict_and_dedupes_ttps() {
    let r = |score: Option<u8>, tool: &str| {
        let mut verdict = json!({"classification": "suspicious"});
        if let Some(score) = score {
            verdict["score"] = json!(score);
        }
        into_report(
            json!({"verdict": verdict, "ttps": [{"id": "T1", "name": tool}], "raw": {"t": tool}}),
            tool,
            "0.1.0",
        )
        .unwrap()
    };
    let report = combine(
        "0.1.0",
        vec![
            result("a", Ok(ToolOutcome::Report(Box::new(r(None, "a"))))),
            result("b", Ok(ToolOutcome::Report(Box::new(r(Some(40), "b"))))),
            result("c", Ok(ToolOutcome::Report(Box::new(r(Some(40), "c"))))),
            result("d", Ok(ToolOutcome::Text(b"hi".to_vec()))),
            result("e", Ok(ToolOutcome::Json(json!({"k": 1})))),
        ],
    );
    assert_eq!(report.verdict.and_then(|v| v.score), Some(40));
    assert_eq!(report.ttps.len(), 1);
    assert_eq!(report.ttps[0].name, "a", "the first ttp is kept");
    assert_eq!(
        report.raw,
        Some(json!({"a": {"t": "a"}, "b": {"t": "b"}, "c": {"t": "c"}}))
    );
    let Block::Code { language, text } = &report.sections[0].blocks[0] else {
        panic!("text is a code block");
    };
    assert_eq!((language.as_str(), text.as_str()), ("text", "hi"));
    assert!(matches!(
        &report.sections[1].blocks[0],
        Block::Json {
            collapsed: true,
            ..
        }
    ));
}

#[test]
fn combine_ranks_verdicts_by_severity_first() {
    let r = |classification: &str, score: Option<u8>, tool: &str| {
        let mut verdict = json!({ "classification": classification });
        if let Some(score) = score {
            verdict["score"] = json!(score);
        }
        into_report(json!({ "verdict": verdict }), tool, "0.1.0").unwrap()
    };
    let report = combine(
        "0.1.0",
        vec![
            result(
                "a",
                Ok(ToolOutcome::Report(Box::new(r(
                    "suspicious",
                    Some(90),
                    "a",
                )))),
            ),
            result(
                "b",
                Ok(ToolOutcome::Report(Box::new(r("malicious", None, "b")))),
            ),
        ],
    );
    let verdict = report.verdict.expect("a verdict");
    assert_eq!(
        verdict.classification,
        malbox::report::Classification::Malicious
    );
    assert_eq!(verdict.score, None);
}

#[test]
fn collects_regular_files_without_following_symlinks() {
    let root = tempfile::tempdir().unwrap();
    let dest = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("sub")).unwrap();
    std::fs::write(root.path().join("ok.txt"), b"ok").unwrap();
    std::fs::write(root.path().join("sub/b.txt"), b"b").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", root.path().join("leak")).unwrap();
    std::os::unix::fs::symlink("/etc", root.path().join("etc")).unwrap();
    let all = Path::new("");
    let collected = outdir::collect_files(root.path(), all, dest.path(), limits(10, 100)).unwrap();
    let names: Vec<&str> = collected
        .files
        .iter()
        .map(|(rel, _)| rel.as_str())
        .collect();
    assert_eq!(names, ["ok.txt", "sub/b.txt"]);
    assert_eq!(std::fs::read(&collected.files[1].1).unwrap(), b"b");
    assert_eq!(collected.oversized, Vec::<String>::new());

    std::fs::write(root.path().join("big.bin"), vec![0u8; 11]).unwrap();
    let dest = tempfile::tempdir().unwrap();
    let collected = outdir::collect_files(root.path(), all, dest.path(), limits(10, 100)).unwrap();
    assert_eq!(collected.oversized, ["big.bin"]);
    assert_eq!(collected.files.len(), 2);
    assert!(!collected.truncated);
    // The skipped file's partial copy counts against the budget.
    assert_eq!(collected.bytes, 2 + 1 + 11);
    let missing =
        outdir::collect_files(&root.path().join("nope"), all, dest.path(), limits(10, 100))
            .unwrap();
    assert_eq!(missing.files.len(), 0);
    assert!(
        outdir::collect_files(root.path(), Path::new("../x"), dest.path(), limits(10, 100))
            .is_err()
    );
}

#[test]
fn collection_never_follows_a_replaced_directory() {
    // `out/run` is the run's directory; the container replaced it (or a
    // directory below it) with a symlink to a host directory.
    let out = tempfile::tempdir().unwrap();
    let host = tempfile::tempdir().unwrap();
    std::fs::create_dir(host.path().join("extracted")).unwrap();
    std::fs::write(host.path().join("extracted/secret"), b"host").unwrap();
    std::os::unix::fs::symlink(host.path(), out.path().join("run")).unwrap();
    std::fs::create_dir(out.path().join("real")).unwrap();
    std::os::unix::fs::symlink(
        host.path().join("extracted"),
        out.path().join("real/extracted"),
    )
    .unwrap();
    let dest = tempfile::tempdir().unwrap();
    for (root, rel) in [
        (out.path().join("run"), "extracted"),
        (out.path().to_path_buf(), "run/extracted"),
        (out.path().join("real"), "extracted"),
    ] {
        let collected =
            outdir::collect_files(&root, Path::new(rel), dest.path(), limits(10, 100)).unwrap();
        assert!(collected.files.is_empty(), "{} {rel}", root.display());
    }
}

#[test]
fn oversized_files_are_named_up_to_a_limit() {
    let root = tempfile::tempdir().unwrap();
    for n in 0..=outdir::MAX_OVERSIZED_NAMES {
        std::fs::write(root.path().join(format!("{n:02}")), [0u8; 2]).unwrap();
    }
    let dest = tempfile::tempdir().unwrap();
    let collected =
        outdir::collect_files(root.path(), Path::new(""), dest.path(), limits(1, 1000)).unwrap();
    assert_eq!(collected.oversized.len(), outdir::MAX_OVERSIZED_NAMES);
    assert_eq!(collected.oversized_unnamed, 1);
    assert_eq!(collected.files, []);
}

#[test]
fn collection_stops_at_the_total_budget() {
    let root = tempfile::tempdir().unwrap();
    for name in ["a", "b", "c"] {
        std::fs::write(root.path().join(name), vec![0u8; 4]).unwrap();
    }
    let dest = tempfile::tempdir().unwrap();
    let collected =
        outdir::collect_files(root.path(), Path::new(""), dest.path(), limits(10, 10)).unwrap();
    let names: Vec<&str> = collected
        .files
        .iter()
        .map(|(rel, _)| rel.as_str())
        .collect();
    assert_eq!(names, ["a", "b"], "the third file would exceed 10 bytes");
    // The partial copy of `c` was written too.
    assert_eq!(collected.bytes, 8 + 3);
    assert!(collected.truncated);
    assert_eq!(
        std::fs::read_dir(dest.path()).unwrap().count(),
        2,
        "the partial copy is removed"
    );
}

fn limits(per_file: u64, total: u64) -> outdir::Limits {
    outdir::Limits { per_file, total }
}

#[test]
fn output_files_are_capped_and_never_followed() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("d")).unwrap();
    std::fs::write(root.path().join("d/r.json"), b"12345").unwrap();
    std::os::unix::fs::symlink("/etc/passwd", root.path().join("leak")).unwrap();
    std::os::unix::fs::symlink("/etc", root.path().join("etc")).unwrap();
    assert_eq!(
        outdir::read_file(root.path(), Path::new("d/r.json"), 5).unwrap(),
        b"12345"
    );
    assert!(matches!(
        outdir::read_file(root.path(), Path::new("d/r.json"), 4),
        Err(outdir::ReadError::TooLarge)
    ));
    for rel in ["leak", "etc/passwd", "missing", "d"] {
        assert!(
            matches!(
                outdir::read_file(root.path(), Path::new(rel), 1 << 20),
                Err(outdir::ReadError::NotFound)
            ),
            "{rel}"
        );
    }
    assert!(outdir::read_file(root.path(), Path::new("../x"), 10).is_err());
    let usage = outdir::disk_usage(root.path()).unwrap();
    assert!(usage > 0, "{usage}");
    assert_eq!(outdir::disk_usage(&root.path().join("nope")).unwrap(), 0);
}

fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::fast(),
    ));
    for (path, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(u64::try_from(data.len()).unwrap());
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, path, *data).unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

fn dataset(bytes: &[u8], archive: DatasetArchive) -> DatasetConfig {
    toml::from_str(&format!(
        "url = \"https://example.com/rules.tar.gz\"\nsha256 = \"{}\"\narchive = \"{}\"\n",
        hex::encode(Sha256::digest(bytes)),
        match archive {
            DatasetArchive::TarGz => "tar.gz",
            DatasetArchive::None => "none",
        }
    ))
    .unwrap()
}

#[test]
fn datasets_are_verified_flattened_and_reused() {
    let data = tempfile::tempdir().unwrap();
    let archive = tar_gz(&[("rules-1/a.yml", b"a"), ("rules-1/sub/b.yml", b"b")]);
    let ds = dataset(&archive, DatasetArchive::TarGz);
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();

    let serve = |bytes: Vec<u8>| {
        move |_url: String, path: std::path::PathBuf| async move {
            std::fs::write(path, bytes).map_err(|e| e.to_string())
        }
    };
    let mut wrong = ds.clone();
    wrong.sha256 = SHA.into();
    let err = rt
        .block_on(datasets::ensure(
            data.path(),
            "rules",
            &wrong,
            serve(archive.clone()),
        ))
        .unwrap_err();
    assert!(
        err.starts_with("dataset 'rules': checksum mismatch (expected 0123"),
        "{err}"
    );

    let dir = rt
        .block_on(datasets::ensure(
            data.path(),
            "rules",
            &ds,
            serve(archive.clone()),
        ))
        .unwrap();
    assert_eq!(dir, data.path().join("data").join(&ds.sha256));
    assert_eq!(std::fs::read(dir.join("a.yml")).unwrap(), b"a");
    assert_eq!(std::fs::read(dir.join("sub/b.yml")).unwrap(), b"b");
    let leftovers: Vec<_> = std::fs::read_dir(data.path().join("data"))
        .unwrap()
        .collect();
    assert_eq!(leftovers.len(), 1, "only the dataset is left");

    let again = rt
        .block_on(datasets::ensure(data.path(), "rules", &ds, |_, _| async {
            panic!("an installed dataset is not downloaded again")
        }))
        .unwrap();
    assert_eq!(again, dir);

    // The same bytes as a raw file install apart from the unpacked archive,
    // and apart under each file name.
    let as_raw = DatasetConfig {
        archive: DatasetArchive::None,
        ..ds
    };
    let raw_dir = rt
        .block_on(datasets::ensure(
            data.path(),
            "rules",
            &as_raw,
            serve(archive.clone()),
        ))
        .unwrap();
    assert_ne!(raw_dir, dir);
    assert_eq!(
        std::fs::read(raw_dir.join("rules.tar.gz")).unwrap(),
        archive
    );
    let renamed = DatasetConfig {
        url: "https://example.com/other.tgz".into(),
        ..as_raw
    };
    let renamed_dir = rt
        .block_on(datasets::ensure(
            data.path(),
            "rules",
            &renamed,
            serve(archive.clone()),
        ))
        .unwrap();
    assert_ne!(renamed_dir, raw_dir);
    assert_eq!(
        std::fs::read(renamed_dir.join("other.tgz")).unwrap(),
        archive
    );
    let leftovers = std::fs::read_dir(data.path().join("data")).unwrap().count();
    assert_eq!(leftovers, 3, "no download or staging directory is left");
}

#[test]
fn dataset_archives_unpack_within_limits() {
    let archive = tar_gz(&[("a", b"12"), ("b", b"34"), ("c", b"56")]);
    let data = tempfile::tempdir().unwrap();
    let file = data.path().join("download");
    std::fs::write(&file, &archive).unwrap();
    let unpack = |entries: u64, bytes: u64| {
        let dir = tempfile::tempdir_in(data.path()).unwrap();
        datasets::unpack(&file, dir.path(), entries, bytes)
    };
    unpack(3, 6).expect("exactly at the limits");
    for (entries, bytes) in [(2, 6), (3, 5)] {
        let err = unpack(entries, bytes).expect_err("over a limit");
        assert!(
            err.to_string().starts_with("archive holds more than"),
            "{err}"
        );
    }
}

#[test]
fn unmatched_artifacts_run_no_tool() {
    let root = tempfile::tempdir().unwrap();
    let config_dir = root.path().join("config");
    std::fs::create_dir(&config_dir).unwrap();
    // Never dialed: no tool runs.
    let socket = root.path().join("engine.sock");
    std::fs::write(&socket, b"").unwrap();
    std::fs::write(
        config_dir.join("tools.toml"),
        format!("socket = \"unix://{}\"\n", socket.display()),
    )
    .unwrap();
    std::fs::write(
        config_dir.join("exe.toml"),
        "image = \"i\"\naccepts = \"executable/.*\"\ncommand = [\"t\"]\noutput = { format = \"text\" }\n",
    )
    .unwrap();
    let tools = Tools::new(Paths {
        config_dir,
        data_dir: root.path().join("data"),
        state_dir: root.path().join("state"),
    })
    .unwrap();
    assert_eq!(tools.enabled.len(), 1);

    let sample = root.path().join("sample");
    std::fs::File::create(&sample)
        .unwrap()
        .write_all(b"%PDF")
        .unwrap();
    let config: HashMap<String, String> = [
        ("malbox.artifact_id", "1"),
        ("malbox.artifact_type", "document/pdf"),
        ("malbox.artifact_name", "a.pdf"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    let (tx, mut rx) = mpsc::unbounded_channel::<TaskResultMessage>();
    let ctx = Context::test_new_full(1, sample.clone(), config, Arc::new(()), Some(tx));
    tools.process(&ctx).unwrap();
    drop(ctx);
    assert!(
        rx.try_recv().is_err(),
        "no result for an unmatched artifact"
    );

    let no_artifact = Context::test_new_full(2, sample, HashMap::new(), Arc::new(()), None);
    tools.process(&no_artifact).unwrap();
    tools.stop();
}

#[test]
fn stderr_is_sanitised_and_tailed() {
    let lines = (1..=30).fold(String::new(), |mut acc, i| {
        let _ = writeln!(acc, "line{i}");
        acc
    });
    let tail = crate::log_stderr("t", lines.as_bytes());
    assert_eq!(tail.len(), 20);
    assert_eq!(tail[0], "line11");
    assert_eq!(crate::sanitize_line(b"a\x1b[31mb\tc"), "a?[31mb\tc");
    assert_eq!(crate::sanitize_line(&[b'x'; 5000]).len(), 4096);
    assert_eq!(crate::staged_name("dir/evil.exe"), "evil.exe");
    assert_eq!(crate::staged_name("../.."), "sample");
    assert_eq!(crate::staged_name(".hidden"), "sample");
    assert_eq!(crate::staged_name("a b.exe"), "sample");
}
