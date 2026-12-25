//! Turning tool output into reports, and combining the reports of one task.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use jaq_core::load::{Arena, File, Loader};
use jaq_core::{Compiler, Ctx, Native, RcIter};
use jaq_json::Val;
use malbox_plugin_sdk::report::{Block, CalloutLevel, ReportSource, ReportView, Section};
use malbox_plugin_sdk::{Report, ReportBuilder, SCHEMA_VERSION};
use serde_json::{Map, Value, json};

use crate::config::{OutputFormat, Tool};

/// A compiled jq filter.
pub(crate) type JqFilter = jaq_core::Filter<Native<Val>>;

/// Deepest nesting of arrays and objects accepted in one tool's result.
/// The scheduler parses the combined report with `serde_json`'s limit of
/// 128 levels; combining adds a few (a JSON result sits in a section's
/// block), so a result that parses alone must still fit once combined.
pub(crate) const MAX_RESULT_DEPTH: usize = 112;

/// What one tool produced.
#[derive(Debug)]
pub(crate) enum ToolOutcome {
    /// A report (`format = "report"`, or JSON through a filter).
    Report(Box<Report>),
    /// Unfiltered JSON.
    Json(Value),
    /// Plain text.
    Text(Vec<u8>),
}

/// Compile the jq program `code`.
pub(crate) fn compile_filter(code: &str) -> Result<JqFilter, String> {
    let loader = Loader::new(jaq_std::defs().chain(jaq_json::defs()));
    let arena = Arena::default();
    let modules = loader
        .load(&arena, File { code, path: () })
        .map_err(|errs| format!("invalid jq filter: {errs:?}"))?;
    Compiler::default()
        .with_funs(jaq_std::funs().chain(jaq_json::funs()))
        .compile(modules)
        .map_err(|errs| format!("invalid jq filter: {errs:?}"))
}

/// Run `filter` on `input`; it must produce exactly one value.
pub(crate) fn run_filter(filter: &JqFilter, input: Value) -> Result<Value, String> {
    let inputs = RcIter::new(core::iter::empty());
    // A second value is already an error; never collect more than that.
    let mut outputs = filter
        .run((Ctx::new([], &inputs), Val::from(input)))
        .take(2);
    let value = outputs
        .next()
        .ok_or("filter produced no value")?
        .map_err(|e| format!("filter failed: {e}"))?;
    if outputs.next().is_some() {
        return Err("filter produced more than one value".into());
    }
    to_json(value, MAX_RESULT_DEPTH)
}

/// `value` as JSON, failing where `jaq-json`'s own conversion panics (a
/// number `serde_json` cannot hold, such as `"1e999" | tonumber`) and on
/// more than `depth` levels of arrays and objects.
fn to_json(value: Val, depth: usize) -> Result<Value, String> {
    let inner = || {
        depth
            .checked_sub(1)
            .ok_or_else(|| format!("filter output nests deeper than {MAX_RESULT_DEPTH} levels"))
    };
    Ok(match value {
        Val::Num(n) => Value::Number(
            n.parse()
                .map_err(|_| "filter output has a number out of range".to_owned())?,
        ),
        Val::Arr(items) => {
            let depth = inner()?;
            Value::Array(
                items
                    .iter()
                    .map(|v| to_json(v.clone(), depth))
                    .collect::<Result<_, _>>()?,
            )
        }
        Val::Obj(fields) => {
            let depth = inner()?;
            Value::Object(
                fields
                    .iter()
                    .map(|(k, v)| Ok(((**k).clone(), to_json(v.clone(), depth)?)))
                    .collect::<Result<_, String>>()?,
            )
        }
        scalar => Value::from(scalar),
    })
}

/// Whether `value` nests at most `max` levels of arrays and objects.
fn depth_within(value: &Value, max: usize) -> bool {
    match value {
        Value::Array(items) => max > 0 && items.iter().all(|v| depth_within(v, max - 1)),
        Value::Object(fields) => max > 0 && fields.values().all(|v| depth_within(v, max - 1)),
        _ => true,
    }
}

fn check_depth(value: &Value) -> Result<(), String> {
    if depth_within(value, MAX_RESULT_DEPTH) {
        Ok(())
    } else {
        Err(format!(
            "tool output nests deeper than {MAX_RESULT_DEPTH} levels"
        ))
    }
}

/// The report in `value`, its identity always set to `name` at `version`
/// and `schema_version` defaulted to the current one. The verdict score is
/// capped at 100, as [`ReportBuilder`] caps it: a tool's report comes from
/// its container.
pub(crate) fn into_report(mut value: Value, name: &str, version: &str) -> Result<Report, String> {
    check_depth(&value)?;
    let object = value
        .as_object_mut()
        .ok_or("tool output is not a valid report: not a JSON object")?;
    object.insert("plugin".into(), json!({ "id": name, "version": version }));
    object
        .entry("schema_version")
        .or_insert_with(|| json!(SCHEMA_VERSION));
    let mut report: Report = serde_json::from_value(value)
        .map_err(|e| format!("tool output is not a valid report: {e}"))?;
    if let Some(verdict) = report.verdict.as_mut() {
        verdict.score = verdict.score.map(|s| s.min(100));
    }
    Ok(report)
}

/// How a tool's output is turned into its outcome.
#[derive(Clone)]
pub(crate) struct OutputSpec {
    pub(crate) tool: String,
    pub(crate) format: OutputFormat,
    pub(crate) filter: Option<Arc<JqFilter>>,
}

impl OutputSpec {
    pub(crate) fn new(tool: &Tool) -> Self {
        Self {
            tool: tool.name.clone(),
            format: tool.file.output.format,
            filter: tool.filter.clone(),
        }
    }
}

/// Interpret `bytes` as the tool's output format.
pub(crate) fn map_output(
    spec: &OutputSpec,
    bytes: Vec<u8>,
    version: &str,
) -> Result<ToolOutcome, String> {
    let parse = |bytes: &[u8]| -> Result<Value, String> {
        serde_json::from_slice(bytes).map_err(|e| format!("output is not JSON: {e}"))
    };
    match (spec.format, &spec.filter) {
        (OutputFormat::Text, _) => Ok(ToolOutcome::Text(bytes)),
        (OutputFormat::Json, None) => {
            let value = parse(&bytes)?;
            check_depth(&value)?;
            Ok(ToolOutcome::Json(value))
        }
        (OutputFormat::Json, Some(filter)) => {
            let value = run_filter(filter, parse(&bytes)?)?;
            Ok(ToolOutcome::Report(Box::new(into_report(
                value, &spec.tool, version,
            )?)))
        }
        (OutputFormat::Report, _) => Ok(ToolOutcome::Report(Box::new(into_report(
            parse(&bytes)?,
            &spec.tool,
            version,
        )?))),
    }
}

/// One tool's result, as [`combine`] reports it.
pub(crate) struct ToolResult {
    pub(crate) name: String,
    /// Tool version: the tag of its image reference.
    pub(crate) version: Option<String>,
    pub(crate) outcome: Result<ToolOutcome, String>,
}

/// The tag of an image reference (`registry/name:tag[@digest]`), if any.
pub(crate) fn image_tag(image: &str) -> Option<&str> {
    let last = image.rsplit('/').next()?;
    let name = last.split('@').next()?;
    name.split_once(':')
        .map(|(_, tag)| tag)
        .filter(|t| !t.is_empty())
}

/// `id`, or `id-2`, `id-3`, … when an earlier one took it. Tool names may
/// contain `-`, so `<tool>-<id>` alone can collide (`a` + `b-c`, `a-b` + `c`).
fn unique(id: String, taken: &mut HashSet<String>) -> String {
    if taken.insert(id.clone()) {
        return id;
    }
    let mut n = 2u32;
    loop {
        let candidate = format!("{id}-{n}");
        if taken.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

/// `child`, a section of tool `tool`'s report, with its id (and its
/// children's) namespaced by the tool and unique in the combined report.
fn tool_child(tool: &str, child: Section, taken: &mut HashSet<String>) -> Section {
    let id = unique(format!("{tool}-{}", child.id), taken);
    Section {
        id,
        children: child
            .children
            .into_iter()
            .map(|c| tool_child(tool, c, taken))
            .collect(),
        ..child
    }
}

/// One report of this plugin from every tool's result, in the given
/// (tool-name) order. Each tool becomes a [`ReportSource`] with its own
/// summary and verdict, and owns the sections it produced; section and view
/// ids are namespaced by the tool.
pub(crate) fn combine(version: &str, results: Vec<ToolResult>) -> Report {
    let mut combined = Combined {
        report: ReportBuilder::new(crate::PLUGIN_NAME, version).build(),
        summaries: Vec::new(),
        raw: Map::new(),
        section_ids: HashSet::new(),
        view_ids: HashSet::new(),
    };
    for ToolResult {
        name: tool,
        version,
        outcome,
    } in results
    {
        let mut source = ReportSource::new(&tool);
        source.version = version;
        match outcome {
            Ok(ToolOutcome::Report(r)) => combined.add_report(&tool, *r, &mut source),
            Ok(ToolOutcome::Json(data)) => combined.add_own_section(
                &tool,
                vec![Block::Json {
                    data,
                    collapsed: true,
                }],
                None,
            ),
            Ok(ToolOutcome::Text(bytes)) => combined.add_own_section(
                &tool,
                vec![Block::Code {
                    language: "text".into(),
                    text: String::from_utf8_lossy(&bytes).into_owned(),
                }],
                None,
            ),
            // A note, not a finding: a failed run says nothing about the sample.
            Err(e) => {
                combined.summaries.push(format!("{tool}: failed"));
                source = source.failed();
                combined.add_own_section(
                    &tool,
                    vec![
                        Block::Callout {
                            level: CalloutLevel::Note,
                            text: format!(
                                "{tool} failed; its results are missing from this report."
                            ),
                        },
                        Block::Code {
                            language: "text".into(),
                            text: e,
                        },
                    ],
                    Some("diagnostics"),
                );
            }
        }
        combined.report.sources.push(source);
    }
    combined.finish()
}

/// The combined report while tools' results are added to it.
struct Combined {
    report: Report,
    summaries: Vec<String>,
    raw: Map<String, Value>,
    section_ids: HashSet<String>,
    view_ids: HashSet<String>,
}

impl Combined {
    /// Merge tool `tool`'s report `r`, recording its verdict and summary on
    /// `source`.
    fn add_report(&mut self, tool: &str, r: Report, source: &mut ReportSource) {
        let report = &mut self.report;
        let mut views = HashMap::new();
        for v in r.views {
            let id = unique(format!("{tool}-{}", v.id), &mut self.view_ids);
            views.insert(v.id.clone(), id.clone());
            report.views.push(ReportView { id, ..v });
        }
        for s in r.sections {
            let s = tool_child(tool, s, &mut self.section_ids);
            report.sections.push(Section {
                view: s.view.map(|v| {
                    views
                        .get(&v)
                        .cloned()
                        .unwrap_or_else(|| format!("{tool}-{v}"))
                }),
                source: Some(tool.to_owned()),
                ..s
            });
        }
        report.ttps.extend(r.ttps);
        report.indicators.extend(r.indicators);
        report.artifacts.extend(r.artifacts);
        if let Some(verdict) = &r.verdict {
            // Worst classification wins; the score breaks ties, and the
            // earlier tool wins a full tie.
            let rank = |v: &malbox_plugin_sdk::Verdict| (v.classification.severity(), v.score);
            if report
                .verdict
                .as_ref()
                .is_none_or(|current| rank(verdict) > rank(current))
            {
                report.verdict = Some(verdict.clone());
            }
        }
        source.verdict = r.verdict;
        if let Some(summary) = r.summary {
            self.summaries.push(format!("{tool}: {summary}"));
            source.summary = Some(summary);
        }
        if let Some(value) = r.raw {
            self.raw.insert(tool.to_owned(), value);
        }
    }

    /// Add the section of a tool without sections of its own.
    fn add_own_section(&mut self, tool: &str, blocks: Vec<Block>, topic: Option<&str>) {
        self.report.sections.push(Section {
            id: unique(tool.to_owned(), &mut self.section_ids),
            title: tool.to_owned(),
            blocks,
            source: Some(tool.to_owned()),
            collapsed: false,
            view: None,
            topic: topic.map(str::to_owned),
            children: Vec::new(),
        });
    }

    fn finish(self) -> Report {
        let Self {
            mut report,
            summaries,
            raw,
            ..
        } = self;
        let mut seen = HashSet::new();
        report.ttps.retain(|t| seen.insert(t.id.clone()));
        if !summaries.is_empty() {
            report.summary = Some(summaries.join("; "));
        }
        if !raw.is_empty() {
            report.raw = Some(Value::Object(raw));
        }
        report
    }
}
