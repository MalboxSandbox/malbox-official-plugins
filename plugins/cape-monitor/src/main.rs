//! Guest plugin that attaches CAPEv2's monitor (capemon) to the sample.
//!
//! CAPE is used as a collector only, in attach mode: Malbox's process
//! creator starts the sample suspended, this plugin has CAPE's own analyzer
//! inject capemon into it before it resumes, and everything the analyzer
//! uploads is collected locally and handed to Malbox. CAPE's processing and
//! signatures are not used; `behaviour-detector` interprets the API logs.
//!
//! - `DetonationStarted`: copy the analyzer (shipped as a plugin asset) to a
//!   random directory, start the resultserver shim ([`resultserver`]) and the
//!   status shim ([`status`]) on loopback, write `analysis.conf` and start
//!   `python analyzer.py` in a Job Object with the `malbox_attach` package
//!   (`cape/malbox_attach.py`). Fails unless the package reports `armed`.
//! - `SampleCreated`: hand the pid to `malbox_attach`, which injects capemon
//!   with thread id 0, and wait until the injection is reported. The
//!   manifest declares `attach = "required"`, so a failed injection kills the
//!   suspended sample. A suspended process is injected through its import
//!   table, so capemon only reports once the daemon resumes it: its
//!   `BSON <pid>` stream is verified after the resume, and a pid that never
//!   reported is listed as unverified in `cape_status` and the report. A
//!   process that is already running must report before the handler returns.
//! - `DetonationStopped`: ask the analyzer to finish (CAPE's stop folder),
//!   wait for it to exit, then push the `cape/logs` bundle
//!   (`metadata/sandbox/cape-logs`) before dropped files, payloads and dumps.

extern crate malbox_plugin_sdk as malbox;

mod analyzer;
mod bundle;
mod resultserver;
mod status;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use collector_support::OutputBudget;
use collector_support::child::Child;
use malbox::prelude::*;
use md5::Md5;
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use analyzer::Conf;
use resultserver::{Counters, Limits, ResultServer};
use status::{FinalStatus, Injection, StatusServer};

/// CAPEv2 commit the shipped analyzer, loader and capemon come from
/// (`assets.lock`).
const CAPE_COMMIT: &str = "358794afa1c664152fb6ad56650b364f584d3134";
/// Task shared data: guest directories of analysis tools (string array),
/// read by behaviour-detector.
const TOOL_PATHS_KEY: &str = "guest_tool_paths";
/// The analyzer posts its final status here; the address is hard-coded in
/// `analyzer.py`.
const STATUS_ADDR: &str = "127.0.0.1:8000";
const STATUS_PORT: u16 = 8000;
/// How long one `GET /malbox/next` waits for a pid.
const LONG_POLL: Duration = Duration::from_secs(30);
/// How long open resultserver connections get to finish at stop.
const DRAIN: Duration = Duration::from_secs(10);
/// The daemon resumes the sample at most this long after `SampleCreated`
/// (its `SAMPLE_CREATED_TIMEOUT`).
const RESUME_WINDOW: Duration = Duration::from_secs(10);
/// `analysis_timeout` when the daemon sends none (the manifest's value).
const DEFAULT_TIMEOUT_SECS: u64 = 300;
/// Granularity of waits that also watch the analyzer process.
const POLL: Duration = Duration::from_millis(250);
const MIB: u64 = 1024 * 1024;
// Each summary has 8 MiB: 4 MiB of escaped paths, <1 MiB for the
// remaining upload fields (4093 rows), and 3 MiB for the overview.
// The resultserver already bounds the PID list by its stream limit.
const SUMMARY_PATH_BYTES: usize = 4 << 20;
/// Bytes of `analysis.log` pushed as a job log: its tail.
const ANALYSIS_LOG_MAX_BYTES: u64 = 4 << 20;
const SUMMARY_DETAIL_BYTES: usize = 64 << 10;

/// Plugin parameters; defaults match `plugin.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
#[expect(clippy::struct_excessive_bools, reason = "one flag per CAPE option")]
struct Settings {
    cape_options: Vec<String>,
    aux_screenshots: bool,
    aux_human: bool,
    aux_amsi_etw: bool,
    aux_dns_etw: bool,
    aux_wmi_etw: bool,
    aux_tlsdump: bool,
    aux_sslkeylogfile: bool,
    aux_js_console: bool,
    aux_disguise: bool,
    terminate_processes: bool,
    analyze_procdumps: bool,
    attach_deadline_ms: u64,
    python_path: String,
    analyzer_root: String,
    upload_max_mb: u64,
    total_max_mb: u64,
    max_connections: u64,
    arm_timeout_secs: u64,
    finish_grace_secs: u64,
    max_bundle_mb: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            cape_options: Vec::new(),
            aux_screenshots: true,
            aux_human: true,
            aux_amsi_etw: false,
            aux_dns_etw: false,
            aux_wmi_etw: false,
            aux_tlsdump: true,
            aux_sslkeylogfile: false,
            aux_js_console: false,
            aux_disguise: true,
            terminate_processes: false,
            analyze_procdumps: true,
            attach_deadline_ms: 8000,
            python_path: r"C:\Python314\python.exe".into(),
            analyzer_root: r"C:\".into(),
            upload_max_mb: 100,
            total_max_mb: 1024,
            max_connections: 256,
            arm_timeout_secs: 30,
            finish_grace_secs: 60,
            max_bundle_mb: 240,
        }
    }
}

impl Settings {
    /// Auxiliary modules by their `analysis.conf` key. The analyzer looks
    /// up `human`, `screenshots` and `sysmon` with a `_windows` suffix.
    fn aux_modules(&self) -> [(&'static str, bool); 9] {
        [
            ("screenshots_windows", self.aux_screenshots),
            ("human_windows", self.aux_human),
            ("amsi_etw", self.aux_amsi_etw),
            ("dns_etw", self.aux_dns_etw),
            ("wmi_etw", self.aux_wmi_etw),
            ("tlsdump", self.aux_tlsdump),
            ("sslkeylogfile", self.aux_sslkeylogfile),
            ("js_console", self.aux_js_console),
            ("disguise", self.aux_disguise),
        ]
    }
}

/// A process `SampleCreated` announced.
#[derive(Debug, Clone, Serialize)]
struct Root {
    pid: u32,
    image: String,
}

/// A suspended process capemon was injected into, with the BSON generation
/// before the injection; a newer generation confirms capemon reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Injected {
    pid: u32,
    baseline: u64,
}

/// One detonation's analyzer and shims.
struct Run {
    settings: Settings,
    results: PathBuf,
    // Close the Job and both servers before removing their directories.
    analyzer: Child,
    job_id: i64,
    boot: u64,
    sample_name: String,
    started_at: String,
    results_server: Arc<ResultServer>,
    status_server: Arc<StatusServer>,
    analyzer_dir: TempDir,
    work: TempDir,
    roots: Vec<Root>,
    /// Suspended roots whose capemon log is verified after the resume.
    injected: Vec<Injected>,
    late_attach: bool,
}

/// The daemon pulls stashed files after `DetonationStopped` returns. The SDK
/// holds each pushed file open until then, which on Windows also blocks
/// deleting it, so the result and work directories are kept until the next
/// detonation.
struct StoredFiles {
    _server: Arc<ResultServer>,
    _work: TempDir,
}

struct Pending {
    output: bundle::Output,
    sha256: String,
    bytes: u64,
}

struct UploadPlan {
    payloads: Vec<Pending>,
    skipped: usize,
    bundle_limit: u64,
    pins: Vec<File>,
}

/// An upload pushed as an artifact.
#[derive(Debug, Serialize)]
struct Pushed {
    cape_path: String,
    sha256: String,
    relation: &'static str,
    analyzed: bool,
    bytes: u64,
}

/// What `DetonationStopped` found, for `malbox.json`, `cape_status` and
/// the report.
#[derive(Debug, Serialize)]
struct Outcome {
    status: String,
    description: String,
    monitored_pids: Vec<u32>,
    /// Injected while suspended, but capemon never reported from them.
    unverified_pids: Vec<u32>,
    late_attach: bool,
    #[serde(flatten)]
    counters: Counters,
    pushed: Vec<Pushed>,
    skipped_uploads: usize,
    bundle_bytes: u64,
    bundle_limit: u64,
    bundle_pushed: bool,
    bundle_analyzed: bool,
    cape_commit: &'static str,
}

#[derive(Default)]
struct CapeMonitor {
    /// The current detonation. Guest plugins run one detonation at a time.
    run: Mutex<Option<Run>>,
    stored: Mutex<Option<StoredFiles>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn plugin_error(message: impl Into<String>) -> SdkError {
    SdkError::Plugin(message.into().into())
}

/// Current UTC time, RFC 3339 with milliseconds.
fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn mib(n: u64) -> u64 {
    n.saturating_mul(MIB)
}

#[malbox::handlers]
impl CapeMonitor {
    #[malbox::on_event(DetonationStarted)]
    fn start(&self, ctx: &Context) -> Result<()> {
        let mut slot = lock(&self.run);
        lock(&self.stored).take();
        if slot.take().is_some() {
            warn!("stopped the analyzer of an earlier detonation");
        }
        *slot = Some(Run::start(ctx)?);
        Ok(())
    }

    /// Runs while the sample is suspended: inject capemon before it resumes.
    #[malbox::on_event(SampleCreated)]
    fn sample_created(&self, _ctx: &Context, sample: &SampleProcess) -> Result<()> {
        let (results_server, status_server, deadline) = {
            let mut slot = lock(&self.run);
            let run = slot
                .as_mut()
                .ok_or_else(|| plugin_error("CAPE analyzer is not running"))?;
            run.roots.push(Root {
                pid: sample.pid,
                image: sample.image.clone(),
            });
            if !sample.suspended {
                warn!(
                    pid = sample.pid,
                    "sample is already running; capemon attaches late"
                );
                run.late_attach = true;
            }
            (
                Arc::clone(&run.results_server),
                Arc::clone(&run.status_server),
                Duration::from_millis(run.settings.attach_deadline_ms),
            )
        };
        let attached = attach(
            &results_server,
            &status_server,
            sample.pid,
            sample.suspended,
            deadline,
        )
        .map_err(plugin_error)?;
        match attached {
            Attached::Reporting => info!(pid = sample.pid, "capemon is monitoring the sample"),
            Attached::Injected(injected) => {
                info!(
                    pid = sample.pid,
                    "capemon injected; its log is verified after the resume"
                );
                if let Some(run) = lock(&self.run).as_mut() {
                    run.injected.push(injected);
                }
                watch_injected(results_server, injected, RESUME_WINDOW + deadline);
            }
        }
        Ok(())
    }

    #[malbox::on_event(DetonationStopped)]
    fn stop(&self, ctx: &Context, stop: &DetonationStop) -> Result<()> {
        let run = lock(&self.run)
            .take()
            .ok_or_else(|| plugin_error("CAPE analyzer is not running"))?;
        *lock(&self.stored) = Some(run.finish(ctx, stop)?);
        Ok(())
    }
}

/// How [`attach`] confirmed capemon.
#[derive(Debug, PartialEq, Eq)]
enum Attached {
    /// capemon's log stream from the process arrived.
    Reporting,
    /// Injected into a suspended process; capemon reports once it resumes.
    Injected(Injected),
}

/// Have `malbox_attach` inject into `pid` within `deadline`, then
/// [`confirm`] the result.
fn attach(
    results_server: &ResultServer,
    status_server: &StatusServer,
    pid: u32,
    suspended: bool,
    deadline: Duration,
) -> std::result::Result<Attached, String> {
    let started = Instant::now();
    let baseline = results_server.bson_generation(pid);
    status_server.queue_pid(pid);
    let injection = status_server.wait_injected(pid, deadline);
    confirm(
        results_server,
        pid,
        baseline,
        injection.as_ref(),
        suspended,
        deadline.saturating_sub(started.elapsed()),
    )
}

/// Accept a successful injection into a suspended process: the loader
/// patches its import table, so capemon starts with the process after the
/// resume and cannot report before it. A running process must send a new
/// `BSON <pid>` stream within `remaining`.
fn confirm(
    results_server: &ResultServer,
    pid: u32,
    baseline: u64,
    injection: Option<&Injection>,
    suspended: bool,
    remaining: Duration,
) -> std::result::Result<Attached, String> {
    let injection = injection.ok_or_else(|| format!("no injection report for pid {pid}"))?;
    if !injection.ok {
        return Err(format!("injection failed: {}", injection.detail));
    }
    if suspended {
        return Ok(Attached::Injected(Injected { pid, baseline }));
    }
    if !results_server.wait_bson(pid, baseline, remaining) {
        return Err(format!("capemon did not report from pid {pid}"));
    }
    Ok(Attached::Reporting)
}

/// Log whether capemon reports from `injected` within `wait` of the
/// injection. [`unverified`] decides at stop what the results say.
fn watch_injected(results_server: Arc<ResultServer>, injected: Injected, wait: Duration) {
    std::thread::spawn(move || {
        if results_server.wait_bson(injected.pid, injected.baseline, wait) {
            info!(pid = injected.pid, "capemon is monitoring the sample");
        } else {
            warn!(
                pid = injected.pid,
                "capemon did not report from the sample after the resume"
            );
        }
    });
}

/// Injected pids capemon never reported from.
fn unverified(results_server: &ResultServer, injected: &[Injected]) -> Vec<u32> {
    injected
        .iter()
        .filter(|i| results_server.bson_generation(i.pid) <= i.baseline)
        .map(|i| i.pid)
        .collect()
}

impl Run {
    fn start(ctx: &Context) -> Result<Self> {
        let settings: Settings = ctx.task().parse_params()?;
        let options = analyzer::validate_options(&settings.cape_options).map_err(plugin_error)?;
        let assets = malbox::guest_assets_dir()
            .map(|dir| dir.join("analyzer"))
            .filter(|dir| dir.join("analyzer.py").is_file())
            .ok_or_else(|| plugin_error("CAPE analyzer not deployed; reprovision with assets"))?;

        let work = tempfile::Builder::new().prefix("mbx-").tempdir()?;
        let results = work.path().join("results");
        fs::create_dir(&results)?;
        // Verbatim (`\\?\`) on Windows: CAPE's upload directories include
        // `aux`, a DOS device name that plain Win32 paths cannot create
        // (ERROR_DIRECTORY) or read back.
        let results = fs::canonicalize(&results)?;
        // Use an exclusively created directory: on errors never remove an
        // existing tree, and clean up partial copies as well as failed launches.
        let analyzer_dir = tempfile::Builder::new()
            .prefix(&analyzer::random_name(8))
            .rand_bytes(0)
            .tempdir_in(&settings.analyzer_root)?;
        analyzer::copy_tree(&assets, analyzer_dir.path())?;

        let task = ctx.task();
        let job_id = task.job_id().unwrap_or_else(|| i64::from(task.id()));
        let boot = task
            .config_value("malbox.boot")
            .and_then(|b| b.parse().ok())
            .unwrap_or(1);
        let timeout = task
            .config_value("analysis_timeout")
            .and_then(|t| t.parse().ok())
            .unwrap_or(DEFAULT_TIMEOUT_SECS);
        let limits = Limits {
            upload_max: mib(settings.upload_max_mb),
            total_max: mib(settings.total_max_mb).min(task.remaining_bytes().unwrap_or(u64::MAX)),
            max_connections: usize::try_from(settings.max_connections)
                .unwrap_or(usize::MAX)
                .max(1),
        };
        let results_server = Arc::new(ResultServer::start(&results, limits)?);
        let token = format!("{:032x}", rand::random::<u128>());
        let status_server = Arc::new(
            StatusServer::start(STATUS_ADDR, token.clone(), LONG_POLL).map_err(|e| {
                warn!(error = %e, "cannot bind the status shim");
                plugin_error("127.0.0.1:8000 is in use")
            })?,
        );

        let sample = task.sample_path();
        let sample_name = sample
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let file_type = task
            .config_value("malbox.artifact_type")
            .unwrap_or_default();
        let clock = Utc::now().format("%Y%m%dT%H:%M:%S").to_string();
        let conf = analyzer::render_conf(&Conf {
            id: job_id,
            port: results_server.port(),
            status_port: STATUS_PORT,
            token: &token,
            target: &sample.display().to_string(),
            file_name: &sample_name,
            file_type,
            options: &options,
            timeout,
            clock: &clock,
            upload_max_size: limits.upload_max,
            terminate_processes: settings.terminate_processes,
            aux: &settings.aux_modules(),
        });
        fs::write(analyzer_dir.path().join("analysis.conf"), conf)?;

        let python = Path::new(&settings.python_path);
        let output = work.path().join("analyzer-output.log");
        let mut analyzer = analyzer::spawn(python, analyzer_dir.path(), &output).map_err(|e| {
            plugin_error(format!(
                "CAPE analyzer did not arm: cannot start {}: {e}",
                python.display()
            ))
        })?;
        let arm_timeout = Duration::from_secs(settings.arm_timeout_secs);
        if let Err(why) = wait_armed(&status_server, &mut analyzer, arm_timeout) {
            drop(analyzer);
            let mut tail = analyzer::tail(&output, 2000);
            if tail.is_empty() {
                tail = analyzer::tail(&results.join("analysis.log"), 2000);
            }
            let detail = if tail.is_empty() {
                why
            } else {
                format!("{why}; {tail}")
            };
            return Err(plugin_error(format!("CAPE analyzer did not arm: {detail}")));
        }
        info!(
            analyzer = %analyzer_dir.path().display(),
            work = %work.path().display(),
            resultserver_port = results_server.port(),
            "CAPE analyzer armed"
        );
        Ok(Self {
            settings,
            results,
            work,
            analyzer_dir,
            job_id,
            boot,
            sample_name,
            started_at: now(),
            results_server,
            status_server,
            analyzer,
            roots: Vec::new(),
            injected: Vec::new(),
            late_attach: false,
        })
    }

    fn finish(mut self, ctx: &Context, stop: &DetonationStop) -> Result<StoredFiles> {
        // A package still waiting for its first pid returns none and lets
        // the analyzer reach its stop check.
        self.status_server.close_queue();
        // CAPE's "terminate analysis": a directory named md5("cape-<id>").
        ctx.progress(0.2, "waiting for the CAPE analyzer to finish")?;
        let marker = format!("{:x}", Md5::digest(format!("cape-{}", self.job_id)));
        let mut created = Vec::new();
        for base in stop_folder_bases() {
            let path = base.join(&marker);
            match fs::create_dir(&path) {
                Ok(()) => created.push(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    warn!(error = %e, base = %base.display(), "cannot create the CAPE stop folder")
                }
            }
        }
        let grace = Duration::from_secs(self.settings.finish_grace_secs);
        let status = wait_final_status(&mut self.analyzer, grace, || {
            self.status_server.wait_status(Duration::ZERO)
        });
        for path in created {
            if let Err(e) = fs::remove_dir(&path) {
                warn!(error = %e, dir = %path.display(), "cannot remove the CAPE stop folder");
            }
        }
        let mut final_status = status?;
        final_status.description.truncate(
            final_status
                .description
                .floor_char_boundary(SUMMARY_DETAIL_BYTES),
        );
        info!(
            status = final_status.status.as_str(),
            "CAPE analyzer finished"
        );
        self.status_server.stop();
        self.results_server.stop(DRAIN);

        ctx.progress(0.5, "pushing CAPE uploads")?;
        let mut budget = OutputBudget::new(ctx.task().remaining_bytes());
        let analysis_log = self.results.join("analysis.log");
        let log_bytes = resultserver::store::file_size(&analysis_log)?
            .unwrap_or(0)
            .min(ANALYSIS_LOG_MAX_BYTES);
        let push_analysis_log = log_bytes > 0 && budget.take(log_bytes);
        let mut plan = UploadPlan::new(
            budget,
            mib(self.settings.max_bundle_mb),
            bundle::outputs(&self.results, self.settings.analyze_procdumps)?,
            self.results_server.uploads(),
        )?;
        let counters = self.results_server.counters();
        let bundle_path = self.work.path().join("bundle.mbxcape");
        let bundle_bytes = if plan.bundle_limit > 0 {
            let manifest = self.manifest(&final_status, &plan.payloads, counters);
            bundle::build(
                &bundle_path,
                &serde_json::to_vec(&manifest)?,
                Some(&self.analyzer_dir.path().join("analysis.conf")),
                &self.results,
            )?
        } else {
            0
        };
        let bundle_pushed = plan.bundle_limit > 0 && bundle_bytes <= plan.bundle_limit;
        let bundle_analyzed = if bundle_pushed {
            let file = bundle::open_regular(&bundle_path)?;
            if file.metadata()?.len() != bundle_bytes {
                return Err(plugin_error("cape/logs bundle changed before push"));
            }
            plan.pins.push(file);
            push_file(
                ctx,
                "cape/logs",
                &bundle_path,
                ArtifactRelation::Telemetry,
                true,
            )?
        } else {
            warn!(
                bundle_bytes,
                limit = plan.bundle_limit,
                "no capacity for cape/logs"
            );
            false
        };
        let pushed = plan.push_payloads(ctx)?;
        // capemon works from inside the sample's processes: other collectors
        // see its files there as the sample's.
        let mut tool_paths = vec![self.analyzer_dir.path().display().to_string()];
        tool_paths.extend(analyzer::results_root(&analysis_log));
        ctx.shared_put(TOOL_PATHS_KEY, json!(tool_paths))?;
        let outcome = Outcome {
            status: final_status.status,
            description: final_status.description,
            monitored_pids: self.results_server.monitored_pids(),
            unverified_pids: unverified(&self.results_server, &self.injected),
            late_attach: self.late_attach,
            counters,
            pushed,
            skipped_uploads: plan.skipped,
            bundle_bytes,
            bundle_limit: plan.bundle_limit,
            bundle_pushed,
            bundle_analyzed,
            cape_commit: CAPE_COMMIT,
        };
        ctx.results()
            .push(build_report(&outcome, &self.roots, &stop.reason).into_plugin_result()?)?;
        ctx.results()
            .push_log(PluginResult::json("cape_status", &outcome)?)?;
        if push_analysis_log {
            match analyzer::tail_bytes(&analysis_log, log_bytes) {
                Ok(tail) => ctx
                    .results()
                    .push_log(PluginResult::bytes("analysis.log", tail))?,
                Err(e) => warn!(error = %e, "cannot read analysis.log"),
            }
        }

        Ok(StoredFiles {
            _server: self.results_server,
            _work: self.work,
        })
    }

    /// `malbox.json`, the bundle's manifest.
    fn manifest(
        &self,
        status: &FinalStatus,
        pushed: &[Pending],
        counters: Counters,
    ) -> serde_json::Value {
        let pushed: BTreeMap<&str, serde_json::Value> = pushed
            .iter()
            .map(|p| {
                (
                    p.output.cape_path.as_str(),
                    json!({ "sha256": p.sha256, "relation": p.output.relation.as_str() }),
                )
            })
            .collect();
        json!({
            "schema": 1,
            "collector": "capemon",
            "cape_commit": CAPE_COMMIT,
            "job_id": self.job_id,
            "boot": self.boot,
            "sample_name": self.sample_name,
            "roots": self.roots,
            "monitored_pids": self.results_server.monitored_pids(),
            "unverified_pids": unverified(&self.results_server, &self.injected),
            "late_attach": self.late_attach,
            "status": status.status,
            "description": status.description,
            "started_at": self.started_at,
            "stopped_at": now(),
            "discarded_uploads": counters.discarded_uploads,
            "truncated_uploads": counters.truncated_uploads,
            "pushed": pushed,
        })
    }
}

impl UploadPlan {
    /// Reserve transport room first, then select and pin only those files
    /// that will be listed in malbox.json and actually sent to the daemon.
    fn new(
        mut budget: OutputBudget,
        max_bundle: u64,
        outputs: Vec<bundle::Output>,
        mut hashes: BTreeMap<String, String>,
    ) -> io::Result<Self> {
        let mut plan = Self {
            payloads: Vec::new(),
            skipped: 0,
            bundle_limit: budget.reserve_bundle(max_bundle).unwrap_or_default(),
            pins: Vec::new(),
        };
        let mut path_bytes = SUMMARY_PATH_BYTES;
        for output in outputs {
            let file = bundle::open_regular(&output.path)?;
            let bytes = file.metadata()?.len();
            // Count worst-case JSON escaping, without allocating an encoded path.
            let name_bytes: usize = output
                .cape_path
                .bytes()
                .map(|b| match b {
                    0..=31 => 6,
                    b'"' | b'\\' => 2,
                    _ => 1,
                })
                .sum();
            if name_bytes > path_bytes || !budget.take(bytes) {
                plan.skipped += 1;
                continue;
            }
            path_bytes -= name_bytes;
            let sha256 = match hashes.remove(&output.cape_path) {
                Some(sha) => sha,
                None => sha256_file(&file)?,
            };
            plan.pins.push(file);
            plan.payloads.push(Pending {
                output,
                sha256,
                bytes,
            });
        }
        Ok(plan)
    }

    fn push_payloads(&mut self, ctx: &Context) -> Result<Vec<Pushed>> {
        let mut pushed = Vec::with_capacity(self.payloads.len());
        for Pending {
            output,
            sha256,
            bytes,
        } in self.payloads.drain(..)
        {
            let analyzed = push_file(
                ctx,
                &format!("cape/{}", output.cape_path),
                &output.path,
                output.relation,
                output.analyze,
            )?;
            pushed.push(Pushed {
                cape_path: output.cape_path,
                sha256,
                relation: output.relation.as_str(),
                analyzed,
                bytes,
            });
        }
        Ok(pushed)
    }
}

/// Send the bundle first so the SDK grants it the first analysis slot.
/// A zero or exhausted analysis quota still permits storage.
fn push_file(
    ctx: &Context,
    name: &str,
    path: &Path,
    relation: ArtifactRelation,
    analyze: bool,
) -> Result<bool> {
    let push = |analyze| {
        ctx.results().push_artifact(
            name,
            ArtifactSource::File(path.to_path_buf()),
            ArtifactOpts::new(relation).analyze(analyze),
        )
    };
    match push(analyze) {
        Ok(()) => Ok(analyze),
        Err(SdkError::ArtifactLimit { limit }) if analyze => {
            warn!(
                limit,
                artifact = name,
                "artifact budget spent; storing without analysis"
            );
            push(false)?;
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Wait for `malbox_attach`'s `armed`, failing early if the analyzer exits.
fn wait_armed(
    status_server: &StatusServer,
    analyzer: &mut Child,
    timeout: Duration,
) -> std::result::Result<(), String> {
    let started = Instant::now();
    loop {
        let armed = status_server.wait_armed(POLL.min(timeout.saturating_sub(started.elapsed())));
        if analyzer.try_wait().map_err(|e| e.to_string())?.is_some() {
            return Err("the analyzer exited".into());
        }
        if armed {
            return Ok(());
        }
        if started.elapsed() >= timeout {
            return Err(format!("no signal within {} s", timeout.as_secs()));
        }
    }
}

/// CAPE can post an exception before its finally block uploads files and
/// posts again. The process exit, not the first status, ends the grace wait.
fn wait_final_status(
    analyzer: &mut Child,
    grace: Duration,
    latest: impl FnOnce() -> Option<FinalStatus>,
) -> io::Result<FinalStatus> {
    let started = Instant::now();
    loop {
        if analyzer.try_wait()?.is_some() {
            return Ok(latest().unwrap_or_else(|| FinalStatus {
                status: "exited".into(),
                description: "the analyzer exited without a final status".into(),
            }));
        }
        let remaining = grace.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            if let Err(e) = analyzer.kill_and_wait() {
                warn!(error = %e, "could not terminate the analyzer within the cleanup deadline");
            }
            let mut description = format!("analyzer did not exit within {} s", grace.as_secs());
            if let Some(early) = latest() {
                description.push_str(&format!(
                    "; last status {}: {}",
                    early.status, early.description
                ));
            }
            return Ok(FinalStatus {
                status: "timeout".into(),
                description,
            });
        }
        std::thread::sleep(POLL.min(remaining));
    }
}

/// `%TMP%` and `%SystemRoot%\Temp`, where the analyzer looks for its stop folder.
fn stop_folder_bases() -> Vec<PathBuf> {
    let mut bases = vec![std::env::temp_dir()];
    if let Some(root) = std::env::var_os("SystemRoot") {
        bases.push(PathBuf::from(root).join("Temp"));
    }
    bases
}

fn sha256_file(mut file: &File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

fn kv(key: &str, value: impl Into<String>, mono: bool) -> KvPair {
    KvPair {
        key: key.into(),
        value: value.into(),
        mono,
    }
}

fn column(key: &str, label: &str, kind: &str) -> Column {
    Column {
        key: key.into(),
        label: label.into(),
        r#type: kind.into(),
    }
}

fn join_pids(pids: &[u32]) -> String {
    if pids.is_empty() {
        return "none".into();
    }
    pids.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Report for the UI. A collector makes no verdict call.
fn build_report(outcome: &Outcome, roots: &[Root], stop_reason: &str) -> Report {
    let summary = format!(
        "capemon monitored {} process(es); analyzer status {}; {} upload(s) pushed",
        outcome.monitored_pids.len(),
        outcome.status,
        outcome.pushed.len()
    );
    let roots_text = roots
        .iter()
        .take(64)
        .map(|r| {
            format!(
                "{} (PID {})",
                &r.image[..r.image.floor_char_boundary(1024)],
                r.pid
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let c = &outcome.counters;
    let overview = vec![
        kv("Analyzer status", outcome.status.clone(), false),
        kv("Status detail", outcome.description.clone(), false),
        kv(
            "Sample processes",
            if roots_text.is_empty() {
                "none".into()
            } else {
                roots_text
            },
            true,
        ),
        kv("Monitored pids", join_pids(&outcome.monitored_pids), true),
        kv("Unverified pids", join_pids(&outcome.unverified_pids), true),
        kv(
            "Late attach",
            if outcome.late_attach { "yes" } else { "no" },
            false,
        ),
        kv("Stored bytes", c.stored_bytes.to_string(), false),
        kv("Discarded uploads", c.discarded_uploads.to_string(), false),
        kv("Truncated uploads", c.truncated_uploads.to_string(), false),
        kv(
            "Rejected connections",
            c.rejected_connections.to_string(),
            false,
        ),
        kv("Failed uploads", c.failed_uploads.to_string(), false),
        kv("Artifacts pushed", outcome.pushed.len().to_string(), false),
        kv("Bundle bytes", outcome.bundle_bytes.to_string(), false),
        kv("CAPE commit", CAPE_COMMIT, true),
        kv(
            "Detonation ended by",
            &stop_reason[..stop_reason.floor_char_boundary(4096)],
            true,
        ),
    ];
    let mut report = ReportBuilder::new("cape-monitor", env!("CARGO_PKG_VERSION"))
        .display_name("CAPE Monitor")
        .summary(summary)
        .section("overview", "Overview", |s| {
            let mut s = s.kv(overview);
            if outcome.status != "complete" {
                s = s.callout(
                    CalloutLevel::Warn,
                    format!(
                        "The CAPE analyzer did not complete ({}): {}",
                        outcome.status, outcome.description
                    ),
                );
            }
            if !outcome.unverified_pids.is_empty() {
                s = s.callout(
                    CalloutLevel::Error,
                    format!(
                        "capemon was injected but never reported from PID {}; its API calls are not logged.",
                        join_pids(&outcome.unverified_pids)
                    ),
                );
            }
            if outcome.late_attach {
                s = s.callout(
                    CalloutLevel::Note,
                    "The sample was already running when capemon attached; its first actions are not logged.",
                );
            }
            if outcome.monitored_pids.is_empty() {
                s = s.callout(CalloutLevel::Note, "No process sent a capemon log.");
            }
            if c.discarded_uploads > 0 || c.truncated_uploads > 0 {
                s = s.callout(
                    CalloutLevel::Note,
                    format!(
                        "Upload caps hit: {} discarded, {} truncated.",
                        c.discarded_uploads, c.truncated_uploads
                    ),
                );
            }
            if c.failed_uploads > 0 {
                s = s.callout(
                    CalloutLevel::Warn,
                    format!(
                        "{} CAPE upload(s) could not be stored in the guest; the plugin log has the errors.",
                        c.failed_uploads
                    ),
                );
            }
            if c.rejected_connections > 0 {
                s = s.callout(
                    CalloutLevel::Warn,
                    format!(
                        "{} analyzer connection(s) refused at max_connections; their logs or uploads are missing.",
                        c.rejected_connections
                    ),
                );
            }
            if outcome.skipped_uploads != 0 {
                s = s.callout(
                    CalloutLevel::Warn,
                    format!("Output limits reached: {} upload(s) not pushed.", outcome.skipped_uploads),
                );
            }
            if !outcome.bundle_pushed {
                s = s.callout(
                    CalloutLevel::Error,
                    if outcome.bundle_limit == 0 {
                        "No output capacity for cape/logs; the bundle was not pushed.".into()
                    } else {
                        format!(
                            "The cape/logs bundle is {} bytes, above the effective limit ({} bytes); it was not pushed.",
                            outcome.bundle_bytes, outcome.bundle_limit
                        )
                    },
                );
            } else if !outcome.bundle_analyzed {
                s = s.callout(
                    CalloutLevel::Warn,
                    "No analysis slot was available for cape/logs. The bundle was stored without analysis.",
                );
            }
            s
        });
    if !outcome.pushed.is_empty() {
        let rows: Vec<serde_json::Value> = outcome
            .pushed
            .iter()
            .map(|p| {
                json!({
                    "path": p.cape_path,
                    "relation": p.relation,
                    "analyzed": p.analyzed,
                    "sha256": p.sha256,
                    "bytes": p.bytes,
                })
            })
            .collect();
        report = report.section("uploads", "Uploads", |s| {
            s.table(
                [
                    column("path", "CAPE path", "mono"),
                    column("relation", "Relation", "string"),
                    column("analyzed", "Analysed", "bool"),
                    column("sha256", "SHA-256", "mono"),
                    column("bytes", "Bytes", "number"),
                ],
                rows,
            )
        });
    }
    report.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(status: &str, bundle_pushed: bool) -> Outcome {
        Outcome {
            status: status.into(),
            description: "done".into(),
            monitored_pids: vec![4242],
            unverified_pids: Vec::new(),
            late_attach: false,
            counters: Counters::default(),
            pushed: vec![Pushed {
                cape_path: "CAPE/payload.bin".into(),
                sha256: "ab".into(),
                relation: "unpacked",
                analyzed: true,
                bytes: 2,
            }],
            skipped_uploads: 0,
            bundle_bytes: 10,
            bundle_limit: if bundle_pushed { 10 } else { 9 },
            bundle_pushed,
            bundle_analyzed: bundle_pushed,
            cape_commit: CAPE_COMMIT,
        }
    }

    fn callouts(report: &Report) -> Vec<(CalloutLevel, String)> {
        report
            .sections
            .iter()
            .flat_map(|s| &s.blocks)
            .filter_map(|b| match b {
                Block::Callout { level, text } => Some((*level, text.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn complete_run_has_no_warning() {
        let report = build_report(&outcome("complete", true), &[], "timeout");
        assert!(callouts(&report).is_empty(), "{:?}", callouts(&report));
        assert_eq!(report.sections.len(), 2);
    }

    #[test]
    fn incomplete_run_and_skipped_bundle_are_flagged() {
        let report = build_report(&outcome("timeout", false), &[], "timeout");
        let levels: Vec<CalloutLevel> = callouts(&report).into_iter().map(|(l, _)| l).collect();
        assert_eq!(levels, [CalloutLevel::Warn, CalloutLevel::Error]);
    }

    #[test]
    fn transport_count_and_bytes_leave_room_for_logs_and_summaries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let files = dir.path().join("files");
        fs::create_dir(&files).expect("files");
        fs::write(files.join("a"), b"oversized").expect("large file");
        fs::write(files.join("b"), b"ok").expect("small file");
        fs::write(files.join("c"), b"").expect("empty file");
        let mut budget = OutputBudget::new(Some(12));
        // Leave two artifact slots, in addition to the reserved summaries.
        for _ in 0..4092 {
            assert!(budget.take(0));
        }
        let plan = UploadPlan::new(
            budget,
            10,
            bundle::outputs(dir.path(), true).expect("outputs"),
            BTreeMap::new(),
        )
        .expect("plan");
        assert_eq!(plan.bundle_limit, 10);
        assert_eq!(plan.skipped, 2);
        assert_eq!(plan.payloads.len(), 1);
        assert_eq!(plan.payloads[0].output.cape_path, "files/b");
    }

    #[cfg(unix)]
    #[test]
    fn logs_get_first_analysis_slot_and_zero_slots_still_delivers_reports() {
        use malbox::context::message::ResultKind;
        use std::process::Command;

        for slots in [0, 1, 2] {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let ctx = Context::test_new_full(
                1,
                PathBuf::new(),
                [
                    ("malbox.max_artifacts".into(), slots.to_string()),
                    ("malbox.remaining_bytes".into(), (MIB + 2).to_string()),
                ]
                .into(),
                Arc::new(()),
                Some(tx),
            );
            let work = tempfile::tempdir().expect("work");
            let results = work.path().join("results");
            fs::create_dir(&results).expect("results");
            let rs = ResultServer::start(
                &results,
                Limits {
                    upload_max: MIB,
                    total_max: MIB,
                    max_connections: 4,
                },
            )
            .expect("resultserver");
            fs::write(results.join("files/a"), b"large").expect("large payload");
            fs::write(results.join("files/b"), b"ok").expect("small payload");
            let run = Run {
                settings: Settings {
                    max_bundle_mb: 1,
                    ..Settings::default()
                },
                results,
                analyzer: Child::spawn(&mut Command::new("true"), 0).expect("child"),
                job_id: rand::random(),
                boot: 1,
                sample_name: "input".into(),
                started_at: now(),
                results_server: Arc::new(rs),
                status_server: Arc::new(
                    StatusServer::start("127.0.0.1:0", "t".into(), Duration::ZERO).expect("status"),
                ),
                analyzer_dir: tempfile::tempdir().expect("analyzer"),
                work,
                roots: Vec::new(),
                injected: Vec::new(),
                late_attach: false,
            };
            let analyzer_dir = run.analyzer_dir.path().to_owned();
            let work_dir = run.work.path().to_owned();
            let retained = run
                .finish(&ctx, &DetonationStop::new("done"))
                .expect("finish");
            assert!(!analyzer_dir.exists());
            assert!(work_dir.join("bundle.mbxcape").is_file());
            let mut messages = std::iter::from_fn(|| rx.try_recv().ok())
                .filter(|m| matches!(m.kind, ResultKind::Result));
            let logs = messages.next().expect("bundle");
            assert_eq!(logs.result_name, "cape/logs");
            assert!(!logs.log);
            let meta = logs.artifact.expect("bundle meta");
            assert_eq!(meta.relation, ArtifactRelation::Telemetry);
            assert_eq!(meta.analyze, slots > 0);
            let payload = messages.next().expect("payload");
            assert_eq!(payload.result_name, "cape/files/b");
            assert_eq!(payload.artifact.expect("payload meta").analyze, slots > 1);
            let shared = messages.next().expect("shared");
            assert_eq!(shared.result_name, "malbox.shared");
            let shared: serde_json::Value =
                serde_json::from_slice(&shared.data).expect("shared JSON");
            assert_eq!(
                shared[TOOL_PATHS_KEY],
                json!([analyzer_dir.display().to_string()])
            );
            let report: Report = serde_json::from_slice(&messages.next().expect("report").data)
                .expect("report JSON");
            assert_eq!(
                callouts(&report)
                    .iter()
                    .any(|(_, text)| text.contains("stored without analysis")),
                slots == 0
            );
            let status = messages.next().expect("status");
            assert_eq!(status.result_name, "cape_status");
            assert!(status.log);
            let status: serde_json::Value =
                serde_json::from_slice(&status.data).expect("status JSON");
            assert_eq!(status["skipped_uploads"], 1);
            assert_eq!(status["bundle_analyzed"], slots > 0);
            assert_eq!(status["pushed"][0]["analyzed"], slots > 1);
            assert_eq!(status["status"], "exited");
            drop(retained);
            assert!(!work_dir.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn early_status_cannot_interrupt_finalization_or_hide_timeout() {
        use std::process::{Command, Stdio};
        let work = tempfile::tempdir().expect("work");
        let last = work.path().join("last-upload");
        let mut child = Child::spawn(Command::new("touch").arg(&last), 0).expect("child");
        let status = wait_final_status(&mut child, Duration::from_secs(2), || {
            Some(FinalStatus {
                status: "exception".into(),
                description: if last.is_file() {
                    "after upload"
                } else {
                    "before upload"
                }
                .into(),
            })
        })
        .expect("wait for exit");
        assert_eq!(status.description, "after upload");
        assert!(child.try_wait().expect("exit").expect("exited").success());

        // The child's stdin stays open, so a status alone cannot end the wait.
        let mut blocked =
            Child::spawn(Command::new("cat").stdin(Stdio::piped()), 0).expect("blocked child");
        let status = wait_final_status(&mut blocked, Duration::ZERO, || {
            Some(FinalStatus {
                status: "exception".into(),
                description: "early diagnostic".into(),
            })
        })
        .expect("deadline");
        assert_eq!(status.status, "timeout");
        assert!(status.description.contains("early diagnostic"));
        assert!(
            !blocked
                .try_wait()
                .expect("exit")
                .expect("terminated")
                .success()
        );
    }

    fn result_server(dir: &Path) -> ResultServer {
        ResultServer::start(
            dir,
            Limits {
                upload_max: MIB,
                total_max: MIB,
                max_connections: 4,
            },
        )
        .expect("resultserver")
    }

    fn injection(pid: u32, ok: bool) -> Injection {
        Injection {
            pid,
            ok,
            detail: if ok { String::new() } else { "boom".into() },
        }
    }

    /// Send capemon's log stream for `pid` the way the monitor does.
    fn send_bson(rs: &ResultServer, pid: u32) {
        use std::io::Write as _;
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", rs.port())).expect("connect");
        write!(stream, "BSON {pid}\nlog").expect("write");
    }

    #[test]
    fn attach_fails_without_an_injection_report() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = result_server(dir.path());
        let status = StatusServer::start("127.0.0.1:0", "t".into(), Duration::from_millis(100))
            .expect("status");
        assert_eq!(
            attach(&rs, &status, 7, true, Duration::from_millis(50)),
            Err("no injection report for pid 7".into())
        );
    }

    #[test]
    fn failed_injection_fails_attach_even_when_suspended() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = result_server(dir.path());
        for suspended in [true, false] {
            assert_eq!(
                confirm(
                    &rs,
                    7,
                    0,
                    Some(&injection(7, false)),
                    suspended,
                    Duration::ZERO
                ),
                Err("injection failed: boom".into())
            );
        }
    }

    #[test]
    fn running_sample_must_report_before_attach_returns() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = result_server(dir.path());
        let ok = injection(7, true);
        assert_eq!(
            confirm(&rs, 7, 0, Some(&ok), false, Duration::from_millis(50)),
            Err("capemon did not report from pid 7".into())
        );
        send_bson(&rs, 7);
        assert_eq!(
            confirm(&rs, 7, 0, Some(&ok), false, Duration::from_secs(5)),
            Ok(Attached::Reporting)
        );
    }

    #[test]
    fn suspended_sample_is_verified_after_the_resume() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rs = result_server(dir.path());
        let baseline = rs.bson_generation(7);
        let Ok(Attached::Injected(injected)) = confirm(
            &rs,
            7,
            baseline,
            Some(&injection(7, true)),
            true,
            Duration::ZERO,
        ) else {
            panic!("a successful injection into a suspended sample is accepted");
        };
        assert_eq!(unverified(&rs, &[injected]), [7]);

        send_bson(&rs, 7);
        assert!(rs.wait_bson(7, baseline, Duration::from_secs(5)));
        assert!(unverified(&rs, &[injected]).is_empty());
    }

    #[test]
    fn unverified_pids_are_reported_as_an_error() {
        let mut outcome = outcome("complete", true);
        outcome.unverified_pids = vec![6904];
        let report = build_report(&outcome, &[], "timeout");
        assert_eq!(
            callouts(&report),
            [(
                CalloutLevel::Error,
                "capemon was injected but never reported from PID 6904; its API calls are not logged."
                    .into()
            )]
        );
    }
}
