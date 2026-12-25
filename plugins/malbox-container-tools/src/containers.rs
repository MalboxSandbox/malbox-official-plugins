//! Tool containers on the hardened container provider, the instance lock
//! and the startup sweep of containers dead instances left behind.

use std::collections::HashSet;
use std::fs::File;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use malbox_machinery::provider::TomlValue;
use malbox_machinery::{
    Allocate, Arch, CreateMachineParams, ExecOptions, GuestAccess, GuestSession, GuestStatus,
    Machine, Platform, ProviderHandle,
};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

// Links the provider so its registration is found.
use malbox_provider_container as _;

use crate::config::{Settings, Tool};

/// Leading part of every machine name this plugin creates:
/// `tools-<scope>-<instance>-<tool>-<n>`.
const MACHINE_PREFIX: &str = "tools-";
/// Idle command of every container.
const IDLE: [&str; 2] = ["sleep", "2147483647"];
const TRANSPORT: &str = "docker-exec";
/// How long a container gets to stay up after starting before its health
/// is checked.
const SETTLE: Duration = Duration::from_millis(500);
const READY_POLL: Duration = Duration::from_millis(500);
const READY_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// File in `<state_dir>/instances/` locked while an instance publishes its
/// lock and for a whole sweep: a sweep never takes a starting instance's
/// lock for a dead one's, nor a dead lock another sweep holds for a live
/// one's.
const SWEEP_GUARD: &str = "sweep.guard";

/// A validated tool with its installed datasets.
pub(crate) struct ToolRt {
    pub(crate) tool: Tool,
    /// `(name, host directory)` of every dataset.
    pub(crate) datasets: Vec<(String, PathBuf)>,
}

/// This plugin instance's id, lock and private directory.
pub(crate) struct Instance {
    pub(crate) id: String,
    /// `<state_dir>/instances/<id>/`.
    pub(crate) dir: PathBuf,
    lock_path: PathBuf,
    _lock: File,
}

impl Instance {
    /// Claim a fresh instance id below `state_dir` and hold its lock. The
    /// instance directory is private to this user: artifact copies wait in
    /// it.
    pub(crate) fn create(state_dir: &Path) -> Result<Self, String> {
        let instances = state_dir.join("instances");
        std::fs::create_dir_all(&instances).map_err(|e| format!("{}: {e}", instances.display()))?;
        let id = uuid::Uuid::new_v4().simple().to_string()[..12].to_owned();
        let lock_path = instances.join(format!("{id}.lock"));
        let lock = {
            let _guard = sweep_guard(&instances)?;
            let lock =
                File::create(&lock_path).map_err(|e| format!("{}: {e}", lock_path.display()))?;
            lock.try_lock()
                .map_err(|e| format!("cannot lock {}: {e}", lock_path.display()))?;
            lock
        };
        let dir = instances.join(&id);
        let created = mkdir_private(&dir).and_then(|()| {
            ["seccomp", "containers", "collect"]
                .iter()
                .try_for_each(|sub| mkdir_private(&dir.join(sub)))
        });
        if let Err(e) = created {
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::remove_file(&lock_path);
            return Err(format!("{}: {e}", dir.display()));
        }
        Ok(Self {
            id,
            dir,
            lock_path,
            _lock: lock,
        })
    }

    /// Remove the instance directory, then its lock file. A directory that
    /// cannot be removed keeps its lock file, so a later sweep retries it.
    pub(crate) fn remove(&self) {
        remove_instance(&self.dir, &self.lock_path);
    }
}

/// Hold the sweep guard of `instances` until the returned file drops.
fn sweep_guard(instances: &Path) -> Result<File, String> {
    let path = instances.join(SWEEP_GUARD);
    let guard = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    guard
        .lock()
        .map_err(|e| format!("cannot lock {}: {e}", path.display()))?;
    Ok(guard)
}

/// Remove an instance's directory and, once it is gone, its lock file.
/// Returns whether both are gone.
fn remove_instance(dir: &Path, lock_path: &Path) -> bool {
    match std::fs::remove_dir_all(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            warn!(dir = %dir.display(), error = %e, "cannot remove a tools instance directory; a later start retries");
            return false;
        }
    }
    match std::fs::remove_file(lock_path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            warn!(lock = %lock_path.display(), error = %e, "cannot remove a tools instance lock");
            false
        }
    }
}

/// `tools-<scope>-`: the machine-name prefix of every instance sharing
/// `state_dir`. Container names are global to the engine, so the scope (a
/// hash of `state_dir`) keeps daemons with different state directories from
/// sweeping each other's containers.
pub(crate) fn machine_prefix(state_dir: &Path) -> String {
    let digest = Sha256::digest(state_dir.as_os_str().as_encoded_bytes());
    format!("{MACHINE_PREFIX}{}-", &hex::encode(digest)[..8])
}

/// Remove `path` and everything below it on a blocking thread, ignoring
/// errors (the tree may already be gone).
pub(crate) async fn remove_tree(path: PathBuf) {
    let _ = tokio::task::spawn_blocking(move || std::fs::remove_dir_all(path)).await;
}

/// Destroy every machine of this state directory whose instance is not
/// alive, and the directories and lock files of dead instances.
///
/// Machines are listed before the locks are read: a machine only exists
/// once its instance holds its lock, so a live instance is never missed.
/// Sweeps run one at a time under the sweep guard, which also keeps a lock
/// being published from being taken for a dead one. When any lock cannot be
/// read, nothing is swept.
pub(crate) async fn sweep(state_dir: &Path, allocate: &dyn Allocate) -> Result<(), String> {
    let prefix = machine_prefix(state_dir);
    let instances = state_dir.join("instances");
    // Startup only: blocking on another sweep here is fine.
    let _guard = sweep_guard(&instances)?;
    let machines = allocate.list().await.map_err(|e| e.to_string())?;
    let (alive, dead) = match read_locks(&instances) {
        Ok(locks) => locks,
        Err(reason) => {
            warn!(%reason, "cannot tell which tools instances are alive; nothing swept");
            return Ok(());
        }
    };
    for machine in machines {
        let Some(rest) = machine.id.0.strip_prefix(&prefix) else {
            continue;
        };
        let owner = rest.split('-').next().unwrap_or_default();
        if alive.contains(owner) {
            continue;
        }
        match allocate.destroy(&machine).await {
            Ok(()) => {
                info!(machine = %machine.id.0, "removed a container of a dead tools instance");
            }
            Err(e) => {
                warn!(machine = %machine.id.0, error = %e, "cannot remove a container of a dead tools instance");
            }
        }
    }
    for instance in dead {
        if remove_instance(&instances.join(&instance.id), &instance.lock_path) {
            info!(instance = %instance.id, "removed a dead tools instance");
        }
    }
    Ok(())
}

/// An instance whose lock nobody held, with that lock now held by the sweep.
struct DeadInstance {
    id: String,
    lock_path: PathBuf,
    _lock: File,
}

/// Live instance ids and dead instances below `instances`; an error names
/// a lock whose state is unknown.
fn read_locks(instances: &Path) -> Result<(HashSet<String>, Vec<DeadInstance>), String> {
    let mut alive = HashSet::new();
    let mut dead = Vec::new();
    let unreadable = |path: &Path, e: std::io::Error| format!("{}: {e}", path.display());
    for entry in std::fs::read_dir(instances).map_err(|e| unreadable(instances, e))? {
        let entry = entry.map_err(|e| unreadable(instances, e))?;
        let path = entry.path();
        let (Some(id), Some("lock")) = (
            path.file_stem().and_then(|s| s.to_str()),
            path.extension().and_then(|s| s.to_str()),
        ) else {
            continue;
        };
        let file = match File::options().read(true).write(true).open(&path) {
            Ok(file) => file,
            // Its instance stopped and removed it meanwhile.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(unreadable(&path, e)),
        };
        match file.try_lock() {
            Ok(()) => dead.push(DeadInstance {
                id: id.to_owned(),
                lock_path: path,
                _lock: file,
            }),
            Err(std::fs::TryLockError::WouldBlock) => {
                alive.insert(id.to_owned());
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(unreadable(&path, e)),
        }
    }
    Ok((alive, dead))
}

/// Provider configuration: hardened mode with the settings' limits.
pub(crate) fn provider_config(settings: &Settings, socket: &str, seccomp_dir: &Path) -> TomlValue {
    let mut hardened = toml::Table::new();
    hardened.insert(
        "seccomp_dir".into(),
        TomlValue::String(seccomp_dir.display().to_string()),
    );
    hardened.insert("pids".into(), TomlValue::Integer(settings.pids.into()));
    hardened.insert("tmp_mb".into(), TomlValue::Integer(settings.tmp_mb.into()));
    let mut table = toml::Table::new();
    table.insert("socket".into(), TomlValue::String(socket.to_owned()));
    if let Some(runtime) = &settings.runtime {
        table.insert("runtime".into(), TomlValue::String(runtime.clone()));
    }
    table.insert("hardened".into(), TomlValue::Table(hardened));
    TomlValue::Table(table)
}

/// A started tool container.
pub(crate) struct Container {
    pub(crate) machine: Machine,
    pub(crate) session: Box<dyn GuestSession>,
    /// `<instance>/containers/<machine>`, holding the `in/` and `out/` binds.
    pub(crate) dir: PathBuf,
}

/// Creates and destroys tool containers.
pub(crate) struct Containers {
    pub(crate) allocate: Arc<dyn Allocate>,
    guest: Arc<dyn GuestAccess>,
    /// `tools-<scope>-<instance>-`: this instance's machine-name prefix.
    prefix: String,
    /// `<instance>/containers/`.
    root: PathBuf,
    counter: AtomicU64,
    memory_mb: u32,
    cpus: u32,
}

fn strings(items: impl IntoIterator<Item = impl Into<String>>) -> TomlValue {
    TomlValue::Array(
        items
            .into_iter()
            .map(|s| TomlValue::String(s.into()))
            .collect(),
    )
}

fn mkdir_private(path: &Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

impl Containers {
    pub(crate) fn new(
        provider: &ProviderHandle,
        state_dir: &Path,
        instance: &Instance,
        settings: &Settings,
    ) -> Result<Self, String> {
        let guest = provider
            .guest_access()
            .ok_or("container provider has no guest access")?;
        Ok(Self {
            allocate: provider.allocate(),
            guest,
            prefix: format!("{}{}-", machine_prefix(state_dir), instance.id),
            root: instance.dir.join("containers"),
            counter: AtomicU64::new(0),
            memory_mb: settings.memory_mb,
            cpus: settings.cpus,
        })
    }

    /// Machine-name prefix of this instance's containers.
    #[cfg(test)]
    pub(crate) fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Memory limit of `tool`'s containers in MiB.
    pub(crate) fn memory_mb(&self, tool: &Tool) -> u32 {
        tool.file.memory_mb.unwrap_or(self.memory_mb)
    }

    /// Create and start a container for `rt`, idling until commands run in it.
    pub(crate) async fn start(&self, rt: &ToolRt) -> Result<Container, String> {
        let tool = &rt.tool;
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        let name = format!("{}{}-{n}", self.prefix, tool.name);
        let dir = self.root.join(&name);
        let created = mkdir_private(&dir)
            .and_then(|()| mkdir_private(&dir.join("in")))
            .and_then(|()| mkdir_private(&dir.join("out")));
        if let Err(e) = created {
            remove_tree(dir.clone()).await;
            return Err(format!("{}: {e}", dir.display()));
        }
        match self.create(rt, &name, &dir).await {
            Ok(container) => Ok(container),
            Err(e) => {
                remove_tree(dir).await;
                Err(e)
            }
        }
    }

    async fn create(&self, rt: &ToolRt, name: &str, dir: &Path) -> Result<Container, String> {
        let tool = &rt.tool;
        let mut binds = vec![
            (dir.join("in"), "/in".to_owned(), ":ro"),
            (dir.join("out"), "/out".to_owned(), ""),
        ];
        for (dataset, path) in &rt.datasets {
            binds.push((path.clone(), format!("/data/{dataset}"), ":ro"));
        }
        let mut bind_specs = Vec::with_capacity(binds.len());
        for (source, target, opts) in &binds {
            let source = source.display().to_string();
            if source.contains([':', ',']) {
                return Err(format!(
                    "path {source} cannot be bind-mounted (contains ':' or ',')"
                ));
            }
            bind_specs.push(format!("{source}:{target}{opts}"));
        }
        let mut provider_config = toml::Table::new();
        provider_config.insert("image".into(), TomlValue::String(tool.file.image.clone()));
        provider_config.insert("command".into(), strings(IDLE));
        provider_config.insert("binds".into(), strings(bind_specs));
        if let Some(pids) = tool.file.pids {
            provider_config.insert("pids".into(), TomlValue::Integer(pids.into()));
        }
        if let Some(tmp_mb) = tool.file.tmp_mb {
            provider_config.insert("tmp_mb".into(), TomlValue::Integer(tmp_mb.into()));
        }
        let params = CreateMachineParams {
            name: name.to_owned(),
            platform: Platform::Linux,
            arch: Arch::X64,
            cpus: tool.file.cpus.unwrap_or(self.cpus),
            memory_mb: self.memory_mb(tool),
            disk_size_mb: 0,
            base_image: None,
            provider_config: Some(TomlValue::Table(provider_config)),
        };
        let machine = self
            .allocate
            .create(&params)
            .await
            .map_err(|e| format!("cannot create the container: {e}"))?;
        let started = async {
            self.allocate
                .start(&machine)
                .await
                .map_err(|e| format!("cannot start the container: {e}"))?;
            let mut session_config = toml::Table::new();
            session_config.insert(
                "max_output_bytes".into(),
                TomlValue::Integer(i64::try_from(tool.file.max_stdout_bytes).unwrap_or(i64::MAX)),
            );
            self.guest
                .open_session(TRANSPORT, &machine, &TomlValue::Table(session_config))
                .await
                .map_err(|e| format!("cannot open a session: {e}"))
        };
        match started.await {
            Ok(session) => Ok(Container {
                machine,
                session,
                dir: dir.to_path_buf(),
            }),
            Err(e) => {
                self.destroy_machine(&machine).await;
                Err(e)
            }
        }
    }

    async fn destroy_machine(&self, machine: &Machine) {
        if let Err(e) = self.allocate.destroy(machine).await {
            warn!(machine = %machine.id.0, error = %e, "cannot remove a tool container");
        }
    }

    /// Remove `container` and its bind directories.
    pub(crate) async fn destroy(&self, container: &Container) {
        self.destroy_machine(&container.machine).await;
        remove_tree(container.dir.clone()).await;
    }

    /// Wait briefly, then check the container still runs: an image without
    /// `sleep` exits right away.
    pub(crate) async fn check_running(container: &Container) -> Result<(), String> {
        tokio::time::sleep(SETTLE).await;
        let reason = match container.session.health_check().await {
            Ok(GuestStatus::Ready) => return Ok(()),
            Ok(GuestStatus::NotReady { reason }) => reason,
            Ok(other) => format!("{other:?}"),
            Err(e) => e.to_string(),
        };
        Err(format!(
            "container is not running after start ({reason}); the image needs a `sleep` binary"
        ))
    }

    /// Start a persistent container for `rt`, with its server ready.
    pub(crate) async fn start_persistent(&self, rt: &ToolRt) -> Result<Container, String> {
        let container = self.start(rt).await?;
        match Self::bring_up(rt, &container).await {
            Ok(()) => Ok(container),
            Err(e) => {
                self.destroy(&container).await;
                Err(e)
            }
        }
    }

    async fn bring_up(rt: &ToolRt, container: &Container) -> Result<(), String> {
        Self::check_running(container).await?;
        let (Some(server), Some(ready)) = (&rt.tool.file.server, &rt.tool.file.ready) else {
            return Ok(());
        };
        let server = render_all(server)?;
        container
            .session
            .execute(
                &server[0],
                &server[1..],
                ExecOptions {
                    cwd: Some("/tmp".into()),
                    env: vec![("HOME".into(), "/tmp".into())],
                    timeout: None,
                    background: true,
                },
            )
            .await
            .map_err(|e| format!("cannot start the server: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs(ready.timeout_secs);
        loop {
            if Self::is_ready(rt, container).await? {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!("server not ready after {}s", ready.timeout_secs));
            }
            tokio::time::sleep(READY_POLL).await;
        }
    }

    /// Run `rt`'s readiness probe once; `true` when it exits 0. A tool
    /// without a server is always ready.
    pub(crate) async fn is_ready(rt: &ToolRt, container: &Container) -> Result<bool, String> {
        let Some(ready) = &rt.tool.file.ready else {
            return Ok(true);
        };
        let probe = render_all(&ready.command)?;
        let result = container
            .session
            .execute(
                &probe[0],
                &probe[1..],
                ExecOptions {
                    cwd: Some("/tmp".into()),
                    env: vec![("HOME".into(), "/tmp".into())],
                    timeout: Some(READY_PROBE_TIMEOUT),
                    background: false,
                },
            )
            .await;
        Ok(matches!(result, Ok(r) if r.exit_code == Some(0)))
    }
}

/// A server or probe command rendered; only datasets are available.
fn render_all(args: &[String]) -> Result<Vec<String>, String> {
    let vars = crate::placeholder::Vars {
        sample: None,
        out: None,
        artifact_type: None,
    };
    let rendered = args
        .iter()
        .map(|a| crate::placeholder::render(a, &vars))
        .collect::<Result<Vec<_>, _>>()?;
    if rendered.is_empty() {
        return Err("empty command".into());
    }
    Ok(rendered)
}
