//! Content-addressed datasets below `<data_dir>/data/`, shared by every tool
//! and plugin instance: a `tar.gz` archive unpacks to `<sha256>/`, a raw file
//! to `<sha256>-raw-<hash of its file name>/<file name>`.

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use malbox_plugin_core::data::{DatasetArchive, DatasetConfig};
use sha2::{Digest, Sha256};

/// Largest dataset download accepted, in bytes.
const MAX_DATASET_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Most bytes an archive may unpack to.
const MAX_UNPACKED_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Most entries an archive may hold.
const MAX_UNPACKED_ENTRIES: u64 = 1_000_000;
/// How long connecting to the dataset's server may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest pause between two reads of a download.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a whole download may take.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_mins(30);

/// The directory of dataset `name`, downloading it with `fetch` (which
/// writes the download to the given file) unless a previous run already
/// installed it.
pub(crate) async fn ensure<F, Fut>(
    data_dir: &Path,
    name: &str,
    dataset: &DatasetConfig,
    fetch: F,
) -> Result<PathBuf, String>
where
    F: FnOnce(String, PathBuf) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let root = data_dir.join("data");
    let dest = root.join(install_key(name, dataset)?);
    if dest.is_dir() {
        return Ok(dest);
    }
    std::fs::create_dir_all(&root).map_err(|e| format!("{}: {e}", root.display()))?;
    let download =
        tempfile::NamedTempFile::new_in(&root).map_err(|e| format!("dataset '{name}': {e}"))?;
    fetch(dataset.url.clone(), download.path().to_path_buf()).await?;
    let (name, dataset) = (name.to_owned(), dataset.clone());
    tokio::task::spawn_blocking(move || install(download.path(), &name, &dataset, &root))
        .await
        .map_err(|e| format!("dataset install failed: {e}"))?
}

/// Download `url` to `dest`, refusing more than [`MAX_DATASET_BYTES`] and
/// giving up on a server that stalls.
pub(crate) async fn fetch(url: String, dest: PathBuf) -> Result<(), String> {
    let failed = |e: reqwest::Error| format!("cannot download {url}: {e}");
    let client = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .timeout(DOWNLOAD_TIMEOUT)
        .build()
        .map_err(failed)?;
    let mut response = client
        .get(&url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(failed)?;
    let too_large = || format!("cannot download {url}: larger than {MAX_DATASET_BYTES} bytes");
    if response
        .content_length()
        .is_some_and(|len| len > MAX_DATASET_BYTES)
    {
        return Err(too_large());
    }
    let write_failed =
        |e: std::io::Error| format!("cannot download {url}: {}: {e}", dest.display());
    // Startup only: plain writes between chunks are fine here.
    let mut file = File::create(&dest).map_err(write_failed)?;
    let mut written = 0u64;
    while let Some(chunk) = response.chunk().await.map_err(failed)? {
        written = written.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if written > MAX_DATASET_BYTES {
            return Err(too_large());
        }
        file.write_all(&chunk).map_err(write_failed)?;
    }
    file.sync_all().map_err(write_failed)
}

/// Directory name of an installed dataset. A raw file's layout also depends
/// on its file name, so the same bytes under another name install apart.
fn install_key(name: &str, dataset: &DatasetConfig) -> Result<String, String> {
    match dataset.archive {
        DatasetArchive::TarGz => Ok(dataset.sha256.clone()),
        DatasetArchive::None => {
            let file = raw_file_name(name, dataset)?;
            let file_hash = hex::encode(Sha256::digest(file.as_bytes()));
            Ok(format!("{}-raw-{}", dataset.sha256, &file_hash[..12]))
        }
    }
}

/// The file name a raw dataset is installed under: its URL's last segment.
fn raw_file_name<'a>(name: &str, dataset: &'a DatasetConfig) -> Result<&'a str, String> {
    url_file_name(&dataset.url).ok_or_else(|| {
        format!(
            "dataset '{name}': cannot derive a file name from {}",
            dataset.url
        )
    })
}

/// Verify the download `file` against `dataset` and install it below
/// `root`, atomically: another instance installing the same dataset
/// concurrently wins or loses the final rename, never mixes files.
pub(crate) fn install(
    file: &Path,
    name: &str,
    dataset: &DatasetConfig,
    root: &Path,
) -> Result<PathBuf, String> {
    let io = |e: std::io::Error| format!("dataset '{name}': {e}");
    let actual = sha256_file(file).map_err(io)?;
    if actual != dataset.sha256 {
        return Err(format!(
            "dataset '{name}': checksum mismatch (expected {}, got {actual})",
            dataset.sha256
        ));
    }
    let dest = root.join(install_key(name, dataset)?);
    let staging = tempfile::tempdir_in(root).map_err(io)?;
    let unpacked = match dataset.archive {
        DatasetArchive::TarGz => {
            unpack(
                file,
                staging.path(),
                MAX_UNPACKED_ENTRIES,
                MAX_UNPACKED_BYTES,
            )
            .map_err(|e| format!("dataset '{name}': cannot unpack: {e}"))?;
            single_top_dir(staging.path())
                .map_err(io)?
                .unwrap_or_else(|| staging.path().to_path_buf())
        }
        DatasetArchive::None => {
            let raw = raw_file_name(name, dataset)?;
            std::fs::copy(file, staging.path().join(raw)).map_err(io)?;
            staging.path().to_path_buf()
        }
    };
    std::fs::set_permissions(&unpacked, std::fs::Permissions::from_mode(0o755)).map_err(io)?;
    match std::fs::rename(&unpacked, &dest) {
        Ok(()) => Ok(dest),
        // Another instance installed it first.
        Err(_) if dest.is_dir() => Ok(dest),
        Err(e) => Err(io(e)),
    }
}

/// Lowercase hex sha256 of `file`, read in chunks.
fn sha256_file(file: &Path) -> std::io::Result<String> {
    let mut reader = File::open(file)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }
        hasher.update(&buf[..n]);
    }
}

/// Unpack the `tar.gz` archive `file` into `dir`, refusing more than
/// `max_entries` entries or `max_bytes` unpacked bytes (a sparse entry
/// counts its full size). Entries that would land outside `dir` are
/// skipped, as `tar` does.
pub(crate) fn unpack(
    file: &Path,
    dir: &Path,
    max_entries: u64,
    max_bytes: u64,
) -> std::io::Result<()> {
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(File::open(file)?));
    let (mut entries, mut bytes) = (0u64, 0u64);
    for entry in archive.entries()? {
        let mut entry = entry?;
        entries += 1;
        bytes = bytes.saturating_add(entry.size());
        if entries > max_entries || bytes > max_bytes {
            return Err(std::io::Error::other(format!(
                "archive holds more than {max_entries} entries or {max_bytes} bytes"
            )));
        }
        entry.unpack_in(dir)?;
    }
    Ok(())
}

/// The only entry of `dir`, if it is a directory.
fn single_top_dir(dir: &Path) -> std::io::Result<Option<PathBuf>> {
    let mut entries = std::fs::read_dir(dir)?;
    let (Some(first), None) = (entries.next().transpose()?, entries.next()) else {
        return Ok(None);
    };
    Ok(first.file_type()?.is_dir().then(|| first.path()))
}

/// Last path segment of `url`, without query or fragment.
fn url_file_name(url: &str) -> Option<&str> {
    let path = url.split(['?', '#']).next()?;
    let name = path.rsplit('/').next()?;
    (!name.is_empty() && name != "." && name != "..").then_some(name)
}
