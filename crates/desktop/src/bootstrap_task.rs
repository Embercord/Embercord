//! One background pass per start that brings the installed launcher and Setup in line with the
//! publisher's signed bootstrap bundle for the runtime release that is already running.
//!
//! The runtime came from a signed update the user already accepted, so this applies in every
//! updater mode. Only a bundle whose envelope authenticates with the production keys and names
//! exactly the running release's channel and sequence is used. The signed Setup is downloaded to
//! a fresh temporary directory, held read-only after its signed size and SHA-256 are checked,
//! and started headless with `--apply-bootstrap`; that Setup verifies everything again under the
//! release writer lock. Any failure keeps the old launcher, leaves Discord alone and is retried
//! on the next start. A release without published bootstrap files has nothing to do.

use embercord_core::{
    bootstrap_auth::{self, AuthenticatedBootstrapManifest},
    release_auth::Keyring,
    release_store::ReleaseRef,
    release_transport::{self, Transport},
};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const BASE: &str = "https://embercord.dev/releases/";
const ENVELOPE: &str = "bootstrap-bundle-envelope.json";
const SETUP: &str = "EmbercordSetup.exe";
const LAUNCHER: &str = "Embercord.exe";
const ENVELOPE_TIMEOUT: Duration = Duration::from_secs(30);
const SETUP_TIMEOUT: Duration = Duration::from_secs(600);
/// Let the launcher that started this process finish and exit before its file is replaced.
const SETTLE: Duration = Duration::from_secs(30);
const APPLY_MS: u32 = 180_000;
const FILE_SHARE_READ: u32 = 1;

static STARTED: AtomicBool = AtomicBool::new(false);
static NEVER_CANCELLED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Outcome {
    /// The running release has no published bootstrap bundle.
    NotPublished,
    /// The installed launcher and Setup already match the signed bundle.
    Current,
    Applied,
}

/// Fixed reasons only: never echo downloaded bytes, paths or identities.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Download,
    Authentication,
    OtherRelease,
    Busy,
    SetupMismatch,
    Filesystem,
    ApplyFailed,
    /// The Setup is still running; its temporary copy is left in place.
    TimedOut,
}

/// What the task needs from the running client. Tests inject a recording fake.
pub(crate) trait Host {
    /// An update or restart is running; do not race it for the release writer.
    fn busy(&self) -> bool;
    /// Run the held, verified Setup headless and report whether it exited successfully.
    fn apply(&mut self, setup: &Path, root: &Path, envelope: &Path) -> Result<(), Refusal>;
    /// The signed launcher with this SHA-256 is now installed.
    fn applied(&mut self, launcher_sha256: &str);
}

/// Start once per process, after the startup health commit, when an authenticated running
/// release exists. Development and native-hook builds stay pinned and do nothing.
pub(crate) fn start(loaded: Option<&embercord_core::runtime_selection::RunningRelease>) {
    if cfg!(feature = "native-development-hooks") || env!("CARGO_PKG_VERSION").ends_with("-dev") {
        return;
    }
    let Some(loaded) = loaded else {
        return;
    };
    if STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let root = loaded.root().to_owned();
    let release = loaded.release().clone();
    let spawned = std::thread::Builder::new()
        .name("embercord-bootstrap".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(|| {
                let source = embercord_core::release_update::production_source()?;
                std::thread::sleep(SETTLE);
                Some(run(
                    &root,
                    &release,
                    source.keys,
                    &mut release_transport::WinHttp,
                    &mut Native,
                    &std::env::temp_dir(),
                ))
            });
            match result {
                Ok(Some(Ok(Outcome::Applied))) => log::info!("Launcher and Setup updated"),
                Ok(Some(Ok(_))) | Ok(None) => {}
                Ok(Some(Err(refusal))) => {
                    log::warn!("Launcher update not applied ({refusal:?}); retrying next start")
                }
                Err(_) => log::warn!("Launcher update check failed; retrying next start"),
            }
        });
    if spawned.is_err() {
        log::warn!("Launcher update check could not start");
    }
}

pub(crate) fn run(
    root: &Path,
    release: &ReleaseRef,
    keys: &Keyring,
    transport: &mut dyn Transport,
    host: &mut dyn Host,
    temp_parent: &Path,
) -> Result<Outcome, Refusal> {
    let id = &release.metadata.release_id;
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Refusal::OtherRelease);
    }
    let mut envelope = Vec::new();
    match transport.download(
        &format!("{BASE}{id}/{ENVELOPE}"),
        &mut envelope,
        bootstrap_auth::MAX_ENVELOPE_BYTES as u64,
        ENVELOPE_TIMEOUT,
        &NEVER_CANCELLED,
    ) {
        Ok(_) => {}
        Err(release_transport::Error::HttpStatus(404)) => return Ok(Outcome::NotPublished),
        Err(_) => return Err(Refusal::Download),
    }
    let manifest = bootstrap_auth::authenticate_envelope(keys, &envelope)
        .map_err(|_| Refusal::Authentication)?;
    if manifest.channel() != release.metadata.channel
        || manifest.sequence() != release.metadata.sequence
    {
        return Err(Refusal::OtherRelease);
    }
    let (launcher_size, launcher_hash) = signed(&manifest, LAUNCHER)?;
    let (setup_size, setup_hash) = signed(&manifest, SETUP)?;
    if installed_matches(&root.join(LAUNCHER), launcher_size, launcher_hash)
        && installed_matches(&root.join(SETUP), setup_size, setup_hash)
    {
        return Ok(Outcome::Current);
    }
    if host.busy() {
        return Err(Refusal::Busy);
    }
    let temp = TempDir::create(temp_parent)?;
    let envelope_path = temp.write_new(ENVELOPE, &envelope)?;
    let setup_path = temp.path.join(SETUP);
    {
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .open(&setup_path)
            .map_err(|_| Refusal::Filesystem)?;
        temp.created(SETUP);
        let downloaded = transport.download(
            &format!("{BASE}{id}/{SETUP}"),
            &mut file,
            setup_size,
            SETUP_TIMEOUT,
            &NEVER_CANCELLED,
        );
        downloaded.map_err(|_| Refusal::Download)?;
        file.sync_all().map_err(|_| Refusal::Filesystem)?;
    }
    // Hold the exact checked bytes: no writer, renamer or deleter until the Setup has exited.
    let held_setup = open_held(&setup_path).map_err(|_| Refusal::Filesystem)?;
    if !held_matches(&held_setup, setup_size, setup_hash) {
        return Err(Refusal::SetupMismatch);
    }
    let held_envelope = open_held(&envelope_path).map_err(|_| Refusal::Filesystem)?;
    if host.busy() {
        return Err(Refusal::Busy);
    }
    let result = host.apply(&setup_path, root, &envelope_path);
    drop((held_setup, held_envelope));
    if result == Err(Refusal::TimedOut) {
        temp.keep.set(true);
    }
    result?;
    host.applied(launcher_hash);
    Ok(Outcome::Applied)
}

fn signed<'a>(
    manifest: &'a AuthenticatedBootstrapManifest,
    name: &str,
) -> Result<(u64, &'a str), Refusal> {
    manifest.member(name).ok_or(Refusal::Authentication)
}

fn open_held(path: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

fn held_matches(mut file: &File, size: u64, sha256: &str) -> bool {
    use sha2::{Digest, Sha256};
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() == size)
    {
        return false;
    }
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                total += count as u64;
                if total > size {
                    return false;
                }
                digest.update(&buffer[..count]);
            }
            Err(_) => return false,
        }
    }
    total == size && format!("{:x}", digest.finalize()) == sha256
}

fn installed_matches(path: &Path, size: u64, sha256: &str) -> bool {
    open_held(path).is_ok_and(|file| held_matches(&file, size, sha256))
}

/// A fresh, exclusively created directory. Only names this task created are ever removed.
struct TempDir {
    path: PathBuf,
    names: std::cell::RefCell<Vec<&'static str>>,
    keep: std::cell::Cell<bool>,
}
impl TempDir {
    fn create(parent: &Path) -> Result<Self, Refusal> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Refusal::Filesystem)?
            .as_nanos();
        let path = parent.join(format!("EmbercordBootstrap-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).map_err(|_| Refusal::Filesystem)?;
        Ok(Self {
            path,
            names: Default::default(),
            keep: Default::default(),
        })
    }
    fn created(&self, name: &'static str) {
        self.names.borrow_mut().push(name);
    }
    fn write_new(&self, name: &'static str, bytes: &[u8]) -> Result<PathBuf, Refusal> {
        let path = self.path.join(name);
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|_| Refusal::Filesystem)?;
        self.created(name);
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| Refusal::Filesystem)?;
        Ok(path)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        // A Setup that is still running keeps its executable; never unlink a foreign name.
        if self.keep.get() {
            return;
        }
        for name in self.names.borrow_mut().drain(..) {
            let _ = fs::remove_file(self.path.join(name));
        }
        let _ = fs::remove_dir(&self.path);
    }
}

struct Native;
impl Host for Native {
    fn busy(&self) -> bool {
        crate::update_task::is_active() || crate::update_restart::in_progress()
    }
    fn apply(&mut self, setup: &Path, root: &Path, envelope: &Path) -> Result<(), Refusal> {
        use std::{
            os::windows::{io::AsRawHandle, process::CommandExt},
            process::{Command, Stdio},
        };
        use windows_sys::Win32::{
            Foundation::WAIT_OBJECT_0,
            System::Threading::{CREATE_NO_WINDOW, WaitForSingleObject},
        };
        let mut child = Command::new(setup)
            .current_dir(setup.parent().ok_or(Refusal::Filesystem)?)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .arg("--apply-bootstrap")
            .arg("--root")
            .arg(root)
            .arg("--envelope")
            .arg(envelope)
            .spawn()
            .map_err(|_| Refusal::ApplyFailed)?;
        // SAFETY: the child handle stays owned by `child` for this bounded wait.
        if unsafe { WaitForSingleObject(child.as_raw_handle(), APPLY_MS) } != WAIT_OBJECT_0 {
            // Never kill a file transaction midway; the Setup finishes or rolls back on its own.
            return Err(Refusal::TimedOut);
        }
        match child.wait() {
            Ok(status) if status.success() => Ok(()),
            _ => Err(Refusal::ApplyFailed),
        }
    }
    fn applied(&mut self, launcher_sha256: &str) {
        crate::update_restart::launcher_replaced(launcher_sha256);
    }
}

#[cfg(test)]
#[path = "bootstrap_task_tests.rs"]
mod tests;
