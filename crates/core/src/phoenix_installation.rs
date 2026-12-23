//! Read-only discovery of Discord's selected native installation, separate from PE compatibility.
//! Only public launcher/install-state metadata is read. No account data or access gate is used.
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    time::SystemTime,
};

const STATE_LIMIT: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    MissingEnvironment,
    MissingMetadata,
    MalformedMetadata,
    WrongDistribution,
    InvalidVersion,
    UnsafePath,
    MissingRuntime,
    Filesystem,
    StateChanged,
    NotSelectedRuntime,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingEnvironment => "LOCALAPPDATA is unavailable",
            Self::MissingMetadata => "Discord launcher/install-state metadata is missing",
            Self::MalformedMetadata => "Discord launcher/install-state metadata is malformed or ambiguous",
            Self::WrongDistribution => "Discord has not selected the Phoenix distribution",
            Self::InvalidVersion => "Discord install-state has an unsafe or unsupported version",
            Self::UnsafePath => "installation path must be absolute, local and free of links/reparse points",
            Self::MissingRuntime => "the selected Discord executable is missing",
            Self::Filesystem => "installation metadata could not be read",
            Self::StateChanged => "Discord installation state changed; refresh the selection",
            Self::NotSelectedRuntime => "the executable is not the selected official Phoenix runtime or an explicit legacy target",
        })
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Distribution {
    OfficialPhoenix,
    LegacyPhoenix,
}

/// A bounded snapshot of public install metadata, not a binary compatibility/authenticity proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateEvidence {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
    modified: Option<SystemTime>,
}
struct StateGuard {
    evidence: StateEvidence,
    _file: File,
}

/// Keep alive through target inspection and launch. On Windows its read handles deny metadata
/// and executable writes/replacement. Drop promptly afterward so Discord's updater can proceed.
/// Resolve again on every future launch; never persist this selection as an active-version pin.
#[must_use = "retain installation state guards through target inspection and launch"]
pub struct Installation {
    runtime: PathBuf,
    root: PathBuf,
    data: PathBuf,
    distribution: Distribution,
    version: Option<String>,
    state: Vec<StateGuard>,
    _runtime_guard: File,
}
impl fmt::Debug for Installation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Installation")
            .field("runtime", &self.runtime)
            .field("root", &self.root)
            .field("data", &self.data)
            .field("distribution", &self.distribution)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}
impl Installation {
    pub fn runtime_path(&self) -> &Path {
        &self.runtime
    }
    pub fn install_root(&self) -> &Path {
        &self.root
    }
    /// Official Phoenix uses the sibling `phoenix` data root. No contents are read here.
    pub fn data_root(&self) -> &Path {
        &self.data
    }
    pub fn distribution(&self) -> Distribution {
        self.distribution
    }
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }
    pub fn evidence(&self) -> impl Iterator<Item = &StateEvidence> {
        self.state.iter().map(|state| &state.evidence)
    }
    pub fn verify_unchanged(&self) -> Result<(), Error> {
        safe_path(&self.runtime)?;
        safe_path(&self.data)?;
        for state in &self.state {
            verify_evidence(&state.evidence)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CandidateKind {
    OfficialPhoenix,
    Electron,
    LegacyPhoenix,
}

/// Informational installer row only. A row is neither permission to launch nor compatibility.
#[derive(Clone, Debug)]
pub struct CandidateStatus {
    pub kind: CandidateKind,
    pub runtime_path: Option<PathBuf>,
    pub version: Option<String>,
    pub selected: bool,
    pub error: Option<Error>,
}
#[derive(Debug)]
pub struct Discovery {
    pub official: Result<Installation, Error>,
    pub candidates: Vec<CandidateStatus>,
}

pub fn resolve_default() -> Result<Installation, Error> {
    let local = std::env::var_os("LOCALAPPDATA").ok_or(Error::MissingEnvironment)?;
    resolve_official(&PathBuf::from(local).join("Discord"))
}

/// Discord's own starter in the official root, the target of Discord's own shortcut. It opens
/// whichever build Discord has selected: Electron, with or without a mod that patches Discord's
/// files, or Phoenix. Used only when Discord is not set to Phoenix, so Embercord stays out of
/// the way without knowing or touching what runs instead.
pub fn official_starter(local_app_data: &Path) -> Result<PathBuf, Error> {
    let starter = local_app_data.join("Discord").join("Discord.exe");
    safe_path(&starter)?;
    if !starter.is_file() {
        return Err(Error::MissingRuntime);
    }
    Ok(starter)
}

/// Report the known selected metadata targets and explicit legacy availability. Never enumerate
/// or sort version directories. Legacy is informational and is never the default fallback.
pub fn discover(local_app_data: &Path) -> Discovery {
    let root = local_app_data.join("Discord");
    let official = resolve_official(&root);
    let selected = match &official {
        Ok(installation) => CandidateStatus {
            kind: CandidateKind::OfficialPhoenix,
            runtime_path: Some(installation.runtime.clone()),
            version: installation.version.clone(),
            selected: true,
            error: None,
        },
        Err(error) => CandidateStatus {
            kind: CandidateKind::OfficialPhoenix,
            runtime_path: None,
            version: None,
            selected: false,
            error: Some(*error),
        },
    };
    let electron = component_status(&root, "app", CandidateKind::Electron);
    let legacy_path = local_app_data.join("DiscordPhoenix/app/Discord.exe");
    let legacy = match resolve_explicit(&legacy_path) {
        Ok(installation) => CandidateStatus {
            kind: CandidateKind::LegacyPhoenix,
            runtime_path: Some(installation.runtime.clone()),
            version: None,
            selected: false,
            error: None,
        },
        Err(error) => CandidateStatus {
            kind: CandidateKind::LegacyPhoenix,
            runtime_path: Some(legacy_path),
            version: None,
            selected: false,
            error: Some(error),
        },
    };
    Discovery {
        official,
        candidates: vec![selected, electron, legacy],
    }
}

/// Resolve one official installation root using the selected distribution and `next` version.
/// This does not inspect PE architecture/GUID/hash; use runtime_selection::inspect_phoenix (or
/// runtime_selection::select), retain both guards and verify_unchanged before launch.
pub fn resolve_official(root: &Path) -> Result<Installation, Error> {
    safe_path(root)?;
    let (launcher, launcher_guard) = read_state(&root.join("launcher_settings.toml"))?;
    if launcher.get("distribution").map(String::as_str) != Some("phoenix") {
        return Err(Error::WrongDistribution);
    }
    let (component, component_guard) = read_state(&root.join("install-state/phoenix.toml"))?;
    let version = selected_version(&component)?;
    let runtime = root.join(format!("phoenix-{version}")).join("Discord.exe");
    let runtime_guard = open_runtime(&runtime)?;
    let installation = Installation {
        runtime,
        root: root.to_owned(),
        data: root.join("phoenix"),
        distribution: Distribution::OfficialPhoenix,
        version: Some(version),
        state: vec![launcher_guard, component_guard],
        _runtime_guard: runtime_guard,
    };
    installation.verify_unchanged()?;
    Ok(installation)
}

/// Explicit executable selection still requires exact membership in the official active version.
/// The former `DiscordPhoenix/app/Discord.exe` layout is permitted only through this explicit API.
/// Electron app-* and the small official root bootstrap executable are never native targets.
pub fn resolve_explicit(executable: &Path) -> Result<Installation, Error> {
    safe_path(executable)?;
    if !named(executable, "Discord.exe") {
        return Err(Error::NotSelectedRuntime);
    }
    let parent = executable.parent().ok_or(Error::NotSelectedRuntime)?;
    let root = parent.parent().ok_or(Error::NotSelectedRuntime)?;
    if named(parent, "app") && named(root, "DiscordPhoenix") {
        return Ok(Installation {
            runtime: executable.to_owned(),
            root: root.to_owned(),
            data: root.to_owned(),
            distribution: Distribution::LegacyPhoenix,
            version: None,
            state: Vec::new(),
            _runtime_guard: open_runtime(executable)?,
        });
    }
    let installation = resolve_official(root)?;
    if executable
        .canonicalize()
        .map_err(|_| Error::MissingRuntime)?
        != installation
            .runtime
            .canonicalize()
            .map_err(|_| Error::MissingRuntime)?
    {
        return Err(Error::NotSelectedRuntime);
    }
    Ok(installation)
}

fn named(path: &Path, expected: &str) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            #[cfg(windows)]
            {
                name.eq_ignore_ascii_case(expected)
            }
            #[cfg(not(windows))]
            {
                name == expected
            }
        })
}
fn safe_path(path: &Path) -> Result<(), Error> {
    crate::install::safe_path(path).map_err(|_| Error::UnsafePath)?;
    #[cfg(windows)]
    if !matches!(path.components().next(), Some(std::path::Component::Prefix(prefix))
        if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err(Error::UnsafePath);
    }
    Ok(())
}
fn open_read(path: &Path) -> Result<File, Error> {
    safe_path(path)?;
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    let file = options.open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Error::MissingMetadata
        } else {
            Error::Filesystem
        }
    })?;
    if !file.metadata().map_err(|_| Error::Filesystem)?.is_file() {
        return Err(Error::Filesystem);
    }
    Ok(file)
}
fn open_runtime(path: &Path) -> Result<File, Error> {
    open_read(path).map_err(|error| {
        if error == Error::MissingMetadata {
            Error::MissingRuntime
        } else {
            error
        }
    })
}
fn snapshot(path: &Path) -> Result<(Vec<u8>, StateGuard), Error> {
    let file = open_read(path)?;
    let before = file.metadata().map_err(|_| Error::Filesystem)?;
    if before.len() > STATE_LIMIT as u64 {
        return Err(Error::MalformedMetadata);
    }
    let mut bytes = Vec::new();
    (&file)
        .take(STATE_LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Filesystem)?;
    let after = file.metadata().map_err(|_| Error::Filesystem)?;
    if bytes.len() > STATE_LIMIT {
        return Err(Error::MalformedMetadata);
    }
    if before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
        || after.len() != bytes.len() as u64
    {
        return Err(Error::StateChanged);
    }
    let evidence = StateEvidence {
        path: path.to_owned(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes: after.len(),
        modified: after.modified().ok(),
    };
    Ok((
        bytes,
        StateGuard {
            evidence,
            _file: file,
        },
    ))
}
fn verify_evidence(evidence: &StateEvidence) -> Result<(), Error> {
    let (_, current) = snapshot(&evidence.path).map_err(|_| Error::StateChanged)?;
    if current.evidence != *evidence {
        return Err(Error::StateChanged);
    }
    Ok(())
}
fn read_state(path: &Path) -> Result<(BTreeMap<String, String>, StateGuard), Error> {
    let (bytes, guard) = snapshot(path)?;
    Ok((parse_state(&bytes)?, guard))
}

/// The observed public metadata uses flat basic-string assignments. Keep this subset explicit:
/// ASCII bare keys, unescaped single-line double-quoted strings, comments and blank lines only.
/// Unsupported TOML syntax and every duplicate key fail closed rather than being misinterpreted.
fn parse_state(bytes: &[u8]) -> Result<BTreeMap<String, String>, Error> {
    if bytes.len() > STATE_LIMIT
        || !bytes.is_ascii()
        || bytes
            .iter()
            .any(|b| b.is_ascii_control() && !matches!(*b, b'\r' | b'\n' | b'\t'))
    {
        return Err(Error::MalformedMetadata);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::MalformedMetadata)?;
    let mut values = BTreeMap::new();
    if text.lines().count() > 128 {
        return Err(Error::MalformedMetadata);
    }
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(Error::MalformedMetadata)?;
        let key = key.trim();
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(Error::MalformedMetadata);
        }
        let value = value
            .trim()
            .strip_prefix('"')
            .ok_or(Error::MalformedMetadata)?;
        let end = value.find('"').ok_or(Error::MalformedMetadata)?;
        let suffix = value[end + 1..].trim();
        let value = &value[..end];
        if !suffix.is_empty() && !suffix.starts_with('#') {
            return Err(Error::MalformedMetadata);
        }
        if value
            .bytes()
            .any(|b| b == b'\\' || b.is_ascii_control() || !b.is_ascii())
        {
            return Err(Error::MalformedMetadata);
        }
        if values.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(Error::MalformedMetadata);
        }
    }
    Ok(values)
}
fn selected_version(values: &BTreeMap<String, String>) -> Result<String, Error> {
    let version = values.get("next").ok_or(Error::MalformedMetadata)?;
    let parts: Vec<_> = version.split('.').collect();
    if version.len() > 32
        || parts.len() != 3
        || parts.iter().any(|part| {
            part.is_empty()
                || part.len() > 10
                || !part.bytes().all(|b| b.is_ascii_digit())
                || (part.len() > 1 && part.starts_with('0'))
                || part.parse::<u32>().is_err()
        })
    {
        return Err(Error::InvalidVersion);
    }
    Ok(version.clone())
}
fn component_status(root: &Path, component: &str, kind: CandidateKind) -> CandidateStatus {
    let inspect = || -> Result<(PathBuf, String), Error> {
        let (values, guard) = read_state(&root.join(format!("install-state/{component}.toml")))?;
        let version = selected_version(&values)?;
        let path = root
            .join(format!("{component}-{version}"))
            .join("Discord.exe");
        let _runtime = open_runtime(&path)?;
        verify_evidence(&guard.evidence)?;
        Ok((path, version))
    };
    match inspect() {
        Ok((path, version)) => CandidateStatus {
            kind,
            runtime_path: Some(path),
            version: Some(version),
            selected: false,
            error: None,
        },
        Err(error) => CandidateStatus {
            kind,
            runtime_path: None,
            version: None,
            selected: false,
            error: Some(error),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn official_starter_is_discords_own_root_executable() {
        let fixture = std::env::temp_dir().join(format!(
            "embercord-official-starter-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(fixture.join("Discord")).unwrap();
        assert_eq!(official_starter(&fixture), Err(Error::MissingRuntime));
        fs::write(fixture.join("Discord/Discord.exe"), b"inert fixture; never executed").unwrap();
        assert_eq!(
            official_starter(&fixture).unwrap(),
            fixture.join("Discord").join("Discord.exe")
        );
        let _ = fs::remove_dir_all(&fixture);
    }

    #[test]
    fn official_metadata_selects_native_target_and_refuses_unsafe_or_stale_state() {
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let unique = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "embercord-install-discovery-{}-{unique}",
            std::process::id()
        )));
        let root = fixture.0.join("Discord");
        for folder in [
            "Discord/install-state",
            "Discord/phoenix-2.0.101321",
            "Discord/phoenix-9.9.9",
            "Discord/app-1.0.9273",
            "DiscordPhoenix/app",
        ] {
            fs::create_dir_all(fixture.0.join(folder)).unwrap();
        }
        for exe in [
            "Discord/Discord.exe",
            "Discord/phoenix-2.0.101321/Discord.exe",
            "Discord/phoenix-9.9.9/Discord.exe",
            "Discord/app-1.0.9273/Discord.exe",
            "DiscordPhoenix/app/Discord.exe",
        ] {
            fs::write(fixture.0.join(exe), b"inert public fixture; never executed").unwrap();
        }
        let launcher = root.join("launcher_settings.toml");
        let state = root.join("install-state/phoenix.toml");
        fs::write(&launcher, b"distribution = \"phoenix\"\n").unwrap();
        fs::write(&state, b"next = \"2.0.101321\"\n").unwrap();
        fs::write(
            root.join("install-state/app.toml"),
            b"next = \"1.0.9273\"\n",
        )
        .unwrap();
        let discovery = discover(&fixture.0);
        let selected = discovery.official.as_ref().unwrap();
        assert_eq!(
            selected.runtime_path(),
            root.join("phoenix-2.0.101321/Discord.exe")
        );
        assert_eq!(selected.data_root(), root.join("phoenix"));
        assert_eq!(selected.version(), Some("2.0.101321"));
        assert_eq!(selected.distribution(), Distribution::OfficialPhoenix);
        assert_eq!(selected.evidence().count(), 2);
        selected.verify_unchanged().unwrap();
        assert_eq!(discovery.candidates[1].kind, CandidateKind::Electron);
        assert!(discovery.candidates[1].error.is_none());
        assert!(!discovery.candidates[2].selected);
        assert!(resolve_explicit(selected.runtime_path()).is_ok());
        assert!(matches!(
            resolve_explicit(&root.join("phoenix-9.9.9/Discord.exe")),
            Err(Error::NotSelectedRuntime)
        ));
        assert!(resolve_explicit(&root.join("app-1.0.9273/Discord.exe")).is_err());
        assert!(resolve_explicit(&root.join("Discord.exe")).is_err());
        assert_eq!(
            resolve_explicit(&fixture.0.join("DiscordPhoenix/app/Discord.exe"))
                .unwrap()
                .distribution(),
            Distribution::LegacyPhoenix
        );
        let evidence = selected
            .evidence()
            .find(|e| e.path == state)
            .unwrap()
            .clone();
        drop(discovery); // Release Windows guards before simulating an updater's state change.
        fs::write(&state, b"next = \"9.9.9\"\n").unwrap();
        assert_eq!(verify_evidence(&evidence), Err(Error::StateChanged));
        for invalid in [
            "next = \"../../outside\"\n",
            "next = \"2.0.101321\"\nnext = \"9.9.9\"\n",
            "next = \"2.0.101321\" junk\n",
        ] {
            fs::write(&state, invalid).unwrap();
            assert!(resolve_official(&root).is_err());
        }
        fs::write(&state, b"next = \"2.0.101321\"\n").unwrap();
        fs::write(&launcher, b"distribution = \"app\"\n").unwrap();
        assert!(matches!(
            resolve_official(&root),
            Err(Error::WrongDistribution)
        ));
        fs::remove_file(&launcher).unwrap();
        assert!(matches!(
            resolve_official(&root),
            Err(Error::MissingMetadata)
        ));
    }
}
