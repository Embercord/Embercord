//! Explicit same-release integrity restoration. No feed, update activation or health inference.
use super::*;
use crate::{
    compatibility_plan,
    release_transaction::{self, DownloadError},
    release_transport::{self, Transport},
    runtime_selection,
};
use std::{
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

pub(super) const MARKER: &str = ".runtime-repair.json";
const NEXT: &str = "..runtime-repair.json.next";
const REPAIR_STAGE: &str = ".runtime-repair-stage";
const PLAN_LIMIT: usize = MAX_ENVELOPE_BYTES * 2 + STATE_LIMIT * 4 + 4096;

pub struct RepairOptions<'a> {
    pub max_total_bytes: u64,
    pub total_timeout: Duration,
    pub cancelled: &'a AtomicBool,
}

/// Restored signed artifact integrity only; the existing health record is never rewritten.
#[derive(Debug, Eq, PartialEq)]
pub struct RepairOutcome {
    pub release: ReleaseRef,
    pub generation: u64,
    pub resumed: bool,
}

#[derive(Debug)]
pub enum RepairError {
    Store(Error),
    Transport(release_transport::Error),
    Host(runtime_selection::Error),
}
impl std::fmt::Display for RepairError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(e) => e.fmt(f),
            Self::Transport(e) => e.fmt(f),
            Self::Host(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for RepairError {}
impl From<Error> for RepairError {
    fn from(e: Error) -> Self {
        Self::Store(e)
    }
}
impl From<io::Error> for RepairError {
    fn from(e: io::Error) -> Self {
        Self::Store(e.into())
    }
}
impl From<release_transport::Error> for RepairError {
    fn from(e: release_transport::Error) -> Self {
        Self::Transport(e)
    }
}
impl From<DownloadError> for RepairError {
    fn from(e: DownloadError) -> Self {
        match e {
            DownloadError::Store(e) => Self::Store(e),
            DownloadError::Transport(e) => Self::Transport(e),
        }
    }
}

#[derive(Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct RepairJournal {
    schema: u32,
    active: String,
    envelope: String,
    receipt: String,
}

pub(super) fn reject_repair(root: &Path) -> Result<(), Error> {
    for name in [MARKER, NEXT, REPAIR_STAGE] {
        if exists(&root.join(name))? {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(())
}

/// Explicit real-host entry; configured trust and the compiled development pin precede all I/O.
/// The actual inspected Phoenix image remains guarded throughout authenticated repair and commit.
/// Existing-only ownership, retained metadata and loaded-runtime guards precede artifact transport.
pub fn repair_current_release(
    root: &Path,
    phoenix_path: &Path,
    keys: &Keyring,
    options: &RepairOptions<'_>,
) -> Result<RepairOutcome, RepairError> {
    gate(keys, env!("CARGO_PKG_VERSION").ends_with("-dev"))?;
    let phoenix = runtime_selection::inspect_phoenix(phoenix_path).map_err(RepairError::Host)?;
    let support = crate::bootstrap_support::compiled();
    let host = HostContext {
        bootstrap: support.version,
        protocol: support.protocol,
        channel: support.channel,
        platform: "windows-x86_64",
        runtime_abi: support.runtime_abi,
        package_abi: support.package_abi,
        catalog_schema: support.catalog_schema,
        settings_schema: support.settings_schema,
        phoenix_build_id: phoenix.build_id(),
        phoenix_executable_sha256: phoenix.executable_sha256(),
        now: 0,
        development_build: false,
        installed: None,
    };
    let result = repair_for_host(
        root,
        keys,
        &host,
        options,
        &mut release_transport::WinHttp,
        |_| Ok(()),
    );
    drop(phoenix);
    result
}

fn gate(keys: &Keyring, development: bool) -> Result<(), Error> {
    if !keys.is_configured() {
        return Err(release_auth::Error::UnconfiguredTrust.into());
    }
    if development {
        return Err(release_manifest::Error::PinnedDevelopmentBuild.into());
    }
    Ok(())
}

/// Internal controlled-host/transport seam; no supplied-host bypass is exposed publicly.
pub(super) fn repair_for_host(
    root: &Path,
    keys: &Keyring,
    host: &HostContext<'_>,
    options: &RepairOptions<'_>,
    transport: &mut impl Transport,
    mut checkpoint: impl FnMut(usize) -> Result<(), Error>,
) -> Result<RepairOutcome, RepairError> {
    gate(keys, host.development_build)?;
    if options.max_total_bytes == 0
        || options.max_total_bytes > 1024 * 1024 * 1024
        || options.total_timeout.is_zero()
    {
        return Err(release_transport::Error::InvalidLimits.into());
    }
    let deadline = Instant::now()
        .checked_add(options.total_timeout)
        .ok_or(release_transport::Error::InvalidLimits)?;
    check_budget(deadline, options.cancelled)?;
    let store = ReleaseStore::open_existing_for_repair(root)?;
    for name in [
        "install.json",
        JOURNAL,
        STAGE,
        ".active-release.json.next",
        ".update-journal.json.next",
        ".versioned-uninstall.json",
        prune::INTENT,
        NEXT,
    ] {
        if exists(&root.join(name))? {
            return Err(Error::RecoveryRequired.into());
        }
    }
    let journal_path = root.join(MARKER);
    let resumed = exists(&journal_path)?;
    if !resumed && exists(&root.join(REPAIR_STAGE))? {
        return Err(Error::RecoveryRequired.into());
    }
    let record = store.raw_record()?;
    store.verify_record_metadata(&record, keys)?;
    if record.health != Health::Healthy {
        return Err(Error::RecoveryRequired.into());
    }
    let release = record.current.as_ref().ok_or(Error::InvalidState)?.clone();
    let dir = root.join("releases").join(&release.metadata.release_id);
    let mut active_guard = prune::Held::member(&root.join(ACTIVE))?;
    let active = active_guard.bytes(STATE_LIMIT)?;
    if serde_json::from_slice::<Record>(&active).map_err(|_| Error::InvalidState)? != record {
        return Err(Error::Conflict.into());
    }
    let mut envelope_guard = prune::Held::member(&dir.join(ENVELOPE))?;
    let envelope = envelope_guard.bytes(MAX_ENVELOPE_BYTES)?;
    let mut receipt_guard = prune::Held::member(&dir.join(RECEIPT))?;
    let receipt_bytes = receipt_guard.bytes(STATE_LIMIT)?;
    let receipt: Receipt =
        serde_json::from_slice(&receipt_bytes).map_err(|_| Error::InvalidReceipt)?;
    let manifest = keys.verify(&envelope).map_err(Error::from)?;
    if receipt.schema != 1 || receipt.release != release || reference(&manifest) != release {
        return Err(Error::InvalidReceipt.into());
    }
    manifest
        .check_installed_compatibility(host)
        .map_err(Error::from)?;
    let artifacts = manifest.artifacts().collect::<Vec<_>>();
    if receipt.files.len() != artifacts.len() {
        return Err(Error::InvalidReceipt.into());
    }
    for a in &artifacts {
        let matches = receipt
            .files
            .iter()
            .filter(|f| f.name == a.name)
            .collect::<Vec<_>>();
        if matches.len() != 1 || matches[0].size != a.size || matches[0].sha256 != a.sha256 {
            return Err(Error::InvalidReceipt.into());
        }
    }
    let plan = RepairJournal {
        schema: 1,
        active: String::from_utf8(active).map_err(|_| Error::InvalidState)?,
        envelope: String::from_utf8(envelope).map_err(|_| Error::InvalidReceipt)?,
        receipt: String::from_utf8(receipt_bytes).map_err(|_| Error::InvalidReceipt)?,
    };
    let mut journal_guard = if resumed {
        let mut held = prune::Held::member(&journal_path)?;
        let bytes = held.bytes(PLAN_LIMIT)?;
        let saved: RepairJournal =
            serde_json::from_slice(&bytes).map_err(|_| Error::InvalidState)?;
        if saved != plan {
            return Err(Error::Conflict.into());
        }
        Some(held)
    } else {
        None
    };
    // All present fixed destinations are held before transport, including the possibly damaged
    // DLL. Write/delete access refuses a mapped/loaded image; the writer excludes new selections.
    let mut targets = Vec::new();
    for a in &artifacts {
        let path = dir.join(a.name);
        if exists(&path)? {
            targets.push(prune::Held::replacement_target(&path)?);
        }
    }
    // Unknown release members are preserved by refusing the operation, never recursively removed.
    let names = artifacts
        .iter()
        .map(|a| a.name)
        .chain([ENVELOPE, RECEIPT])
        .collect::<BTreeSet<_>>();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file()
            || !names.contains(entry.file_name().to_str().ok_or(Error::UnexpectedFiles)?)
        {
            return Err(Error::UnexpectedFiles.into());
        }
    }
    let stage = root.join(REPAIR_STAGE);
    safe_path(&stage)?;
    if exists(&stage)? {
        if !fs::metadata(&stage)?.is_dir() {
            return Err(Error::UnexpectedFiles.into());
        }
        for entry in fs::read_dir(&stage)? {
            let entry = entry?;
            if !entry.file_type()?.is_file()
                || !artifacts.iter().any(|a| entry.file_name() == a.name)
            {
                return Err(Error::UnexpectedFiles.into());
            }
            safe_path(&entry.path())?;
        }
    }
    let downloaded = release_transaction::download_verified_artifacts(
        &manifest,
        options.max_total_bytes,
        deadline,
        options.cancelled,
        transport,
    )?;
    let members = downloaded
        .iter()
        .map(|(name, bytes)| LocalMember { name, bytes })
        .collect::<Vec<_>>();
    manifest
        .verify_local_members(&members)
        .map_err(Error::from)?;
    check_budget(deadline, options.cancelled)?;
    if !resumed {
        if serde_json::to_vec(&plan)
            .map_err(|_| Error::InvalidState)?
            .len()
            > PLAN_LIMIT
        {
            return Err(Error::InvalidState.into());
        }
        store.atomic_json(MARKER, &plan)?;
        journal_guard = Some(prune::Held::member(&journal_path)?);
    }
    if !exists(&stage)? {
        fs::create_dir(&stage)?;
    }
    let mut staged = Vec::new();
    for (name, bytes) in &downloaded {
        check_budget(deadline, options.cancelled)?;
        let path = stage.join(name);
        if exists(&path)? {
            prune::Held::member(&path)?.delete()?;
        }
        let mut file = prune::Held::open(&path, false, true)?;
        file.write_new(bytes)?;
        staged.push(file);
    }
    // Every replacement is already downloaded, signed-size/hash/content verified and synced.
    // From here interruption leaves the immutable journal; retry reauthenticates and reapplies
    // the complete exact release without a mutable progress cursor or an update rollback.
    for (index, (file, a)) in staged.iter().zip(&artifacts).enumerate() {
        check_budget(deadline, options.cancelled)?;
        if let Err(error) = file.rename_replace(&dir.join(a.name)) {
            #[cfg(test)]
            eprintln!("runtime repair atomic replacement {}: {error:?}", a.name);
            return Err(error.into());
        }
        checkpoint(index + 1)?;
    }
    for (file, a) in staged.iter_mut().zip(&artifacts) {
        check_budget(deadline, options.cancelled)?;
        if file.digest(a.size)? != a.sha256 {
            return Err(Error::InvalidReceipt.into());
        }
    }
    if active_guard.bytes(STATE_LIMIT)? != plan.active.as_bytes()
        || envelope_guard.bytes(MAX_ENVELOPE_BYTES)? != plan.envelope.as_bytes()
        || receipt_guard.bytes(STATE_LIMIT)? != plan.receipt.as_bytes()
    {
        return Err(Error::Conflict.into());
    }
    // No active record or receipt is written. Remove only the now-empty owned stage and journal.
    fs::remove_dir(&stage)?;
    let mut journal_guard = journal_guard.ok_or(Error::InvalidState)?;
    let final_plan: RepairJournal = serde_json::from_slice(&journal_guard.bytes(PLAN_LIMIT)?)
        .map_err(|_| Error::InvalidState)?;
    if final_plan != plan {
        return Err(Error::Conflict.into());
    }
    journal_guard.delete()?;
    drop(store);
    if check_budget(deadline, options.cancelled).is_ok() {
        let _ = compatibility_plan::lookup_or_precompute(
            plan.envelope.as_bytes(),
            &release,
            host,
            &members,
            true,
        );
    }
    Ok(RepairOutcome {
        release,
        generation: record.generation,
        resumed,
    })
}

fn check_budget(deadline: Instant, cancelled: &AtomicBool) -> Result<(), release_transport::Error> {
    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(release_transport::Error::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(release_transport::Error::DeadlineExceeded);
    }
    Ok(())
}
