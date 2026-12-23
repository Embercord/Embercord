//! Finite, explicit removal of a settled versioned store. Native registration is a separate owner.
//! The immutable plan disables selection and preserves signed ownership through interrupted deletes.
use super::*;
use crate::bootstrap_install;
use prune::Held;

const MARKER: &str = ".versioned-uninstall.json";
const PLAN_LIMIT: usize = 4 * 1024 * 1024;

pub struct SettledUninstallLimits {
    pub max_entries: usize,
    /// Total signed release payload and present bootstrap bytes checked in one invocation.
    pub max_verified_bytes: u64,
}
#[derive(Default, Debug, Eq, PartialEq)]
pub struct SettledUninstallReport {
    pub removed_releases: usize,
    /// A changed, foreign, unsafe or inaccessible member retains its entire release directory.
    pub retained_releases: Vec<String>,
    pub retained_bootstrap: Vec<String>,
    pub retained_entries: usize,
    pub resumed: bool,
    completion: Option<SettledUninstallCompletion>,
}
impl SettledUninstallReport {
    /// Transfer authority to clear the blocking plan after native cleanup succeeds.
    pub fn take_completion(&mut self) -> Option<SettledUninstallCompletion> {
        self.completion.take()
    }
}
/// Issued only after successful authenticated core removal. Not cloneable or deserializable.
#[derive(Eq, PartialEq)]
pub struct SettledUninstallCompletion {
    root: PathBuf,
    marker_sha256: String,
}
impl std::fmt::Debug for SettledUninstallCompletion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SettledUninstallCompletion")
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: u32,
    bootstrap: String,
    active: Option<String>,
    entries: usize,
    retained_entries: usize,
    releases: Vec<prune::Intent>,
}

pub(super) fn reject_uninstall(root: &Path) -> Result<(), Error> {
    if exists(&root.join(MARKER))? {
        Err(Error::RecoveryRequired)
    } else {
        Ok(())
    }
}

fn held_optional(path: &Path, limit: usize) -> Result<Option<(Held, Vec<u8>)>, Error> {
    if !exists(path)? {
        return Ok(None);
    }
    let mut held = Held::member(path)?;
    let bytes = held.bytes(limit)?;
    Ok(Some((held, bytes)))
}
fn text_bytes(bytes: Vec<u8>) -> Result<String, Error> {
    String::from_utf8(bytes).map_err(|_| Error::InvalidState)
}
fn authenticated(intent: &prune::Intent, keys: &Keyring) -> Result<AuthenticatedManifest, Error> {
    if intent.schema != 1
        || !valid_ref(&intent.release)
        || intent.receipt.len() > STATE_LIMIT
        || intent.envelope.len() > MAX_ENVELOPE_BYTES
    {
        return Err(Error::InvalidReceipt);
    }
    let receipt: Receipt =
        serde_json::from_str(&intent.receipt).map_err(|_| Error::InvalidReceipt)?;
    let manifest = keys.verify(intent.envelope.as_bytes())?;
    if receipt.schema != 1
        || receipt.release != intent.release
        || reference(&manifest) != intent.release
        || receipt.files.len() != manifest.artifacts().count()
    {
        return Err(Error::InvalidReceipt);
    }
    for a in manifest.artifacts() {
        let members: Vec<_> = receipt.files.iter().filter(|m| m.name == a.name).collect();
        if members.len() != 1 || members[0].size != a.size || members[0].sha256 != a.sha256 {
            return Err(Error::InvalidReceipt);
        }
    }
    Ok(manifest)
}
fn validate_plan(
    plan: &Plan,
    keys: &Keyring,
    limits: &SettledUninstallLimits,
) -> Result<u64, Error> {
    if plan.schema != 1
        || plan.entries > limits.max_entries
        || plan.releases.len().checked_add(plan.retained_entries) != Some(plan.entries)
    {
        return Err(Error::InvalidState);
    }
    bootstrap_install::receipt_members(plan.bootstrap.as_bytes())?;
    let mut ids = BTreeSet::new();
    let mut total = 0u64;
    for candidate in &plan.releases {
        if !ids.insert(&candidate.release.metadata.release_id) {
            return Err(Error::InvalidState);
        }
        for artifact in authenticated(candidate, keys)?.artifacts() {
            total = total
                .checked_add(artifact.size)
                .ok_or(Error::InvalidState)?;
        }
    }
    let record: Record = match &plan.active {
        Some(bytes) if bytes.len() <= STATE_LIMIT => {
            serde_json::from_str(bytes).map_err(|_| Error::InvalidState)?
        }
        Some(_) => return Err(Error::InvalidState),
        None => Record::default(),
    };
    ReleaseStore::check_record_shape(&record)?;
    if record.health != Health::Healthy {
        return Err(Error::RecoveryRequired);
    }
    for r in record
        .current
        .iter()
        .chain(record.previous.iter())
        .chain(record.high_water.iter())
        .chain(record.withheld.iter().map(|w| &w.release))
    {
        if !plan.releases.iter().any(|p| &p.release == r) {
            return Err(Error::InvalidReceipt);
        }
    }
    if total > limits.max_verified_bytes {
        return Err(Error::InvalidState);
    }
    Ok(total)
}
fn reject_signed_bootstrap(root: &Path) -> Result<(), Error> {
    super::reject_bootstrap_upgrade(root)?;
    // Runtime-release keys and a local bootstrap receipt do not grant removal authority for
    // publisher-authenticated bootstrap ownership. Never strand its signed envelope after
    // removing the corresponding files/receipt; its authenticated uninstall is separate work.
    if exists(&root.join(crate::bootstrap_upgrade::ENVELOPE))? {
        return Err(Error::RecoveryRequired);
    }
    Ok(())
}
fn existing_owner(root: &Path) -> Result<ReleaseStore, Error> {
    crate::install::validate_root(root)?;
    reject_signed_bootstrap(root)?;
    #[cfg(windows)]
    if !matches!(root.components().next(),Some(std::path::Component::Prefix(p))
        if matches!(p.kind(),std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
    {
        return Err(Error::InvalidRoot);
    }
    // Never create a root, lock or releases directory just to attempt removal.
    let path = root.join(".release-writer.lock");
    safe_path(&path)?;
    let lock = File::options().read(true).write(true).open(&path)?;
    if !lock.metadata()?.is_file() {
        return Err(Error::InvalidRoot);
    }
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Err(Error::Busy),
        Err(TryLockError::Error(e)) => return Err(e.into()),
    }
    reject_signed_bootstrap(root)?;
    let store = ReleaseStore {
        root: root.to_owned(),
        _lock: lock,
    };
    safe_path(&root.join("releases"))?;
    match fs::metadata(root.join("releases")) {
        Ok(m) if m.is_dir() => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound && exists(&root.join(MARKER))? => {}
        _ => return Err(Error::InvalidRoot),
    }
    Ok(store)
}
fn settled(root: &Path) -> Result<(), Error> {
    super::repair::reject_repair(root)?;
    for name in [
        "install.json",
        JOURNAL,
        STAGE,
        ".active-release.json.next",
        ".update-journal.json.next",
    ] {
        if exists(&root.join(name))? {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(())
}

// An authenticated uninstall may retain a changed residual instead of retrying its partial
// deletion forever. Preserve the signed evidence in that directory before retiring only the
// exact matching cleanup intent. Missing/edited evidence and filesystem failures still block.
fn retain_partial_prune(root: &Path, expected: &prune::Intent) -> Result<(), Error> {
    let (held, bytes) =
        held_optional(&root.join(prune::INTENT), prune::INTENT_LIMIT)?.ok_or(Error::Conflict)?;
    let intent: prune::Intent = serde_json::from_slice(&bytes).map_err(|_| Error::InvalidState)?;
    if &intent != expected {
        return Err(Error::Conflict);
    }
    let directory = root
        .join("releases")
        .join(&intent.release.metadata.release_id);
    let mut evidence = Vec::new();
    for (name, expected) in [
        (RECEIPT, intent.receipt.as_bytes()),
        (ENVELOPE, intent.envelope.as_bytes()),
    ] {
        let mut member = Held::member(&directory.join(name))?;
        if member.bytes(expected.len())? != expected {
            return Err(Error::InvalidReceipt);
        }
        evidence.push(member);
    }
    // Both evidence handles deny replacement through the exact intent's removal.
    held.delete()
}

/// Remove authenticated immutable releases and unchanged receipt-owned bootstrap files only.
/// Requires a healthy, settled store, existing writer scaffold and explicit configured trust.
/// A signed bootstrap envelope is outside this API's runtime-release removal authority and
/// requires its future authenticated removal path. Refusal leaves that entire owner unchanged.
/// Retains edited/foreign release directories, private/unrelated files and the permanent lock.
/// No network, host inspection, native registration, legacy conversion or recursive deletion.
/// Success also retains the blocking plan until the caller finishes native cleanup and consumes
/// its opaque completion ticket. Lost tickets are replaced by retrying this authenticated API.
pub fn uninstall_settled_versioned(
    root: &Path,
    keys: &Keyring,
    limits: &SettledUninstallLimits,
) -> Result<SettledUninstallReport, Error> {
    uninstall_checked(root, keys, limits, |_| Ok(()))
}

pub(super) fn uninstall_checked(
    root: &Path,
    keys: &Keyring,
    limits: &SettledUninstallLimits,
    mut checkpoint: impl FnMut(usize) -> Result<(), Error>,
) -> Result<SettledUninstallReport, Error> {
    if !keys.is_configured() {
        return Err(release_auth::Error::UnconfiguredTrust.into());
    }
    if !(1..=128).contains(&limits.max_entries)
        || !(1..=1024 * 1024 * 1024).contains(&limits.max_verified_bytes)
    {
        return Err(Error::InvalidState);
    }
    let store = existing_owner(root)?;
    settled(root)?;
    let marker_path = root.join(MARKER);
    let existing = held_optional(&marker_path, PLAN_LIMIT)?;
    let resumed = existing.is_some();
    let mut bootstrap = held_optional(&root.join(bootstrap_install::RECEIPT), 16384)?;
    let mut active = held_optional(&root.join(ACTIVE), STATE_LIMIT)?;
    let (plan, marker) = if let Some((held, bytes)) = existing {
        let plan: Plan = serde_json::from_slice(&bytes).map_err(|_| Error::InvalidState)?;
        (plan, Some(held))
    } else {
        if exists(&root.join(prune::INTENT))? {
            return Err(Error::RecoveryRequired);
        }
        let raw = bootstrap.as_ref().ok_or(Error::InvalidReceipt)?.1.clone();
        bootstrap_install::receipt_members(&raw)?;
        let mut plan = Plan {
            schema: 1,
            bootstrap: text_bytes(raw)?,
            active: active
                .as_ref()
                .map(|(_, bytes)| text_bytes(bytes.clone()))
                .transpose()?,
            entries: 0,
            retained_entries: 0,
            releases: Vec::new(),
        };
        for entry in fs::read_dir(root.join("releases"))? {
            if plan.entries == limits.max_entries {
                return Err(Error::UnexpectedFiles);
            }
            plan.entries += 1;
            let entry = entry?;
            let candidate = (|| {
                let id = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| Error::UnexpectedFiles)?;
                if !hex64(&id) {
                    return Err(Error::UnexpectedFiles);
                }
                let (receipt, _) = store.signed_receipt(&entry.path(), &id, keys)?;
                let intent = prune::Intent {
                    schema: 1,
                    release: receipt.release,
                    envelope: text_bytes(read_plain(
                        &entry.path().join(ENVELOPE),
                        MAX_ENVELOPE_BYTES,
                    )?)?,
                    receipt: text_bytes(read_plain(&entry.path().join(RECEIPT), STATE_LIMIT)?)?,
                };
                authenticated(&intent, keys)?;
                Ok::<_, Error>(intent)
            })();
            match candidate {
                Ok(intent) => plan.releases.push(intent),
                Err(_) => plan.retained_entries += 1,
            }
        }
        plan.releases.sort_by_key(|p| {
            (
                p.release.metadata.sequence,
                p.release.metadata.release_id.clone(),
            )
        });
        (plan, None)
    };
    let mut verified_bytes = validate_plan(&plan, keys, limits)?;
    for (held, expected) in [
        (&bootstrap, Some(plan.bootstrap.as_bytes())),
        (&active, plan.active.as_ref().map(|s| s.as_bytes())),
    ] {
        if (!resumed && held.is_none() && expected.is_some())
            || held
                .as_ref()
                .is_some_and(|(_, bytes)| Some(bytes.as_slice()) != expected)
        {
            return Err(Error::Conflict);
        }
    }
    let mut report = SettledUninstallReport {
        retained_entries: plan.retained_entries,
        resumed,
        ..Default::default()
    };
    // Guard and hash root members before the first mutation; keep exact owned handles to deletion.
    let mut owned_bootstrap = Vec::new();
    for (name, hash) in bootstrap_install::receipt_members(plan.bootstrap.as_bytes())? {
        let path = root.join(&name);
        if !exists(&path)? {
            continue;
        }
        let mut held = Held::member(&path)?;
        let size = held.size()?;
        verified_bytes = verified_bytes
            .checked_add(size)
            .ok_or(Error::InvalidState)?;
        if verified_bytes > limits.max_verified_bytes {
            return Err(Error::InvalidState);
        }
        if held.digest(size)? == hash {
            owned_bootstrap.push(held);
        } else {
            report.retained_bootstrap.push(name);
        }
    }
    let mut marker = if let Some(held) = marker {
        held
    } else {
        let bytes = serde_json::to_vec(&plan).map_err(|_| Error::InvalidState)?;
        if bytes.len() > PLAN_LIMIT {
            return Err(Error::InvalidState);
        }
        let mut held = Held::open(&marker_path, false, true)?;
        held.write_new(&bytes)?;
        held
    };
    checkpoint(0)?;
    let budget = PruneBudget {
        max_entries: 128,
        max_candidates: 4,
        max_deletions: 16,
        max_verified_bytes: limits.max_verified_bytes,
    };
    // Only this private path permits protected releases. Ordinary prune retains its stale checks.
    if let Some((held, bytes)) = held_optional(&root.join(prune::INTENT), prune::INTENT_LIMIT)? {
        let intent: prune::Intent =
            serde_json::from_slice(&bytes).map_err(|_| Error::InvalidState)?;
        if !plan.releases.contains(&intent) {
            return Err(Error::Conflict);
        }
        let mut progress = PruneReport::default();
        match store.drain_prune(keys, &intent, Some(held), &budget, &mut progress) {
            Ok(()) => report.removed_releases += progress.removed_releases,
            Err(Error::InvalidReceipt | Error::UnexpectedFiles) => {
                // Plan membership above authenticates this exact intent. Ownership refusals
                // retain the residual; I/O, budget and state errors keep their retry marker.
                retain_partial_prune(root, &intent)?;
                report
                    .retained_releases
                    .push(intent.release.metadata.release_id.clone());
            }
            Err(error) => return Err(error),
        }
    }
    for (index, intent) in plan.releases.iter().enumerate() {
        if !report
            .retained_releases
            .contains(&intent.release.metadata.release_id)
            && exists(
                &root
                    .join("releases")
                    .join(&intent.release.metadata.release_id),
            )?
        {
            let mut progress = PruneReport::default();
            match store.drain_prune(keys, intent, None, &budget, &mut progress) {
                Ok(()) => report.removed_releases += progress.removed_releases,
                Err(e) => {
                    if exists(&root.join(prune::INTENT))? {
                        return Err(e);
                    }
                    report
                        .retained_releases
                        .push(intent.release.metadata.release_id.clone());
                }
            }
        }
        checkpoint(index + 1)?;
    }
    // Account for new arrivals too. They are outside this immutable ownership plan and stay put.
    let releases = root.join("releases");
    let mut surviving = 0;
    report.retained_entries = 0;
    if exists(&releases)? {
        for entry in fs::read_dir(&releases)? {
            if surviving == limits.max_entries {
                return Err(Error::UnexpectedFiles);
            }
            surviving += 1;
            let entry = entry?;
            if !report
                .retained_releases
                .iter()
                .any(|id| entry.file_name() == id.as_str())
            {
                report.retained_entries += 1;
            }
        }
    }
    for held in owned_bootstrap {
        held.delete()?;
    }
    if let Some((held, _)) = bootstrap.take() {
        held.delete()?;
    }
    if let Some((held, _)) = active.take() {
        held.delete()?;
    }
    if exists(&releases)? && fs::read_dir(&releases)?.next().transpose()?.is_none() {
        Held::open(&releases, true, false)?.delete()?;
    }
    checkpoint(usize::MAX)?;
    report.completion = Some(SettledUninstallCompletion {
        root: root.to_owned(),
        marker_sha256: crate::install::sha256(&marker.bytes(PLAN_LIMIT)?),
    });
    Ok(report)
}

/// Clear only the unchanged blocking plan after the caller's native owners have completed.
/// Failure consumes this ticket; rerun authenticated core removal to obtain fresh authority.
pub fn finalize_settled_versioned_uninstall(
    ticket: SettledUninstallCompletion,
) -> Result<(), Error> {
    let _store = existing_owner(&ticket.root)?;
    settled(&ticket.root)?;
    for name in [ACTIVE, bootstrap_install::RECEIPT, prune::INTENT] {
        if exists(&ticket.root.join(name))? {
            return Err(Error::Conflict);
        }
    }
    let mut marker = Held::member(&ticket.root.join(MARKER))?;
    if crate::install::sha256(&marker.bytes(PLAN_LIMIT)?) != ticket.marker_sha256 {
        return Err(Error::Conflict);
    }
    // The lock is never unlinked. Only this exact held marker is removed.
    marker.delete()
}
