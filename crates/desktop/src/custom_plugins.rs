//! Native ABI 1 custom-package lifecycle. Native DLLs have the same privileges as Phoenix.
//! Modules and host allocations remain pinned for the process lifetime, including after shutdown.
use embercord_core::{Plugin, Profile, packages};
use embercord_plugin_api::{ABI_VERSION, EntryV1, HostV1, PluginV1, privacy::HostWithPrivacyV1};
use std::sync::atomic::{AtomicBool, Ordering};
mod reports;
use std::{
    collections::BTreeMap,
    ffi::c_void,
    fs,
    io::Read,
    mem::size_of,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};
use windows_sys::Win32::{
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    },
    System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LoadLibraryExW,
    },
};
static RUNTIME: OnceLock<RuntimeCell> = OnceLock::new();
/// Initial lifecycle evidence only; native package feature behavior remains separately unverified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StartupReadiness {
    Ready,
    RequestedPackageUnavailable,
}
struct RuntimeCell {
    root: PathBuf,
    runtime: Mutex<Option<Runtime>>,
}
struct Context {
    settings: Mutex<Vec<u8>>,
    package: String,
    reports_active: AtomicBool,
}

fn new_host(package: &str) -> (&'static Context, &'static HostWithPrivacyV1) {
    // A module may retain these addresses even after failed initialization.
    // They must survive a lifecycle unwind as well as an ordinary shutdown.
    let context: &'static Context = Box::leak(Box::new(Context {
        settings: Mutex::new(b"{}".to_vec()),
        package: package.to_owned(),
        reports_active: AtomicBool::new(false),
    }));
    let host = Box::leak(Box::new(HostWithPrivacyV1 {
        base: HostV1 {
            struct_size: size_of::<HostWithPrivacyV1>() as u32,
            api_version: ABI_VERSION,
            context: std::ptr::from_ref(context).cast_mut().cast(),
            settings_json,
        },
        check_report: Some(reports::check),
    }));
    (context, host)
}
struct Loaded {
    _module: usize,
    context: &'static Context,
    host: &'static HostWithPrivacyV1,
    callbacks: Option<PluginV1>,
    active: bool,
    blocked: bool,
    settings: Vec<u8>,
    state: String,
    hash: String,
}
// Host pointers address stable, process-lifetime boxes; Context guards bytes independently.
unsafe impl Send for Loaded {}
impl Loaded {
    fn deactivate(&mut self) {
        self.context.reports_active.store(false, Ordering::Release);
        if self.active {
            self.active = false;
            if let Some(shutdown) = self.callbacks.as_ref().and_then(|c| c.shutdown) {
                // SAFETY: serialized lifecycle callback from a process-lifetime module.
                unsafe { shutdown() };
            }
        }
    }
}

impl Drop for Loaded {
    fn drop(&mut self) {
        self.context.reports_active.store(false, Ordering::Release);
    }
}
struct Runtime {
    root: PathBuf,
    modules: BTreeMap<String, Loaded>,
    error: Option<String>,
}

/// Keep both the DLL bytes and its canonical pathname stable until the loader maps it.
/// Pinning only the file would not bind a replaced/renamed ancestor directory to that handle.
struct LoadGuard {
    file: fs::File,
    path: PathBuf,
    _directories: Vec<fs::File>,
}
fn file_identity(file: &fs::File, directory: bool) -> Result<(u32, u32, u32), String> {
    use std::os::windows::io::AsRawHandle;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: initialized output and the live Rust File's owned Windows handle.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err("Could not identify the native package file.".into());
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
    {
        return Err("Native package load path is not a plain file and directory chain.".into());
    }
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}
impl LoadGuard {
    fn open(dll: &Path) -> Result<Self, String> {
        use std::os::windows::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dll)
            .map_err(|error| error.to_string())?;
        let path = fs::canonicalize(dll).map_err(|error| error.to_string())?;
        Self::pin(file, path)
    }

    fn pin(file: fs::File, path: PathBuf) -> Result<Self, String> {
        use std::os::windows::fs::OpenOptionsExt;
        let parent = path.parent().ok_or("Native package path has no parent.")?;
        let ancestors: Vec<_> = parent.ancestors().collect();
        let mut directories = Vec::new();
        // Root first: each already-held directory denies ancestor rename/replacement while
        // the next component is opened. Reparse points never enter this canonical load chain.
        for directory in ancestors.into_iter().rev() {
            let held = fs::OpenOptions::new()
                .read(true)
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(directory)
                .map_err(|error| error.to_string())?;
            file_identity(&held, true)?;
            directories.push(held);
        }
        let named = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .map_err(|error| error.to_string())?;
        if file_identity(&file, false)? != file_identity(&named, false)? {
            return Err("Native package path changed before loading; refresh and retry.".into());
        }
        Ok(Self {
            file,
            path,
            _directories: directories,
        })
    }

    fn sha256(&mut self) -> Result<String, String> {
        const LIMIT: u64 = 32 * 1024 * 1024;
        let mut bytes = Vec::new();
        self.file
            .by_ref()
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        if bytes.len() as u64 > LIMIT {
            return Err("Native package file exceeds its size limit.".into());
        }
        Ok(embercord_core::install::sha256(&bytes))
    }
}

fn bind_load_intent(
    discovered: &packages::Manifest,
    validated: &packages::Manifest,
    guarded_hash: &str,
) -> Result<(), String> {
    if validated.id != discovered.id
        || validated.api_version != discovered.api_version
        || validated.api_version != ABI_VERSION
        || !validated.sha256.eq_ignore_ascii_case(&discovered.sha256)
        || !validated.sha256.eq_ignore_ascii_case(guarded_hash)
    {
        return Err("Native package changed before loading; refresh and retry.".into());
    }
    Ok(())
}
unsafe extern "C" fn settings_json(context: *mut c_void, out: *mut u8, capacity: usize) -> usize {
    if context.is_null() {
        return 0;
    }
    // SAFETY: every HostV1 context is a pinned Box<Context> retained for the process lifetime.
    let context = unsafe { &*context.cast::<Context>() };
    let Ok(bytes) = context.settings.lock() else {
        return 0;
    };
    if !out.is_null() && capacity >= bytes.len() {
        // SAFETY: ABI contract requires caller to provide a writable buffer of capacity bytes.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len()) };
    }
    bytes.len()
}
impl Runtime {
    fn load(&mut self, manifest: &packages::Manifest, profile: &Profile) -> Result<(), String> {
        use std::os::windows::ffi::OsStrExt;
        let folder = self.root.join("plugins").join(&manifest.id);
        let dll = folder.join("plugin.dll");
        let mut guard = LoadGuard::open(&dll)?;
        // Validation also requires the executable, non-forwarded ABI 1 entry export. Bind its
        // payload to this actual file handle and to the discovery result before any DLL code.
        let validated = packages::validate(&folder).map_err(|error| error.to_string())?;
        bind_load_intent(manifest, &validated, &guard.sha256()?)?;
        // Setup publishes the disabled preference before exposing replacement
        // files. Check again with this package pinned in case discovery or
        // the settings commit preceded that replacement.
        let current = Profile::load_existing(&self.root.join("profile.json"))
            .map_err(|_| "Could not verify the saved native plugin settings.")?;
        if current.plugins.get(&manifest.id) != profile.plugins.get(&manifest.id)
            || !current
                .plugins
                .get(&manifest.id)
                .is_some_and(|p| p.requested_enabled)
        {
            return Err(
                "Native plugin settings changed. Refresh the list before enabling it.".into(),
            );
        }
        let path: Vec<u16> = guard
            .path
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        // SAFETY: absolute validated DLL path; dependency search excludes current directory/PATH.
        let module = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        drop(guard);
        if module.is_null() {
            return Err(format!(
                "native DLL load failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        // Pin even invalid modules: DllMain may have created callbacks or threads.
        let (context, host) = new_host(&manifest.id);
        let mut loaded = Loaded {
            _module: module as usize,
            context,
            host,
            callbacks: None,
            active: false,
            blocked: false,
            settings: Vec::new(),
            state: "Native entry point is unavailable; restart required after replacing package"
                .into(),
            hash: manifest.sha256.clone(),
        };
        // SAFETY: exported name is NUL terminated; DLL stays mapped for process lifetime.
        let entry = unsafe { GetProcAddress(module, c"embercord_plugin_v1".as_ptr().cast()) };
        if let Some(entry) = entry {
            // SAFETY: package authors promise the documented ABI at this symbol.
            let entry: EntryV1 = unsafe { std::mem::transmute(entry) };
            // SAFETY: native plugin entry follows ABI 1 and returns an immutable descriptor.
            let descriptor = unsafe { entry() };
            // SAFETY: the documented export provides a readable descriptor header and a full
            // initialized descriptor when its declared size/version are compatible. The SDK
            // checks that header before forming the complete immutable descriptor reference.
            if let Some(callbacks) = unsafe { PluginV1::from_raw(descriptor) } {
                if callbacks.initialize.is_some() && callbacks.shutdown.is_some() {
                    loaded.callbacks = Some(*callbacks);
                    loaded.state = "Disabled".into();
                } else {
                    loaded.state = "Missing native lifecycle callback; restart required".into();
                }
            } else {
                loaded.state = "Unsupported native descriptor header; restart required".into();
            }
        }
        self.modules.insert(manifest.id.clone(), loaded);
        Ok(())
    }
    fn sync(&mut self, profile: &Profile) -> Result<StartupReadiness, String> {
        let discovered = packages::discover(&self.root);
        self.sync_result(
            profile,
            discovered.as_deref().map_err(|error| error.to_string()),
        )
    }
    fn sync_result(
        &mut self,
        profile: &Profile,
        discovered: Result<&[packages::Manifest], String>,
    ) -> Result<StartupReadiness, String> {
        // Disable requests must still work if another installed package is corrupt.
        for (id, loaded) in &mut self.modules {
            if !profile.plugins.get(id).is_some_and(|p| p.requested_enabled) {
                loaded.deactivate();
                loaded.blocked = false;
                if loaded.callbacks.is_some() {
                    loaded.state = "Disabled (module retained until Phoenix exits)".into();
                }
            }
        }
        let manifests = match discovered {
            Ok(manifests) => manifests,
            Err(error) => {
                // Discovery validates the complete installed set, including exclusion policy.
                // Without that set we cannot prove any active package is still permitted and
                // unchanged. Stop existing behavior before reporting failure, rather than
                // returning early and leaving a corrupt/replaced package active indefinitely.
                for loaded in self.modules.values_mut().filter(|loaded| loaded.active) {
                    loaded.deactivate();
                    loaded.state =
                        "Package validation failed; module disabled and retained until exit".into();
                }
                return Err(error);
            }
        };
        self.sync_discovered(profile, manifests)
    }
    fn sync_discovered(
        &mut self,
        profile: &Profile,
        manifests: &[packages::Manifest],
    ) -> Result<StartupReadiness, String> {
        // Reconcile every retained instance before a new package can fail to load or activate.
        // An unrelated load failure must not leave removed/replaced behavior running forever.
        for (id, loaded) in &mut self.modules {
            if !loaded.active {
                continue;
            }
            let state = match manifests.iter().find(|manifest| &manifest.id == id) {
                None => "Package unavailable; module disabled and retained until exit",
                Some(manifest) if manifest.sha256 != loaded.hash => {
                    "Package changed; restart Phoenix before enabling it"
                }
                Some(_) => continue,
            };
            loaded.deactivate();
            loaded.state = state.into();
        }
        for manifest in manifests {
            let enabled = profile
                .plugins
                .get(&manifest.id)
                .is_some_and(|p| p.requested_enabled);
            if enabled && !self.modules.contains_key(&manifest.id) {
                self.load(manifest, profile)?;
            }
            let Some(loaded) = self.modules.get_mut(&manifest.id) else {
                continue;
            };
            let Some(callbacks) = &loaded.callbacks else {
                continue;
            };
            if manifest.sha256 != loaded.hash {
                loaded.state = "Package changed; restart Phoenix before enabling it".into();
                continue;
            }
            if !enabled {
                loaded.deactivate();
                loaded.blocked = false;
                loaded.state = "Disabled (module retained until Phoenix exits)".into();
                continue;
            }
            if loaded.blocked {
                continue;
            }
            let bytes = serde_json::to_vec(&profile.plugins.get(&manifest.id).map(|p| &p.settings))
                .map_err(|e| e.to_string())?;
            let changed = bytes != loaded.settings;
            if let Ok(mut settings) = loaded.context.settings.lock() {
                *settings = bytes.clone();
            } else {
                return Err("native settings lock is poisoned".into());
            }
            if !loaded.active {
                // SAFETY: pinned host/context and ABI descriptor; plugin must contain panics.
                let result = unsafe {
                    (callbacks.initialize.unwrap())(std::ptr::from_ref(loaded.host).cast())
                };
                if result != 0 {
                    unsafe { callbacks.shutdown.unwrap()() };
                    loaded.blocked = true;
                    loaded.state =
                        format!("Initialization failed ({result}); disabled until requested again");
                    loaded.settings = bytes;
                    continue;
                }
                loaded.active = true;
                loaded.context.reports_active.store(true, Ordering::Release);
                loaded.state = "Active native package (feature behavior unverified)".into();
            } else if changed {
                if let Some(callback) = callbacks.settings_changed {
                    // SAFETY: serialized callback, settings bytes already updated in pinned context.
                    unsafe { callback() };
                } else {
                    loaded.state = "Active; restart or disable/re-enable to apply settings".into();
                }
            }
            loaded.settings = bytes;
        }
        // Derive typed readiness from this same discovered/validated set and completed lifecycle
        // pass. A swallowed ABI/initialize/block/restart state must not become a healthy startup.
        // Unknown profile IDs include built-ins and are outside this discovered-package contract.
        let ready = manifests.iter().all(|manifest| {
            !profile
                .plugins
                .get(&manifest.id)
                .is_some_and(|p| p.requested_enabled)
                || self.modules.get(&manifest.id).is_some_and(|loaded| {
                    loaded.active
                        && !loaded.blocked
                        && loaded.callbacks.is_some()
                        && loaded.hash == manifest.sha256
                })
        });
        Ok(if ready {
            StartupReadiness::Ready
        } else {
            StartupReadiness::RequestedPackageUnavailable
        })
    }
}
/// Must run after DllMain returns: LoadLibrary and plugin callbacks cannot run under loader lock.
pub fn initialize(data_root: &Path) -> Result<(), String> {
    initialize_for_startup(data_root).map(|_| ())
}
/// Same initial synchronization, with typed health evidence for the optional launcher gate.
/// Must run after DllMain returns, outside the loader lock and settings-model locks.
pub(crate) fn initialize_for_startup(data_root: &Path) -> Result<StartupReadiness, String> {
    if RUNTIME
        .set(RuntimeCell {
            root: data_root.to_owned(),
            runtime: Mutex::new(Some(Runtime {
                root: data_root.to_owned(),
                modules: BTreeMap::new(),
                error: None,
            })),
        })
        .is_err()
    {
        return Err("custom runtime already initialized".into());
    }
    let profile = match Profile::load_existing(&data_root.join("profile.json")) {
        Ok(profile) => {
            crate::update_ui::startup_preferences(profile.platform.update_mode().map_err(|_| ()));
            profile
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::update_ui::startup_preferences(Err(()));
            // Preserve the fresh custom-runtime baseline without authorizing updating from a
            // profile that was never successfully loaded or explicitly saved.
            Profile::default()
        }
        Err(error) => {
            crate::update_ui::startup_preferences(Err(()));
            return Err(error.to_string());
        }
    };
    sync_readiness(&profile)
}
/// Invoke after saving preferences, outside any settings-model lock. There is no polling worker.
pub fn sync(profile: &Profile) -> Result<(), String> {
    sync_readiness(profile).map(|_| ())
}
fn sync_readiness(profile: &Profile) -> Result<StartupReadiness, String> {
    with_runtime(|runtime| runtime.sync(profile))
}
pub(crate) fn refresh_snapshot() -> std::io::Result<(Vec<packages::Manifest>, Option<Profile>)> {
    let cell = RUNTIME
        .get()
        .ok_or_else(|| std::io::Error::other("custom runtime has not initialized"))?;
    packages::settings_snapshot(&cell.root)
}
pub(crate) fn apply_refresh(
    profile: &Profile,
    manifests: &[packages::Manifest],
) -> Result<(), String> {
    with_runtime(|runtime| runtime.sync_result(profile, Ok(manifests))).map(|_| ())
}
fn with_runtime(
    update: impl FnOnce(&mut Runtime) -> Result<StartupReadiness, String>,
) -> Result<StartupReadiness, String> {
    // Experimental keeps installed packages dormant. Startup still reads the
    // profile for updater authorization before reaching this boundary.
    if !cfg!(feature = "native-development-hooks") {
        return Ok(StartupReadiness::Ready);
    }
    let cell = RUNTIME.get().ok_or("custom runtime has not initialized")?;
    // Take ownership and release the mutex before any entry/lifecycle callback. Reentrant calls
    // fail as busy, while settings_json uses its separate pinned context without this mutex.
    let mut runtime = cell
        .runtime
        .lock()
        .map_err(|_| "custom runtime lock is poisoned")?
        .take()
        .ok_or("custom runtime is busy")?;
    let result = update(&mut runtime);
    runtime.error = result.as_ref().err().cloned();
    *cell
        .runtime
        .lock()
        .map_err(|_| "custom runtime lock is poisoned")? = Some(runtime);
    result
}
pub fn rows() -> Result<Vec<Plugin>, String> {
    if !cfg!(feature = "native-development-hooks") {
        return Ok(Vec::new());
    }
    let cell = RUNTIME.get().ok_or("custom runtime has not initialized")?;
    packages::catalog(&cell.root).map_err(|e| e.to_string())
}
pub fn status(id: &str) -> String {
    let Some(cell) = RUNTIME.get() else {
        return "Native package runtime unavailable".into();
    };
    let Ok(guard) = cell.runtime.lock() else {
        return "Native runtime lock is poisoned".into();
    };
    let Some(runtime) = guard.as_ref() else {
        return "Native package lifecycle update in progress".into();
    };
    if let Some(error) = &runtime.error {
        return format!("Custom runtime error: {error}");
    }
    runtime
        .modules
        .get(id)
        .map(|m| m.state.clone())
        .unwrap_or_else(|| "Disabled; native package has not been loaded".into())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "native-development-hooks"))]
    #[test]
    fn experimental_never_enters_the_native_package_lifecycle() {
        let readiness = with_runtime(|_| panic!("native package lifecycle ran"));
        assert_eq!(readiness, Ok(StartupReadiness::Ready));
        assert!(rows().unwrap().is_empty());
    }

    #[test]
    fn load_intent_binds_revalidated_manifest_and_the_pinned_path_to_one_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = std::env::temp_dir().join(format!(
            "embercord-load-identity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let folder = root.join("synthetic-package");
        fs::create_dir_all(&folder).unwrap();
        let dll = folder.join("plugin.dll");
        let other = root.join("different-file.bin");
        // Ordinary identical fixture bytes, never a PE image or a LoadLibrary input.
        let bytes = b"synthetic guarded bytes only";
        fs::write(&dll, bytes).unwrap();
        fs::write(&other, bytes).unwrap();
        let mut guard = LoadGuard::open(&dll).unwrap();
        let hash = guard.sha256().unwrap();
        assert_eq!(hash, embercord_core::install::sha256(bytes));
        let discovered = packages::Manifest {
            id: "synthetic-package".into(),
            name: "Synthetic".into(),
            version: "1".into(),
            api_version: ABI_VERSION,
            architecture: "windows-x86_64".into(),
            sha256: hash.clone(),
            license: "MIT".into(),
            description: String::new(),
            options: Vec::new(),
            defaults: BTreeMap::new(),
        };
        assert!(bind_load_intent(&discovered, &discovered, &hash).is_ok());
        let mut changed = discovered.clone();
        changed.id = "another-package".into();
        assert!(bind_load_intent(&discovered, &changed, &hash).is_err());
        changed = discovered.clone();
        changed.api_version += 1;
        assert!(bind_load_intent(&discovered, &changed, &hash).is_err());
        changed = discovered.clone();
        changed.sha256 = "f".repeat(64);
        assert!(bind_load_intent(&discovered, &changed, &hash).is_err());
        assert!(bind_load_intent(&discovered, &discovered, &"0".repeat(64)).is_err());

        // Equal bytes do not prove pathname identity: pinning must reject a different
        // file handle even when its checksum matches the discovered and validated payload.
        let other = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&other)
            .unwrap();
        assert!(LoadGuard::pin(other, guard.path.clone()).is_err());
        assert!(fs::write(&dll, b"replacement").is_err());
        let renamed = root.join("renamed-package");
        assert!(fs::rename(&folder, &renamed).is_err());
        assert_eq!(fs::read(&dll).unwrap(), bytes);
        drop(guard);
        // Directory handles have no lifetime beyond validation/mapping.
        fs::rename(&folder, &renamed).unwrap();
        fs::remove_file(renamed.join("plugin.dll")).unwrap();
        fs::remove_dir(renamed).unwrap();
        fs::remove_file(root.join("different-file.bin")).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn retained_packages_are_reconciled_before_an_unrelated_load_failure() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SHUTDOWNS: AtomicUsize = AtomicUsize::new(0);
        static INITIALIZATIONS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn initialize(_: *const HostV1) -> i32 {
            INITIALIZATIONS.fetch_add(1, Ordering::SeqCst);
            0
        }
        unsafe extern "C" fn shutdown() {
            SHUTDOWNS.fetch_add(1, Ordering::SeqCst);
        }
        let fixture = || {
            let (context, host) = new_host("fixture");
            context.reports_active.store(true, Ordering::Release);
            Loaded {
                _module: 0, // In-process fixture callbacks only; no DLL is loaded.
                context,
                host,
                callbacks: Some(PluginV1 {
                    struct_size: size_of::<PluginV1>() as u32,
                    api_version: ABI_VERSION,
                    initialize: Some(initialize),
                    settings_changed: None,
                    shutdown: Some(shutdown),
                }),
                active: true,
                blocked: false,
                settings: b"{}".to_vec(),
                state: "fixture".into(),
                hash: "a".repeat(64),
            }
        };
        let manifest = |id: &str, hash: &str| packages::Manifest {
            id: id.into(),
            name: id.into(),
            version: "1".into(),
            api_version: ABI_VERSION,
            architecture: "windows-x86_64".into(),
            sha256: hash.repeat(64),
            license: "MIT".into(),
            description: String::new(),
            options: Vec::new(),
            defaults: BTreeMap::new(),
        };
        let root = std::env::temp_dir().join(format!(
            "embercord-load-reconciliation-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let mut runtime = Runtime {
            root: root.clone(),
            modules: BTreeMap::from([
                ("changed-package".into(), fixture()),
                ("removed-package".into(), fixture()),
                ("unchanged-package".into(), fixture()),
            ]),
            error: None,
        };
        let mut profile = Profile::default();
        for id in [
            "a-new-package",
            "changed-package",
            "removed-package",
            "unchanged-package",
        ] {
            profile
                .plugins
                .entry(id.into())
                .or_default()
                .requested_enabled = true;
        }
        let manifests = [
            manifest("a-new-package", "a"),
            manifest("changed-package", "b"),
            manifest("unchanged-package", "a"),
        ];
        // Supply deterministic discovery output. The new package's DLL is absent, so opening
        // its file fails before LoadLibrary; no DLL bytes or race fixture are involved.
        for _ in 0..2 {
            assert!(runtime.sync_discovered(&profile, &manifests).is_err());
            assert!(!runtime.modules["changed-package"].active);
            assert!(!runtime.modules["removed-package"].active);
            assert!(runtime.modules["unchanged-package"].active);
            for (id, loaded) in &runtime.modules {
                assert_eq!(
                    loaded.context.reports_active.load(Ordering::Acquire),
                    id == "unchanged-package"
                );
            }
            assert_eq!(SHUTDOWNS.load(Ordering::SeqCst), 2);
            assert_eq!(INITIALIZATIONS.load(Ordering::SeqCst), 0);
        }
        assert!(runtime.modules["changed-package"].state.contains("restart"));
        assert!(
            runtime.modules["removed-package"]
                .state
                .contains("unavailable")
        );
        // Even after the unrelated failure is removed, replacement remains restart-gated.
        assert_eq!(
            runtime.sync_discovered(&profile, &manifests[1..]).unwrap(),
            StartupReadiness::RequestedPackageUnavailable
        );
        assert!(!runtime.modules["changed-package"].active);
        assert_eq!(SHUTDOWNS.load(Ordering::SeqCst), 2);
        assert_eq!(INITIALIZATIONS.load(Ordering::SeqCst), 0);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn failed_package_validation_stops_active_instances_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SHUTDOWNS: AtomicUsize = AtomicUsize::new(0);
        static INITIALIZATIONS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn initialize(_: *const HostV1) -> i32 {
            INITIALIZATIONS.fetch_add(1, Ordering::SeqCst);
            0
        }
        unsafe extern "C" fn shutdown() {
            SHUTDOWNS.fetch_add(1, Ordering::SeqCst);
        }
        let fixture = |active| {
            let (context, host) = new_host("fixture");
            context.reports_active.store(active, Ordering::Release);
            Loaded {
                _module: 0, // In-process fixture callbacks only; no DLL is loaded.
                context,
                host,
                callbacks: Some(PluginV1 {
                    struct_size: size_of::<PluginV1>() as u32,
                    api_version: ABI_VERSION,
                    initialize: Some(initialize),
                    settings_changed: None,
                    shutdown: Some(shutdown),
                }),
                active,
                blocked: false,
                settings: Vec::new(),
                state: "fixture".into(),
                hash: String::new(),
            }
        };
        let root = std::env::temp_dir().join(format!(
            "embercord-invalid-package-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let corrupt = root.join("plugins").join("broken-package");
        fs::create_dir_all(&corrupt).unwrap();
        fs::write(corrupt.join("plugin.json"), b"invalid manifest").unwrap();
        let mut runtime = Runtime {
            root: root.clone(),
            modules: BTreeMap::from([
                ("requested-package".into(), fixture(true)),
                ("disabled-package".into(), fixture(true)),
                ("inactive-package".into(), fixture(false)),
            ]),
            error: None,
        };
        let mut profile = Profile::default();
        profile.plugins.insert(
            "requested-package".into(),
            embercord_core::Preference {
                requested_enabled: true,
                ..Default::default()
            },
        );
        assert!(runtime.sync(&profile).is_err());
        assert!(
            runtime
                .modules
                .values()
                .all(|loaded| !loaded.active
                    && !loaded.context.reports_active.load(Ordering::Acquire))
        );
        assert_eq!(SHUTDOWNS.load(Ordering::SeqCst), 2);
        assert!(
            runtime.modules["requested-package"]
                .state
                .contains("validation failed")
        );
        assert!(
            runtime.modules["disabled-package"]
                .state
                .starts_with("Disabled")
        );
        // A persistent invalid package must neither repeat shutdown nor attempt activation.
        assert!(runtime.sync(&profile).is_err());
        assert_eq!(SHUTDOWNS.load(Ordering::SeqCst), 2);
        assert_eq!(INITIALIZATIONS.load(Ordering::SeqCst), 0);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    #[ignore = "requires EMBERCORD_TEST_PLUGIN_DLL built from examples/native-settings"]
    fn native_example_lifecycle() {
        run_example(false);
    }

    #[test]
    #[ignore = "requires the local native-settings DLL and isolated test profile"]
    fn native_example_report_sender() {
        run_example(true);
    }

    fn run_example(test_reports: bool) {
        let dll = PathBuf::from(
            std::env::var_os("EMBERCORD_TEST_PLUGIN_DLL").expect("build native example first"),
        );
        let parent = std::env::temp_dir().join(format!(
            "embercord-lifecycle-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let source = parent.join("source");
        let root = parent.join("Embercord");
        fs::create_dir_all(&source).unwrap();
        fs::copy(&dll, source.join("plugin.dll")).unwrap();
        let manifest = packages::Manifest {
            id: "example-native-settings".into(),
            name: "Example".into(),
            version: "1".into(),
            api_version: ABI_VERSION,
            architecture: "windows-x86_64".into(),
            sha256: embercord_core::install::sha256(&fs::read(dll).unwrap()),
            license: "GPL-3.0-or-later".into(),
            description: String::new(),
            options: vec![embercord_core::OptionSchema {
                key: "greeting".into(),
                kind: "string".into(),
                description: "Greeting".into(),
                sensitive: false,
                ..Default::default()
            }],
            defaults: BTreeMap::from([("greeting".into(), "first".into())]),
        };
        fs::write(
            source.join("plugin.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        packages::import(&source, &root).unwrap();
        let mut profile = Profile::load(&root.join("profile.json")).unwrap();
        let mut runtime = Runtime {
            root: root.clone(),
            modules: BTreeMap::new(),
            error: None,
        };
        runtime.sync(&profile).unwrap();
        assert!(runtime.modules.is_empty());
        profile
            .plugins
            .get_mut(&manifest.id)
            .unwrap()
            .requested_enabled = true;
        // Settings was open and enabled when Setup replaced the package.
        // Reusing the same DLL also exercises the metadata-only case.
        profile.save(&root.join("profile.json")).unwrap();
        let mut newer = manifest.clone();
        newer.version = "2".into();
        fs::write(
            source.join("plugin.json"),
            serde_json::to_vec(&newer).unwrap(),
        )
        .unwrap();
        let replacement = packages::prepare_import(&source, &root).unwrap();
        assert!(replacement.replacement().is_some());
        replacement.commit().unwrap();
        let (found, saved) = packages::settings_snapshot(&root).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].version, "2");
        let saved = saved.unwrap();
        assert!(!saved.plugins[&manifest.id].requested_enabled);
        assert!(runtime.sync(&profile).is_err());
        assert!(runtime.modules.is_empty());
        runtime.sync_result(&saved, Ok(&found)).unwrap();
        assert!(runtime.modules.is_empty());
        profile.save(&root.join("profile.json")).unwrap();
        runtime.sync(&profile).unwrap();
        assert!(runtime.modules[&manifest.id].active);
        let module = runtime.modules[&manifest.id]._module as *mut c_void;
        let query = unsafe {
            GetProcAddress(module, c"embercord_example_counter".as_ptr().cast()).unwrap()
        };
        let query: unsafe extern "C" fn(u32) -> usize = unsafe { std::mem::transmute(query) };
        assert_eq!(unsafe { query(0) }, 1);
        assert_eq!(unsafe { query(1) }, 1);
        assert_eq!(unsafe { query(4) }, 5);
        if test_reports {
            reports::test_sender(module, &profile);
        }
        profile
            .plugins
            .get_mut(&manifest.id)
            .unwrap()
            .settings
            .insert("greeting".into(), "changed settings".into());
        runtime.sync(&profile).unwrap();
        assert_eq!(unsafe { query(2) }, 1);
        assert_eq!(unsafe { query(4) }, 16);
        runtime.sync(&profile).unwrap();
        assert_eq!(unsafe { query(2) }, 1);
        // Loaded DLL preflight must preserve package/profile when replacement is attempted.
        assert!(packages::import(&source, &root).is_err());
        assert!(packages::validate(&root.join("plugins").join(&manifest.id)).is_ok());
        profile
            .plugins
            .get_mut(&manifest.id)
            .unwrap()
            .requested_enabled = false;
        runtime.sync(&profile).unwrap();
        assert!(!runtime.modules[&manifest.id].active);
        assert_eq!(unsafe { query(0) }, 0);
        assert!(
            !runtime.modules[&manifest.id]
                .context
                .reports_active
                .load(Ordering::Acquire)
        );
        assert_eq!(unsafe { query(3) }, 1);
        runtime.sync(&profile).unwrap();
        assert_eq!(unsafe { query(3) }, 1);
        profile
            .plugins
            .get_mut(&manifest.id)
            .unwrap()
            .requested_enabled = true;
        runtime.sync(&profile).unwrap();
        assert_eq!(unsafe { query(1) }, 2);
        profile
            .plugins
            .get_mut(&manifest.id)
            .unwrap()
            .requested_enabled = false;
        runtime.sync(&profile).unwrap();
        profile
            .plugins
            .get_mut(&manifest.id)
            .unwrap()
            .settings
            .insert("failInitialization".into(), true.into());
        profile
            .plugins
            .get_mut(&manifest.id)
            .unwrap()
            .requested_enabled = true;
        runtime.sync(&profile).unwrap();
        assert!(!runtime.modules[&manifest.id].active);
        assert!(runtime.modules[&manifest.id].blocked);
        assert!(
            !runtime.modules[&manifest.id]
                .context
                .reports_active
                .load(Ordering::Acquire)
        );
        assert_eq!(unsafe { query(1) }, 3);
        runtime.sync(&profile).unwrap();
        assert_eq!(unsafe { query(1) }, 3);
        // Intentional process-lifetime module/context ownership. Test runner exit releases its DLL.
        std::mem::forget(runtime);
    }
}
