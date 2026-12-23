//! Per-user Phoenix shortcut routing. Original bytes stay private; foreign links are untouched.
use embercord_core::{
    install::sha256,
    phoenix_installation::{self, Installation},
    shortcut_journal::{self, Journal, Record},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
    },
    path::{Component, Path, PathBuf, Prefix},
    sync::atomic::{AtomicU64, Ordering},
};
use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree},
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            CoTaskMemFree, CoUninitialize, IPersistFile, STGM_READ,
        },
        UI::Shell::{
            CommandLineToArgvW, FOLDERID_CommonStartMenu, FOLDERID_CommonStartup, FOLDERID_Desktop,
            FOLDERID_LocalAppData, FOLDERID_Programs, FOLDERID_PublicDesktop,
            FOLDERID_RoamingAppData, FOLDERID_SendTo, FOLDERID_StartMenu, FOLDERID_Startup,
            IShellLinkW, KF_FLAG_DEFAULT, SHCNE_UPDATEITEM, SHCNF_PATHW, SHChangeNotify,
            SHGetKnownFolderPath, ShellLink,
        },
    },
    core::{GUID, Interface, PCWSTR},
};

const MAX_LINK: usize = 1024 * 1024;
const MAX_JOURNAL: usize = 8 * 1024 * 1024;
const MAX_LINKS: usize = 4096;
const MAX_MANAGED: usize = 512;
const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;
const GATE: &str = "--temporary-sunbird-gate";

struct Com;
impl Com {
    fn new() -> Result<Self, String> {
        // SAFETY: Setup's own thread creates and drops all Shell interfaces in this apartment.
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }
            .ok()
            .map_err(|_| "Could not initialize shortcut services.")?;
        Ok(Self)
    }
}
impl Drop for Com {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}
#[derive(Default)]
pub struct Summary {
    changed: usize,
    skipped: usize,
    edited: usize,
}
impl Summary {
    pub fn text(&self) -> String {
        format!(
            "Phoenix shortcuts updated/restored: {}. Inaccessible or out-of-scope locations/subtrees skipped: {}. Later shortcut edits preserved: {}.",
            self.changed, self.skipped, self.edited
        )
    }
}
#[derive(Clone, Copy)]
enum Kind {
    Phoenix,
    OfficialBootstrap,
    Embercord,
    Sunbird,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Routing {
    Legacy,
    Official,
}
struct Context {
    routing: Routing,
    installation: Option<Installation>,
    roots: Vec<PathBuf>,
    desktops: Vec<PathBuf>,
    own: PathBuf,
    send_to: PathBuf,
    launcher: PathBuf,
    store: PathBuf,
    targets: Vec<(PathBuf, Kind)>,
    runtimes: Vec<PathBuf>,
    launcher_sha256: Option<String>,
}
struct Link {
    shell: IShellLinkW,
    target: PathBuf,
    arguments: Vec<u16>,
}
struct Change {
    path: PathBuf,
    before: Option<Vec<u8>>,
    after: Option<Vec<u8>>,
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain(Some(0)).collect()
}
fn path_key(path: &Path) -> Vec<u16> {
    shortcut_journal::path_key(path)
}
fn literal_path_key(path: &Path) -> Vec<u16> {
    shortcut_journal::path_key(path)
}
fn local_normalized(path: &Path) -> bool {
    shortcut_journal::local_normalized(path)
}
fn plain(path: &Path) -> Result<(), String> {
    shortcut_journal::plain(path).map_err(|error| error.to_string())
}
fn within(path: &Path, roots: &[PathBuf]) -> bool {
    if !lexically_within(path, roots) || plain(path).is_err() {
        return false;
    }
    let Some(resolved) = canonical_location(path) else {
        return false;
    };
    roots
        .iter()
        .filter(|root| lexically_within(path, std::slice::from_ref(*root)))
        .any(|root| {
            if plain(root).is_err() {
                return false;
            }
            let Some(root) = canonical_location(root) else {
                return false;
            };
            let mut prefix = path_key(&root);
            prefix.push(92);
            path_key(&resolved).starts_with(&prefix)
        })
}
fn lexically_within(path: &Path, roots: &[PathBuf]) -> bool {
    if !local_normalized(path) {
        return false;
    }
    let key = path_key(path);
    roots
        .iter()
        .filter(|root| local_normalized(root))
        .any(|root| {
            let mut prefix = path_key(root);
            prefix.push(92);
            key.starts_with(&prefix)
        })
}
/// Called only after lexical scope and complete ancestor reparse checks have succeeded.
fn canonical_location(path: &Path) -> Option<PathBuf> {
    let mut cursor = path;
    let mut suffix = Vec::new();
    loop {
        match fs::canonicalize(cursor) {
            Ok(mut resolved) => {
                for part in suffix.into_iter().rev() {
                    resolved.push(part);
                }
                return Some(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                suffix.push(cursor.file_name()?.to_os_string());
                cursor = cursor.parent()?;
            }
            Err(_) => return None,
        }
    }
}
fn known_folder(id: &GUID) -> Result<PathBuf, String> {
    // SAFETY: Shell allocates a null-terminated known-folder path, released with CoTaskMemFree.
    let value = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }
        .map_err(|_| "Could not find a Windows shortcut folder.")?;
    let result = PathBuf::from(OsString::from_wide(unsafe { value.as_wide() }));
    unsafe { CoTaskMemFree(Some(value.0.cast())) };
    Ok(result)
}
fn context(root: &Path, launcher_bytes: Option<&[u8]>) -> Result<Context, String> {
    if !local_normalized(root) {
        return Err("Installation root must be a normalized local drive path.".into());
    }
    let local = known_folder(&FOLDERID_LocalAppData)?;
    if !local_normalized(&local) || path_key(root) != path_key(&local.join("Embercord")) {
        return Err("Shortcut routing requires the per-user Embercord installation root.".into());
    }
    plain(root)?;
    let roaming = known_folder(&FOLDERID_RoamingAppData)?;
    let mut roots = Vec::new();
    let mut desktops = Vec::new();
    for id in [
        FOLDERID_Desktop,
        FOLDERID_PublicDesktop,
        FOLDERID_StartMenu,
        FOLDERID_CommonStartMenu,
        FOLDERID_Startup,
        FOLDERID_CommonStartup,
        FOLDERID_SendTo,
    ] {
        if let Ok(folder) = known_folder(&id) {
            if id == FOLDERID_Desktop || id == FOLDERID_PublicDesktop {
                desktops.push(folder.clone());
            }
            roots.push(folder);
        }
    }
    roots.push(roaming.join("Microsoft/Internet Explorer/Quick Launch/User Pinned/TaskBar"));
    let launcher = root.join("Embercord.exe");
    // Installation/repair follows only the selected official runtime. Restoration deliberately
    // needs no current Discord metadata, so old owned backups still work after an update/removal.
    let installation = launcher_bytes
        .map(|_| phoenix_installation::resolve_official(&local.join("Discord")))
        .transpose()
        .map_err(|error| {
            format!("Could not select official Phoenix for shortcut routing: {error}")
        })?;
    let routing = if installation.is_some() {
        Routing::Official
    } else {
        Routing::Legacy
    };
    let mut targets = vec![
        (local.join("DiscordPhoenix/app/Discord.exe"), Kind::Phoenix),
        (launcher.clone(), Kind::Embercord),
        (local.join("Sunbird/sunbird.exe"), Kind::Sunbird),
    ];
    if let Some(selected) = &installation {
        targets.push((selected.runtime_path().to_path_buf(), Kind::Phoenix));
        targets.push((
            selected.install_root().join("Discord.exe"),
            Kind::OfficialBootstrap,
        ));
    }
    Ok(Context {
        routing,
        installation,
        roots,
        desktops,
        own: known_folder(&FOLDERID_Programs)?.join("Embercord.lnk"),
        send_to: known_folder(&FOLDERID_SendTo)?.join(match routing {
            Routing::Official => shortcut_journal::OFFICIAL_SEND_TO_LINK,
            Routing::Legacy => shortcut_journal::LEGACY_SEND_TO_LINK,
        }),
        launcher,
        store: roaming.join("Embercord/shortcut-backups"),
        targets,
        runtimes: vec![
            local.join("Sunbird/phoenix.dll"),
            local.join("Sunbird/phoenix-compat-2208.dll"),
        ],
        launcher_sha256: launcher_bytes.map(sha256),
    })
}
fn recognized_target(ctx: &Context, target: &Path) -> Option<Kind> {
    // Do not resolve or read arbitrary UNC shortcut targets while inspecting local aliases.
    if !matches!(target.components().next(), Some(Component::Prefix(prefix))
        if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
    {
        return None;
    }
    if let Some(kind) = ctx.targets.iter().find_map(|(known, kind)| {
        (literal_path_key(known) == literal_path_key(target)).then_some(*kind)
    }) {
        return Some(kind);
    }
    // Setup may be running its temporary self-copy. Recognize a portable launcher by exact
    // embedded bytes, not its location/name alone; never read reparse/network executable paths.
    if !target
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case("Embercord.exe"))
        || plain(target).is_err()
    {
        return None;
    }
    let expected = ctx.launcher_sha256.as_ref()?;
    read_optional(target, 32 * 1024 * 1024)
        .ok()
        .flatten()
        .filter(|bytes| sha256(bytes) == *expected)
        .map(|_| Kind::Embercord)
}
fn read_optional(path: &Path, limit: usize) -> Result<Option<Vec<u8>>, String> {
    shortcut_journal::read_optional(path, limit).map_err(|error| error.to_string())
}
fn load(path: &Path) -> Result<Link, String> {
    // SAFETY: all interfaces stay on this Setup apartment; Load never resolves/launches a target.
    unsafe {
        let shell: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
            .map_err(|_| "Could not create shortcut services.")?;
        let persist: IPersistFile = shell
            .cast()
            .map_err(|_| "Could not read shortcut services.")?;
        persist
            .Load(PCWSTR(wide(path).as_ptr()), STGM_READ)
            .map_err(|_| "Could not load a shortcut.")?;
        let mut target = vec![0u16; 32768];
        shell
            .GetPath(&mut target, std::ptr::null_mut(), 0)
            .map_err(|_| "Could not read a shortcut target.")?;
        target.truncate(
            target
                .iter()
                .position(|unit| *unit == 0)
                .ok_or("Shortcut target is too long.")?,
        );
        let mut arguments = vec![0u16; 32768];
        shell
            .GetArguments(&mut arguments)
            .map_err(|_| "Could not read shortcut arguments.")?;
        arguments.truncate(
            arguments
                .iter()
                .position(|unit| *unit == 0)
                .ok_or("Shortcut arguments are too long.")?,
        );
        Ok(Link {
            shell,
            target: PathBuf::from(OsString::from_wide(&target)),
            arguments,
        })
    }
}
fn arguments(raw: &[u16]) -> Result<Vec<Vec<u16>>, String> {
    let mut command: Vec<u16> = "\"shortcut.exe\" ".encode_utf16().collect();
    command.extend_from_slice(raw);
    command.push(0);
    let mut count = 0;
    // SAFETY: valid null-terminated command line; LocalFree owns the returned argv block.
    let values = unsafe { CommandLineToArgvW(PCWSTR(command.as_ptr()), &mut count) };
    if values.is_null() {
        return Err("Could not decode shortcut arguments.".into());
    }
    let result = if (1..=256).contains(&count) {
        Some(
            unsafe { std::slice::from_raw_parts(values, count as usize) }
                .iter()
                .skip(1)
                .map(|value| unsafe { value.as_wide() }.to_vec())
                .collect(),
        )
    } else {
        None
    };
    unsafe { LocalFree(Some(HLOCAL(values.cast()))) };
    result.ok_or_else(|| "Shortcut argument count exceeds its limit.".into())
}
fn quote(value: &[u16]) -> Vec<u16> {
    let mut result = vec![34];
    let mut slashes = 0;
    for &unit in value {
        if unit == 92 {
            slashes += 1;
            continue;
        }
        result.extend(std::iter::repeat_n(
            92,
            if unit == 34 { slashes * 2 + 1 } else { slashes },
        ));
        slashes = 0;
        result.push(unit);
    }
    result.extend(std::iter::repeat_n(92, slashes * 2));
    result.push(34);
    result
}
fn is_arg(value: &[u16], text: &str) -> bool {
    value.iter().copied().eq(text.encode_utf16())
}
fn converted(
    kind: Kind,
    raw: &[u16],
    gate: bool,
    ctx: &Context,
) -> Result<Option<Vec<u16>>, String> {
    converted_arguments(kind, raw, arguments(raw)?, gate, ctx)
}
// Argument policy is pure; tests supply decoded UTF16 argv without invoking Shell/COM.
fn converted_arguments(
    kind: Kind,
    raw: &[u16],
    mut args: Vec<Vec<u16>>,
    gate: bool,
    ctx: &Context,
) -> Result<Option<Vec<u16>>, String> {
    // Older Start menu and taskbar links can still carry the stock launch
    // selector after Discord moves the root bootstrap to Phoenix. Consume
    // that exact selector here. It is not a native Discord argument.
    if matches!(kind, Kind::OfficialBootstrap) && !args.is_empty() {
        if ctx.routing == Routing::Official
            && let [flag, executable] = args.as_slice()
            && is_arg(flag, "--processStart")
            && is_arg(executable, "Discord.exe")
        {
            return Ok(Some(Vec::new()));
        }
        return Ok(None);
    }
    let official = ctx.routing == Routing::Official;
    let had_gate = official && args.iter().any(|arg| is_arg(arg, GATE));
    if official {
        args.retain(|arg| !is_arg(arg, GATE));
    }
    let gate = gate && !official;
    if matches!(kind, Kind::Sunbird) {
        if args.first().is_some_and(|arg| is_arg(arg, "--uninstall")) {
            return Ok(None);
        }
        while args
            .first()
            .is_some_and(|arg| is_arg(arg, "--no-runtime") || is_arg(arg, "--gate-only"))
        {
            args.remove(0);
        }
        if let Some(first) = args.first() {
            let path = PathBuf::from(OsString::from_wide(first));
            if path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("dll"))
            {
                if !ctx
                    .runtimes
                    .iter()
                    .any(|runtime| path_key(runtime) == path_key(&path))
                {
                    return Ok(None);
                }
                args.remove(0);
            }
        }
        while args.first().is_some_and(|arg| {
            is_arg(arg, "--no-runtime") || is_arg(arg, "--gate-only") || is_arg(arg, "--")
        }) {
            args.remove(0);
        }
    }
    if matches!(kind, Kind::Embercord) {
        if had_gate {
            return Ok(Some(quoted_arguments(&args)));
        }
        if gate && !args.first().is_some_and(|arg| is_arg(arg, GATE)) {
            let mut result: Vec<u16> = GATE.encode_utf16().collect();
            if !raw.is_empty() {
                result.push(32);
                result.extend_from_slice(raw);
            }
            return Ok(Some(result));
        }
        return Ok(Some(raw.to_vec()));
    }
    let mut result = Vec::new();
    if gate || (!official && matches!(kind, Kind::Sunbird)) {
        result.extend(GATE.encode_utf16());
    }
    for arg in args {
        if !result.is_empty() {
            result.push(32);
        }
        result.extend(quote(&arg));
    }
    Ok(Some(result))
}
fn quoted_arguments(args: &[Vec<u16>]) -> Vec<u16> {
    let mut result = Vec::new();
    for arg in args {
        if !result.is_empty() {
            result.push(32);
        }
        result.extend(quote(arg));
    }
    result
}
fn may_reconcile(record: &Record, current_sha256: &str) -> bool {
    record.managed_sha256 == current_sha256
        || record.original_sha256.as_deref() == Some(current_sha256)
}
// MS-SHLLINK §2.1: only CreationTime, AccessTime, WriteTime and FileSize
// describe the refreshed target in bytes 28..56. All launch properties,
// flags, paths, argument strings, icons and extra data must still match.
fn same_stock_link(original: &[u8], current: &[u8]) -> bool {
    original.len() >= 0x4c
        && original.len() == current.len()
        && original[..4] == 0x4cu32.to_le_bytes()
        && original[4..20] == [1, 20, 2, 0, 0, 0, 0, 0, 192, 0, 0, 0, 0, 0, 0, 70]
        && original[..28] == current[..28]
        && original[56..] == current[56..]
}

fn refreshed_stock_target(ctx: &Context, record: &Record, kind: Kind, current: &[u8]) -> bool {
    if ctx.routing != Routing::Official || !matches!(kind, Kind::OfficialBootstrap) {
        return false;
    }
    let Some(hash) = &record.original_sha256 else {
        return false;
    };
    let path = ctx.store.join(format!("{hash}.lnk"));
    if plain(&path).is_err() {
        return false;
    }
    let Ok(Some(original)) = read_optional(&path, MAX_LINK) else {
        return false;
    };
    sha256(&original) == *hash && same_stock_link(&original, current)
}
// A stock Discord shortcut can retain an obsolete version directory even
// after its target has switched to the stable bootstrap. Match only a direct
// child of this installation. Never resolve a supplied directory or UNC path.
fn version_work_dir(install: &Path, working: &Path) -> bool {
    if !local_normalized(working)
        || !working
            .parent()
            .is_some_and(|parent| path_key(parent) == path_key(install))
    {
        return false;
    }
    let Some(name) = working.file_name().and_then(OsStr::to_str) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    let Some(version) = name
        .strip_prefix("app-")
        .or_else(|| name.strip_prefix("phoenix-"))
    else {
        return false;
    };
    let mut parts = version.split('.');
    (0..3).all(|_| {
        parts
            .next()
            .is_some_and(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    }) && parts.next().is_none()
}

fn working_dir(shell: &IShellLinkW) -> Option<PathBuf> {
    let mut units = vec![0u16; 32768];
    // SAFETY: the initialized buffer remains live for this Shell call.
    unsafe { shell.GetWorkingDirectory(&mut units) }.ok()?;
    let len = units.iter().position(|u| *u == 0)?;
    Some(PathBuf::from(OsString::from_wide(&units[..len])))
}

fn verify_selection(ctx: &Context) -> Result<(), String> {
    if ctx.routing == Routing::Official {
        ctx.installation
            .as_ref()
            .ok_or("Official shortcut routing requires a retained selection")?
            .verify_unchanged()
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}
fn scan(ctx: &Context, summary: &mut Summary) -> Result<Vec<PathBuf>, String> {
    scan_with_entry_limit(ctx, summary, 4096)
}
fn technical_folder(name: &OsStr) -> bool {
    name.to_str().is_some_and(|name| {
        matches!(
            name.to_ascii_lowercase().as_str(),
            ".git"
                | ".hg"
                | ".svn"
                | "target"
                | "dist"
                | "build"
                | "node_modules"
                | ".venv"
                | "venv"
                | ".cache"
                | "__pycache__"
                | "obj"
                | "bin"
        )
    })
}
fn scan_with_entry_limit(
    ctx: &Context,
    summary: &mut Summary,
    entry_limit: usize,
) -> Result<Vec<PathBuf>, String> {
    // Seed every standard root before scheduling descendants. A large unrelated tree cannot
    // prevent the other Desktop/Start Menu/Startup/taskbar root entries from being considered.
    let mut pending = VecDeque::new();
    let mut scheduled = BTreeSet::new();
    for (index, root) in ctx.roots.iter().enumerate() {
        if scheduled.insert(path_key(root)) {
            let desktop = ctx
                .desktops
                .iter()
                .any(|path| path_key(path) == path_key(root))
                .then_some(index);
            pending.push_back((root.clone(), 0usize, desktop));
        }
    }
    let mut found = BTreeMap::new();
    let mut desktop_folders = BTreeMap::<usize, usize>::new();
    let mut standard_folders = 0usize;
    while let Some((folder, depth, desktop)) = pending.pop_front() {
        if plain(&folder).is_err() {
            summary.skipped += 1;
            continue;
        }
        if !folder.exists() {
            continue;
        }
        let entries = match fs::read_dir(&folder) {
            Ok(entries) => entries,
            Err(_) => {
                summary.skipped += 1;
                continue;
            }
        };
        let mut root_links = 0usize;
        for (index, entry) in entries.enumerate() {
            if index >= entry_limit {
                summary.skipped += 1;
                break;
            }
            let Ok(entry) = entry else {
                summary.skipped += 1;
                continue;
            };
            let Ok(kind) = entry.file_type() else {
                summary.skipped += 1;
                continue;
            };
            let path = entry.path();
            let is_link = path
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("lnk"));
            // Ignore ordinary project/build files without statting or counting them globally.
            if !kind.is_dir() && !kind.is_symlink() && !is_link {
                continue;
            }
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                summary.skipped += 1;
                continue;
            };
            if metadata.file_attributes() & 0x400 != 0 {
                summary.skipped += 1;
                continue;
            }
            if metadata.is_dir() {
                if scheduled.contains(&path_key(&path)) {
                    continue;
                }
                let max_depth = if desktop.is_some() { 2 } else { 12 };
                if depth >= max_depth || technical_folder(&entry.file_name()) {
                    summary.skipped += 1;
                    continue;
                }
                let budget = if let Some(root) = desktop {
                    desktop_folders.entry(root).or_default()
                } else {
                    &mut standard_folders
                };
                let limit = if desktop.is_some() { 32 } else { 512 };
                if *budget >= limit {
                    summary.skipped += 1;
                    continue;
                }
                *budget += 1;
                scheduled.insert(path_key(&path));
                pending.push_back((path, depth + 1, desktop));
            } else if is_link {
                let key = path_key(&path);
                if found.contains_key(&key) {
                    continue;
                }
                // Reserve room for each root's direct links before any descendant is processed.
                if (depth == 0 && root_links >= 512) || found.len() >= MAX_LINKS {
                    summary.skipped += 1;
                    continue;
                }
                root_links += 1;
                found.insert(key, path);
            }
        }
    }
    Ok(found.into_values().collect())
}
fn lock(ctx: &Context) -> Result<File, String> {
    plain(&ctx.store)?;
    fs::create_dir_all(&ctx.store).map_err(|_| "Could not create private shortcut backups.")?;
    let path = ctx.store.join(".lock");
    plain(&path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|_| "Could not open the shortcut recovery lock.")?;
    file.try_lock()
        .map_err(|_| "Another Setup is reconciling shortcuts; retry shortly.")?;
    Ok(file)
}
fn journal(ctx: &Context) -> Result<(Journal, Option<Vec<u8>>), String> {
    let path = ctx.store.join("journal.json");
    plain(&path)?;
    let raw = read_optional(&path, MAX_JOURNAL)?;
    let journal = match &raw {
        Some(bytes) => serde_json::from_slice::<Journal>(bytes)
            .map_err(|_| "Shortcut recovery journal is invalid; backups were kept.")?,
        None => Journal {
            schema_version: 1,
            launcher: ctx.launcher.clone(),
            records: Vec::new(),
        },
    };
    let hash_ok =
        |value: &str| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit());
    if journal.schema_version != 1
        || !local_normalized(&journal.launcher)
        || path_key(&journal.launcher) != path_key(&ctx.launcher)
        || journal.records.len() > MAX_MANAGED
        || journal.records.iter().any(|record| {
            !lexically_within(&record.path, &ctx.roots)
                || !record
                    .path
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("lnk"))
                || !hash_ok(&record.managed_sha256)
                || record
                    .original_sha256
                    .as_ref()
                    .is_some_and(|hash| !hash_ok(hash))
                || record.arguments.len() > 32767
                || record.arguments.contains(&0)
        })
    {
        return Err(
            "Shortcut recovery journal has unexpected paths or records; backups were kept.".into(),
        );
    }
    // Every journal-supplied path passes pure local-drive/normalized/known-root validation
    // before it can reach a filesystem query, including canonicalization.
    plain(&journal.launcher)?;
    plain(&ctx.launcher)?;
    let same_launcher = canonical_location(&journal.launcher)
        .zip(canonical_location(&ctx.launcher))
        .is_some_and(|(found, expected)| path_key(&found) == path_key(&expected));
    if !same_launcher
        || journal
            .records
            .iter()
            .any(|record| !within(&record.path, &ctx.roots))
    {
        return Err(
            "Shortcut recovery paths do not resolve inside their approved local roots.".into(),
        );
    }
    let mut paths = std::collections::BTreeSet::new();
    if journal
        .records
        .iter()
        .any(|record| !paths.insert(path_key(&record.path)))
    {
        return Err("Shortcut recovery journal contains duplicate records.".into());
    }
    Ok((journal, raw))
}
fn temp_path(path: &Path) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    path.with_file_name(format!(
        ".embercord-shortcut-{}-{}.lnk",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}
fn staged_link(path: &Path, shell: &IShellLinkW) -> Result<Vec<u8>, String> {
    plain(path)?;
    let temporary = temp_path(path);
    let reservation = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|_| "Shortcut location is not writable.")?;
    drop(reservation);
    let result = (|| {
        // SAFETY: save a loaded link in its original folder, retaining all untouched Shell metadata.
        let persist: IPersistFile = shell.cast().map_err(|_| "Could not stage a shortcut.")?;
        unsafe { persist.Save(PCWSTR(wide(&temporary).as_ptr()), false) }
            .map_err(|_| "Shortcut location is not writable.")?;
        read_optional(&temporary, MAX_LINK)?.ok_or_else(|| "Staged shortcut is missing.".into())
    })();
    let _ = fs::remove_file(temporary);
    result
}
fn replace(change: &Change) -> Result<(), String> {
    shortcut_journal::replace_checked(
        &change.path,
        change.before.as_deref(),
        change.after.as_deref(),
    )
    .map_err(|error| error.to_string())
}
fn transaction(changes: &[Change]) -> Result<(), String> {
    for (index, change) in changes.iter().enumerate() {
        if let Err(error) = replace(change) {
            let mut restored = true;
            for done in changes[..index].iter().rev() {
                restored &= replace(&Change {
                    path: done.path.clone(),
                    before: done.after.clone(),
                    after: done.before.clone(),
                })
                .is_ok();
            }
            return Err(if restored {
                error
            } else {
                "Shortcut reconciliation failed; private recovery backups were retained for unfinished restoration.".into()
            });
        }
    }
    for change in changes.iter().filter(|change| {
        change
            .path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("lnk"))
    }) {
        // SAFETY: notify Shell only after commit; this does not launch, unpin or recreate a pin.
        unsafe {
            SHChangeNotify(
                SHCNE_UPDATEITEM,
                SHCNF_PATHW,
                Some(wide(&change.path).as_ptr().cast()),
                None,
            )
        };
    }
    Ok(())
}
fn save_original(ctx: &Context, bytes: &[u8]) -> Result<String, String> {
    let hash = sha256(bytes);
    let path = ctx.store.join(format!("{hash}.lnk"));
    plain(&path)?;
    match read_optional(&path, MAX_LINK)? {
        Some(saved) if saved == bytes => (),
        Some(_) => return Err("Original shortcut backup differs; it was not overwritten.".into()),
        None => replace(&Change {
            path,
            before: None,
            after: Some(bytes.to_vec()),
        })?,
    }
    Ok(hash)
}
fn reconcile_context(ctx: &Context) -> Result<Summary, String> {
    verify_selection(ctx)?;
    let _lock = lock(ctx)?;
    let (mut journal, previous_journal) = journal(ctx)?;
    let mut summary = Summary::default();
    let mut candidates = Vec::new();
    let mut gate = ctx.routing == Routing::Legacy
        && journal.records.iter().any(|record| {
            arguments(&record.arguments)
                .ok()
                .is_some_and(|args| args.first().is_some_and(|arg| is_arg(arg, GATE)))
        });
    for path in scan(ctx, &mut summary)? {
        if plain(&path).is_err() {
            summary.skipped += 1;
            continue;
        }
        if fs::metadata(&path).map_or(true, |metadata| metadata.len() > MAX_LINK as u64) {
            summary.skipped += 1;
            continue;
        }
        let Ok(link) = load(&path) else {
            continue;
        };
        let Some(kind) = recognized_target(ctx, &link.target) else {
            continue;
        };
        if ctx.routing == Routing::Legacy
            && (matches!(kind, Kind::Sunbird)
                || arguments(&link.arguments)?
                    .first()
                    .is_some_and(|arg| is_arg(arg, GATE)))
        {
            gate = true;
        }
        if candidates.len() >= MAX_MANAGED {
            return Err("Managed shortcut count exceeds its limit; no shortcuts changed.".into());
        }
        candidates.push((path, link, kind));
    }
    let mut own_present = false;
    let mut changes = Vec::new();
    let mut planned_bytes = 0usize;
    for (path, link, kind) in candidates {
        if path_key(&path) == path_key(&ctx.own) {
            own_present = true;
        }
        let before =
            read_optional(&path, MAX_LINK)?.ok_or("A shortcut disappeared during Setup.")?;
        let old = journal
            .records
            .iter()
            .position(|record| path_key(&record.path) == path_key(&path));
        if old.is_none() && journal.records.len() >= MAX_MANAGED {
            return Err("Managed shortcut count exceeds its limit; no shortcuts changed.".into());
        }
        let native_send_to = path_key(&path) == path_key(&ctx.send_to)
            && is_arg(&link.arguments, shortcut_journal::SHARE_FILES_ARGUMENT);
        // Keep the historical worker reset recovery. For the official bootstrap alias,
        // require the recorded original bytes or managed bytes before replacing it again.
        let legacy_send_to_reset =
            native_send_to && ctx.routing == Routing::Legacy && matches!(kind, Kind::Phoenix);
        if !legacy_send_to_reset
            && old.is_some_and(|index| {
                let record = &journal.records[index];
                !may_reconcile(record, &sha256(&before))
                    && !refreshed_stock_target(ctx, record, kind, &before)
            })
        {
            summary.edited += 1;
            continue;
        }
        let args = if native_send_to
            && ctx.routing == Routing::Official
            && matches!(kind, Kind::OfficialBootstrap)
        {
            // The official stable writer targets the root bootstrap from this exact alias.
            // General bootstrap arguments, including distribution overrides, stay foreign.
            Some(link.arguments.clone())
        } else {
            converted(kind, &link.arguments, gate, ctx)?
        };
        let Some(args) = args else {
            summary.skipped += 1;
            continue;
        };
        let fix_work_dir = ctx.routing == Routing::Official
            && args.is_empty()
            && (matches!(kind, Kind::OfficialBootstrap | Kind::Phoenix)
                || (matches!(kind, Kind::Embercord) && old.is_some()))
            && ctx.installation.as_ref().is_some_and(|selected| {
                working_dir(&link.shell)
                    .is_some_and(|wd| version_work_dir(selected.install_root(), &wd))
            });
        if !fix_work_dir
            && path_key(&link.target) == path_key(&ctx.launcher)
            && args == link.arguments
            && old.is_some()
        {
            continue;
        }
        // Public shortcuts are modified only if already writable, with no elevation attempt.
        if OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .is_err()
        {
            summary.skipped += 1;
            continue;
        }
        unsafe {
            link.shell
                .SetPath(PCWSTR(wide(&ctx.launcher).as_ptr()))
                .map_err(|_| "Could not update a shortcut target.")?;
            link.shell
                .SetArguments(PCWSTR(
                    args.iter()
                        .copied()
                        .chain(Some(0))
                        .collect::<Vec<_>>()
                        .as_ptr(),
                ))
                .map_err(|_| "Could not update shortcut arguments.")?;
            if fix_work_dir {
                let directory = ctx.launcher.parent().ok_or("Missing launcher folder.")?;
                link.shell
                    .SetWorkingDirectory(PCWSTR(wide(directory).as_ptr()))
                    .map_err(|_| "Could not update the shortcut working directory.")?;
            }
        }
        let after = match staged_link(&path, &link.shell) {
            Ok(bytes) => bytes,
            Err(_) => {
                summary.skipped += 1;
                continue;
            }
        };
        planned_bytes += before.len() + after.len();
        if planned_bytes > MAX_BATCH_BYTES {
            return Err(
                "Shortcut transaction exceeds its size limit; no shortcuts changed.".into(),
            );
        }
        let original = match old {
            Some(index) => journal.records[index].original_sha256.clone(),
            None => Some(save_original(ctx, &before)?),
        };
        let record = Record {
            path: path.clone(),
            original_sha256: original,
            managed_sha256: sha256(&after),
            arguments: args,
            remove_on_uninstall: path_key(&path) == path_key(&ctx.own),
        };
        if let Some(index) = old {
            journal.records[index] = record;
        } else {
            journal.records.push(record);
        }
        changes.push(Change {
            path,
            before: Some(before),
            after: Some(after),
        });
    }
    if !own_present && !ctx.own.exists() {
        let own_record = journal
            .records
            .iter()
            .position(|record| path_key(&record.path) == path_key(&ctx.own));
        if own_record.is_none() && journal.records.len() >= MAX_MANAGED {
            return Err("Managed shortcut count exceeds its limit; no shortcuts changed.".into());
        }
        if let Some(parent) = ctx.own.parent() {
            plain(parent)?;
            fs::create_dir_all(parent)
                .map_err(|_| "Could not create the Start Menu shortcut folder.")?;
        }
        let shell: IShellLinkW =
            unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }
                .map_err(|_| "Could not create the Embercord shortcut.")?;
        let args: Vec<_> = if gate {
            GATE.encode_utf16().collect()
        } else {
            Vec::new()
        };
        unsafe {
            shell
                .SetPath(PCWSTR(wide(&ctx.launcher).as_ptr()))
                .map_err(|_| "Could not set the Embercord shortcut target.")?;
            shell
                .SetArguments(PCWSTR(
                    args.iter()
                        .copied()
                        .chain(Some(0))
                        .collect::<Vec<_>>()
                        .as_ptr(),
                ))
                .map_err(|_| "Could not set Embercord shortcut arguments.")?;
            shell
                .SetWorkingDirectory(PCWSTR(
                    wide(ctx.launcher.parent().ok_or("Invalid launcher path.")?).as_ptr(),
                ))
                .map_err(|_| "Could not set the Embercord shortcut directory.")?;
            shell
                .SetDescription(PCWSTR(wide("Embercord for Discord Phoenix").as_ptr()))
                .map_err(|_| "Could not set the Embercord shortcut description.")?;
        }
        match staged_link(&ctx.own, &shell) {
            Ok(after) => {
                planned_bytes += after.len();
                if planned_bytes > MAX_BATCH_BYTES {
                    return Err(
                        "Shortcut transaction exceeds its size limit; no shortcuts changed.".into(),
                    );
                }
                let record = Record {
                    path: ctx.own.clone(),
                    original_sha256: own_record
                        .and_then(|index| journal.records[index].original_sha256.clone()),
                    managed_sha256: sha256(&after),
                    arguments: args,
                    remove_on_uninstall: true,
                };
                if let Some(index) = own_record {
                    journal.records[index] = record;
                } else {
                    journal.records.push(record);
                }
                changes.push(Change {
                    path: ctx.own.clone(),
                    before: None,
                    after: Some(after),
                });
            }
            Err(_) => summary.skipped += 1,
        }
    }
    if journal.records.len() > MAX_MANAGED {
        return Err("Managed shortcut count exceeds its limit; no shortcuts changed.".into());
    }
    let encoded = serde_json::to_vec_pretty(&journal)
        .map_err(|_| "Could not encode private shortcut recovery data.")?;
    if encoded.len() > MAX_JOURNAL {
        return Err("Shortcut recovery journal exceeds its size limit.".into());
    }
    summary.changed = changes.len();
    changes.insert(
        0,
        Change {
            path: ctx.store.join("journal.json"),
            before: previous_journal,
            after: Some(encoded),
        },
    );
    verify_selection(ctx)?;
    transaction(&changes)?;
    Ok(summary)
}
fn restore_context(ctx: &Context) -> Result<Summary, String> {
    let _lock = lock(ctx)?;
    let (journal, previous_journal) = journal(ctx)?;
    let mut summary = Summary::default();
    let mut changes = Vec::new();
    let mut remaining = Vec::new();
    for record in journal.records {
        if plain(&record.path).is_err() {
            summary.skipped += 1;
            remaining.push(record);
            continue;
        }
        let Some(before) = read_optional(&record.path, MAX_LINK)? else {
            continue;
        };
        if sha256(&before) != record.managed_sha256 {
            summary.edited += 1;
            continue;
        }
        let link = load(&record.path)?;
        if path_key(&link.target) != path_key(&ctx.launcher) || link.arguments != record.arguments {
            summary.edited += 1;
            continue;
        }
        if OpenOptions::new()
            .read(true)
            .write(true)
            .open(&record.path)
            .is_err()
        {
            summary.skipped += 1;
            remaining.push(record);
            continue;
        }
        let after = if record.remove_on_uninstall {
            None
        } else if let Some(hash) = &record.original_sha256 {
            let backup = ctx.store.join(format!("{hash}.lnk"));
            plain(&backup)?;
            let bytes = read_optional(&backup, MAX_LINK)?
                .ok_or("Original shortcut backup is missing; recovery data was kept.")?;
            if sha256(&bytes) != *hash {
                return Err(
                    "Original shortcut backup failed verification; recovery data was kept.".into(),
                );
            }
            Some(bytes)
        } else {
            None
        };
        changes.push(Change {
            path: record.path,
            before: Some(before),
            after,
        });
    }
    summary.changed = changes.len();
    let next = Journal {
        schema_version: 1,
        launcher: ctx.launcher.clone(),
        records: remaining,
    };
    // Remove recovery records only after their aliases are restored. A process interruption
    // before this final write leaves enough journal information to finish on the next uninstall.
    changes.push(Change {
        path: ctx.store.join("journal.json"),
        before: previous_journal,
        after: Some(
            serde_json::to_vec_pretty(&next)
                .map_err(|_| "Could not encode shortcut restoration data.")?,
        ),
    });
    transaction(&changes)?;
    Ok(summary)
}
pub fn reconcile(root: &Path, launcher_bytes: &[u8]) -> Result<Summary, String> {
    let _com = Com::new()?;
    reconcile_context(&context(root, Some(launcher_bytes))?)
}
pub fn restore(root: &Path) -> Result<Summary, String> {
    let _com = Com::new()?;
    restore_context(&context(root, None)?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn policy_context(routing: Routing) -> Context {
        let local = PathBuf::from(r"C:\PublicShortcutFixture");
        let launcher = local.join("Embercord/Embercord.exe");
        Context {
            routing,
            installation: None,
            roots: vec![local.join("Desktop")],
            desktops: Vec::new(),
            own: local.join("Programs/Embercord.lnk"),
            send_to: local.join("SendTo/Discord Phoenix.lnk"),
            launcher: launcher.clone(),
            store: local.join("Roaming/Embercord/shortcut-backups"),
            targets: vec![
                (
                    local.join("Discord/phoenix-2.0.101321/Discord.exe"),
                    Kind::Phoenix,
                ),
                (local.join("Discord/Discord.exe"), Kind::OfficialBootstrap),
                (launcher, Kind::Embercord),
            ],
            runtimes: Vec::new(),
            launcher_sha256: None,
        }
    }
    fn decoded(values: &[&str]) -> Vec<Vec<u16>> {
        values
            .iter()
            .map(|value| value.encode_utf16().collect())
            .collect()
    }

    #[test]
    fn official_alias_policy_strips_only_gate_and_keeps_electron_routes_foreign() {
        // Pure argv/path policy: no CommandLineToArgvW, COM, known folders or filesystem calls.
        let ctx = policy_context(Routing::Official);
        let raw: Vec<u16> = format!(
            "{GATE} --share-files \"C:\\a b\\file.txt\" {GATE} --temporary-sunbird-gate=keep \"\""
        )
        .encode_utf16()
        .collect();
        let args = converted_arguments(
            Kind::Embercord,
            &raw,
            decoded(&[
                GATE,
                "--share-files",
                r"C:\a b\file.txt",
                GATE,
                "--temporary-sunbird-gate=keep",
                "",
            ]),
            true,
            &ctx,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            args,
            "\"--share-files\" \"C:\\a b\\file.txt\" \"--temporary-sunbird-gate=keep\" \"\""
                .encode_utf16()
                .collect::<Vec<_>>()
        );
        let unchanged: Vec<u16> = "  --share-files  \"quoted value\" "
            .encode_utf16()
            .collect();
        assert_eq!(
            converted_arguments(
                Kind::Embercord,
                &unchanged,
                decoded(&["--share-files", "quoted value"]),
                true,
                &ctx
            )
            .unwrap(),
            Some(unchanged)
        );
        assert_eq!(
            converted_arguments(
                Kind::Sunbird,
                &[],
                decoded(&["--no-runtime", "--share-files"]),
                true,
                &ctx
            )
            .unwrap(),
            Some("\"--share-files\"".encode_utf16().collect())
        );
        assert!(
            converted_arguments(Kind::Sunbird, &[], decoded(&["--uninstall"]), true, &ctx)
                .unwrap()
                .is_none()
        );
        assert!(
            converted_arguments(
                Kind::OfficialBootstrap,
                &[],
                decoded(&["--distribution=app"]),
                true,
                &ctx
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            converted_arguments(Kind::OfficialBootstrap, &[], Vec::new(), true, &ctx).unwrap(),
            Some(Vec::new())
        );
        assert!(matches!(
            recognized_target(
                &ctx,
                Path::new(r"C:\PublicShortcutFixture\Discord\phoenix-2.0.101321\Discord.exe")
            ),
            Some(Kind::Phoenix)
        ));
        assert!(
            recognized_target(
                &ctx,
                Path::new(r"C:\PublicShortcutFixture\Discord\app-1.0.9273\Discord.exe")
            )
            .is_none()
        );
        assert!(
            recognized_target(
                &ctx,
                Path::new(r"C:\PublicShortcutFixture\Discord\Update.exe")
            )
            .is_none()
        );
        assert!(verify_selection(&ctx).is_err()); // A synthetic mode alone cannot authorize writes.
    }

    #[test]
    fn stock_bootstrap_selector_is_exact_and_never_forwarded_to_phoenix() {
        let official = policy_context(Routing::Official);
        for raw in [
            r#"--processStart "Discord.exe""#,
            "--processStart Discord.exe",
        ] {
            let raw = raw.encode_utf16().collect::<Vec<_>>();
            assert_eq!(
                converted(Kind::OfficialBootstrap, &raw, false, &official).unwrap(),
                Some(vec![])
            );
            assert_eq!(
                converted(
                    Kind::OfficialBootstrap,
                    &raw,
                    false,
                    &policy_context(Routing::Legacy)
                )
                .unwrap(),
                None
            );
        }
        for raw in [
            "--processStart",
            "--processStart DiscordPTB.exe",
            r"--processStart .\Discord.exe",
            "--processStart Discord.exe --distribution app",
            "--distribution app",
            "--share-files",
            "--processStart Discord.exe --foo",
        ] {
            assert_eq!(
                converted(
                    Kind::OfficialBootstrap,
                    &raw.encode_utf16().collect::<Vec<_>>(),
                    false,
                    &official
                )
                .unwrap(),
                None,
                "{raw}"
            );
        }
    }

    #[test]
    fn legacy_journal_policy_preserves_backups_and_later_edits() {
        let ctx = policy_context(Routing::Legacy);
        let raw: Vec<u16> = "--share-files".encode_utf16().collect();
        assert_eq!(
            converted_arguments(
                Kind::Sunbird,
                &raw,
                decoded(&["--share-files"]),
                false,
                &ctx
            )
            .unwrap(),
            Some(format!("{GATE} \"--share-files\"").encode_utf16().collect())
        );
        let record = Record {
            path: PathBuf::from(r"C:\PublicShortcutFixture\Desktop\Phoenix.lnk"),
            original_sha256: Some(sha256(b"original shortcut bytes")),
            managed_sha256: sha256(b"owned shortcut bytes"),
            arguments: GATE.encode_utf16().collect(),
            remove_on_uninstall: false,
        };
        assert!(may_reconcile(&record, &sha256(b"owned shortcut bytes")));
        assert!(may_reconcile(&record, &sha256(b"original shortcut bytes")));
        assert!(!may_reconcile(&record, &sha256(b"later user edit")));
        let journal = Journal {
            schema_version: 1,
            launcher: ctx.launcher,
            records: vec![record],
        };
        let bytes = serde_json::to_vec(&journal).unwrap();
        let restored: Journal = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            restored.records[0].original_sha256,
            Some(sha256(b"original shortcut bytes"))
        );
        assert_eq!(
            restored.records[0].arguments,
            GATE.encode_utf16().collect::<Vec<_>>()
        );
    }

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            // Parallel tests can see the same Windows clock tick.
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "embercord-shortcuts-{}-{nonce}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::write(
                root.join("OWNED_FIXTURE"),
                b"synthetic shortcut fixture only",
            )
            .unwrap();
            println!("Owned shortcut fixture: {}", root.display());
            Self(root)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let resolved = fs::canonicalize(&self.0).unwrap();
            assert_eq!(
                resolved.parent(),
                Some(fs::canonicalize(std::env::temp_dir()).unwrap().as_path())
            );
            assert!(
                resolved
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("embercord-shortcuts-")
            );
            assert_eq!(
                fs::symlink_metadata(&self.0).unwrap().file_attributes() & 0x400,
                0
            );
            assert_eq!(
                fs::read(resolved.join("OWNED_FIXTURE")).unwrap(),
                b"synthetic shortcut fixture only"
            );
            fs::remove_dir_all(resolved).unwrap();
            println!("Owned shortcut fixture cleanup verified under OS temporary directory.");
        }
    }
    fn make(path: &Path, target: &Path, args: &str) {
        make_at(path, target, args, target.parent().unwrap())
    }
    fn make_at(path: &Path, target: &Path, args: &str, directory: &Path) {
        unsafe {
            let link: IShellLinkW =
                CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).unwrap();
            link.SetPath(PCWSTR(wide(target).as_ptr())).unwrap();
            link.SetArguments(PCWSTR(wide(args).as_ptr())).unwrap();
            link.SetWorkingDirectory(PCWSTR(wide(directory).as_ptr()))
                .unwrap();
            link.SetDescription(PCWSTR(wide("Synthetic original description").as_ptr()))
                .unwrap();
            link.SetIconLocation(PCWSTR(wide(target).as_ptr()), 3)
                .unwrap();
            link.SetHotkey(0x0241).unwrap();
            let persist: IPersistFile = link.cast().unwrap();
            persist.Save(PCWSTR(wide(path).as_ptr()), true).unwrap();
        }
    }

    // Test only. The caller owns a new retained Setup fixture. No Windows
    // known folders are supplied, and no link is opened by this test.
    pub(crate) fn check_retained_launch_link(root: &Path, installation: Installation) {
        let _com = Com::new().unwrap();
        // TestRoot owns a canonical path for cleanup. Shell links need the
        // same DOS drive spelling used by Setup's actual LocalAppData root.
        let canonical = root.canonicalize().unwrap();
        let units: Vec<_> = canonical.as_os_str().encode_wide().collect();
        let root = PathBuf::from(OsString::from_wide(
            units.strip_prefix(&[92, 92, 63, 92]).unwrap_or(&units),
        ));
        assert!(local_normalized(&root));
        assert_eq!(root.canonicalize().unwrap(), canonical);
        let fixture = root.parent().unwrap();
        assert_eq!(
            fs::read(fixture.join("OWNED_FIXTURE")).unwrap(),
            b"official Setup public-artifact fixture"
        );
        let links = fixture.join("TestLinks");
        fs::create_dir(&links).unwrap();
        let launcher = root.join("Embercord.exe");
        let bootstrap = installation.install_root().join("Discord.exe");
        let discord = links.join("Discord.lnk");
        make(&discord, &bootstrap, "--processStart Discord.exe");
        let original = fs::read(&discord).unwrap();
        let ctx = Context {
            routing: Routing::Official,
            installation: Some(installation),
            roots: vec![links.clone()],
            desktops: vec![],
            own: links.join("Embercord.lnk"),
            send_to: links.join("unused.lnk"),
            launcher: launcher.clone(),
            store: fixture.join("TestBackups"),
            targets: vec![
                (bootstrap, Kind::OfficialBootstrap),
                (launcher.clone(), Kind::Embercord),
            ],
            runtimes: vec![],
            launcher_sha256: Some(sha256(crate::LAUNCHER)),
        };
        assert_eq!(reconcile_context(&ctx).unwrap().changed, 2);
        fs::write(&discord, original).unwrap();
        assert_eq!(reconcile_context(&ctx).unwrap().changed, 1);
        let repaired = load(&discord).unwrap();
        assert_eq!(path_key(&repaired.target), path_key(&launcher));
        assert!(repaired.arguments.is_empty());
        assert_eq!(reconcile_context(&ctx).unwrap().changed, 0);
    }

    #[test]
    fn only_direct_discord_version_working_directories_follow_the_launcher() {
        let install = Path::new(r"C:\Apps\Discord");
        for dir in ["app-1.0.9273", "phoenix-2.0.101989", "APP-1.2.3"] {
            assert!(version_work_dir(install, &install.join(dir)));
        }
        for dir in [
            "app-1.2",
            "app-1..3",
            "app-1.2.3.",
            "app-1.2.3a",
            "foo/app-1.2.3",
            "app-1.2.3/drafts",
            "custom",
            "app-1.2.3.4",
            "",
        ] {
            assert!(!version_work_dir(install, &install.join(dir)));
        }
        assert!(!version_work_dir(
            install,
            Path::new(r"C:\Apps\Other\app-1.2.3")
        ));
        assert!(!version_work_dir(
            install,
            Path::new(r"\\server\Discord\app-1.2.3")
        ));
    }

    #[test]
    fn stock_launchers_survive_version_switch_and_repair_without_desktop_clutter() {
        let _com = Com::new().unwrap();
        let fixture = Fixture::new();
        let root = &fixture.0;
        let discord = root.join("Discord");
        let bootstrap = discord.join("Discord.exe");
        let launcher = root.join("Embercord/Embercord.exe");
        let desktop = root.join("Desktop");
        let programs = root.join("Programs");
        let taskbar = root.join("TaskBar");
        let originals = root.join("OriginalLinks");
        for dir in [
            &desktop,
            &programs,
            &taskbar,
            &originals,
            &discord.join("install-state"),
            launcher.parent().unwrap(),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(&launcher, b"inert launcher").unwrap();
        fs::write(&bootstrap, b"inert bootstrap").unwrap();
        fs::write(
            discord.join("launcher_settings.toml"),
            b"distribution = \"phoenix\"\n",
        )
        .unwrap();
        let select = |version: &str| {
            let file = discord.join(format!("phoenix-{version}/Discord.exe"));
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, b"inert test client").unwrap();
            fs::write(
                discord.join("install-state/phoenix.toml"),
                format!("next = \"{version}\"\n"),
            )
            .unwrap();
            let installation = phoenix_installation::resolve_official(&discord).unwrap();
            assert_eq!(installation.runtime_path(), file);
            installation
        };
        let pin = taskbar.join("Discord.lnk");
        let start = programs.join("Discord.lnk");
        let other = programs.join("Other.lnk");
        let removed = discord.join("app-1.0.9273");
        let original_pin = originals.join("Discord.lnk");
        make_at(
            &original_pin,
            &bootstrap,
            "--processStart Discord.exe",
            &removed,
        );
        fs::copy(&original_pin, &pin).unwrap();
        let custom = root.join("Custom");
        fs::create_dir(&custom).unwrap();
        make_at(
            &start,
            &bootstrap,
            r#"--processStart "Discord.exe""#,
            &custom,
        );
        make(&other, &bootstrap, "--distribution app");
        let original = fs::read(&pin).unwrap();
        let foreign = fs::read(&other).unwrap();
        let old_installation = select("2.0.101321");
        let old_client = old_installation.runtime_path().to_owned();
        let mut ctx = Context {
            routing: Routing::Official,
            installation: Some(old_installation),
            roots: vec![desktop.clone(), programs.clone(), taskbar],
            desktops: vec![desktop.clone()],
            own: programs.join("Embercord.lnk"),
            send_to: root.join("SendTo/Discord.lnk"),
            launcher: launcher.clone(),
            store: root.join("Roaming/Embercord/shortcut-backups"),
            targets: vec![
                (bootstrap, Kind::OfficialBootstrap),
                (launcher.clone(), Kind::Embercord),
            ],
            runtimes: vec![],
            launcher_sha256: Some(sha256(b"inert launcher")),
        };
        assert_eq!(reconcile_context(&ctx).unwrap().changed, 3);
        assert!(!removed.exists());
        assert_eq!(
            working_dir(&load(&pin).unwrap().shell).as_deref(),
            launcher.parent()
        );
        assert_eq!(
            working_dir(&load(&start).unwrap().shell).as_deref(),
            Some(custom.as_path())
        );
        for path in [&pin, &start] {
            let link = load(path).unwrap();
            assert_eq!(path_key(&link.target), path_key(&launcher));
            assert!(link.arguments.is_empty());
        }
        drop(ctx.installation.take());
        ctx.installation = Some(select("2.0.101989"));
        fs::remove_file(&old_client).unwrap();
        let removed_version = old_client.parent().unwrap();
        fs::remove_dir(removed_version).unwrap();
        assert!(!removed_version.exists());
        assert_eq!(reconcile_context(&ctx).unwrap().changed, 0);
        // Simulate an updater restoring the original pin and a separate user edit.
        fs::write(&pin, &original).unwrap();
        make(&start, &launcher, "--user-edited");
        let edited = fs::read(&start).unwrap();
        let repaired = reconcile_context(&ctx).unwrap();
        assert_eq!((repaired.changed, repaired.edited), (1, 1));
        assert_eq!(path_key(&load(&pin).unwrap().target), path_key(&launcher));
        assert!(load(&pin).unwrap().arguments.is_empty());
        assert_eq!(reconcile_context(&ctx).unwrap().changed, 0);
        assert_eq!(fs::read_dir(&desktop).unwrap().count(), 0);
        assert_eq!(fs::read(&other).unwrap(), foreign);
        // A replaced target can have new timestamps and file size without
        // touching the shortcut's behavior. Treat any other change as an edit.
        let mut refreshed = original.clone();
        refreshed[44] ^= 1;
        refreshed[52] ^= 1;
        assert!(same_stock_link(&original, &refreshed));
        for i in [0, 20, 27, 56, 60, 64, original.len() - 1] {
            let mut changed = refreshed.clone();
            changed[i] ^= 1;
            assert!(!same_stock_link(&original, &changed));
        }
        fs::write(&pin, &refreshed).unwrap();
        let repaired = reconcile_context(&ctx).unwrap();
        assert_eq!((repaired.changed, repaired.edited), (1, 1));
        assert_eq!(path_key(&load(&pin).unwrap().target), path_key(&launcher));
        assert_eq!(
            working_dir(&load(&pin).unwrap().shell).as_deref(),
            launcher.parent()
        );
        restore_context(&ctx).unwrap();
        assert_eq!(fs::read(pin).unwrap(), original);
        assert_eq!(fs::read(original_pin).unwrap(), original);
        assert_eq!(fs::read(start).unwrap(), edited);
        assert_eq!(fs::read(other).unwrap(), foreign);
        assert!(!ctx.own.exists());
    }

    #[test]
    fn official_alias_migration_removes_the_legacy_gate_and_restores_original_links() {
        let _com = Com::new().unwrap();
        let fixture = Fixture::new();
        let root = &fixture.0;
        let desktop = root.join("Desktop");
        let programs = root.join("Programs");
        let startup = root.join("Startup");
        let taskbar = root.join("TaskBar");
        let send_to_folder = root.join("SendTo");
        let discord = root.join("Discord");
        let bootstrap = discord.join("Discord.exe");
        let official = discord.join("phoenix-2.0.101321/Discord.exe");
        let ordinary = discord.join("app-1.0.9273/Discord.exe");
        let legacy = root.join("DiscordPhoenix/app/Discord.exe");
        let launcher = root.join("Embercord/Embercord.exe");
        for folder in [&desktop, &programs, &startup, &taskbar, &send_to_folder] {
            fs::create_dir(folder).unwrap();
        }
        let inert_executable = b"synthetic executable bytes; never executed";
        for path in [&bootstrap, &official, &ordinary, &legacy, &launcher] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, inert_executable).unwrap();
        }
        fs::create_dir(discord.join("install-state")).unwrap();
        fs::write(
            discord.join("launcher_settings.toml"),
            b"distribution = \"phoenix\"\n",
        )
        .unwrap();
        fs::write(
            discord.join("install-state/phoenix.toml"),
            b"next = \"2.0.101321\"\n",
        )
        .unwrap();

        let send_to = send_to_folder.join(shortcut_journal::LEGACY_SEND_TO_LINK);
        let official_send_to = send_to_folder.join(shortcut_journal::OFFICIAL_SEND_TO_LINK);
        let startup_link = startup.join("Phoenix.lnk");
        let user_pin = taskbar.join("Phoenix.lnk");
        let bootstrap_link = desktop.join("Discord.lnk");
        let native_link = programs.join("Phoenix.lnk");
        let ordinary_link = desktop.join("Regular Discord.lnk");
        let override_link = desktop.join("Explicit Discord Distribution.lnk");
        let bootstrap_file_link = startup.join("Unmanaged File Argument.lnk");
        make(&send_to, &legacy, "--share-files");
        make(&official_send_to, &bootstrap, "--share-files");
        make(&startup_link, &legacy, GATE);
        make(&user_pin, &legacy, "");
        make(&bootstrap_link, &bootstrap, "");
        make(
            &native_link,
            &official,
            "--share-files \"quoted fixture path\"",
        );
        make(&ordinary_link, &ordinary, "");
        make(&override_link, &bootstrap, "--distribution app");
        make(&bootstrap_file_link, &bootstrap, "--share-files");
        let original_links = [
            &send_to,
            &official_send_to,
            &startup_link,
            &bootstrap_link,
            &native_link,
        ]
        .map(|path| (path, fs::read(path).unwrap()));
        let foreign_links = [&ordinary_link, &override_link, &bootstrap_file_link]
            .map(|path| (path, fs::read(path).unwrap()));

        let mut ctx = Context {
            routing: Routing::Legacy,
            installation: None,
            own: programs.join("Embercord.lnk"),
            send_to: send_to.clone(),
            desktops: vec![desktop.clone()],
            roots: vec![desktop, programs, startup, taskbar, send_to_folder],
            launcher: launcher.clone(),
            store: root.join("Roaming/Embercord/shortcut-backups"),
            targets: vec![(legacy, Kind::Phoenix), (launcher, Kind::Embercord)],
            runtimes: Vec::new(),
            launcher_sha256: Some(sha256(inert_executable)),
        };
        reconcile_context(&ctx).unwrap();
        assert_eq!(
            arguments(&load(&send_to).unwrap().arguments).unwrap(),
            decoded(&[GATE, "--share-files"])
        );
        make(&user_pin, &ctx.launcher, "--user-edited-after-repair");
        let user_pin_bytes = fs::read(&user_pin).unwrap();

        let selection = phoenix_installation::resolve_official(&discord).unwrap();
        assert_eq!(selection.runtime_path(), official);
        ctx.routing = Routing::Official;
        ctx.installation = Some(selection);
        ctx.send_to = official_send_to.clone();
        ctx.targets.extend([
            (official, Kind::Phoenix),
            (bootstrap, Kind::OfficialBootstrap),
        ]);
        assert_eq!(reconcile_context(&ctx).unwrap().edited, 1);
        for (path, expected_args) in [
            (&send_to, &["--share-files"][..]),
            (&official_send_to, &["--share-files"][..]),
            (&startup_link, &[][..]),
            (&bootstrap_link, &[][..]),
            (&native_link, &["--share-files", "quoted fixture path"][..]),
            (&ctx.own, &[][..]),
        ] {
            let link = load(path).unwrap();
            assert_eq!(path_key(&link.target), path_key(&ctx.launcher));
            assert_eq!(arguments(&link.arguments).unwrap(), decoded(expected_args));
        }
        for (path, original) in &foreign_links {
            assert_eq!(fs::read(path).unwrap(), *original);
        }
        let managed_journal = fs::read(ctx.store.join("journal.json")).unwrap();
        let official_send_to_paths = shortcut_journal::SendToPaths {
            journal: ctx.store.join("journal.json"),
            link: official_send_to.clone(),
            launcher: ctx.launcher.clone(),
        };
        let managed_send_to = fs::read(&official_send_to).unwrap();
        let guard = shortcut_journal::SendToGuard::capture(&official_send_to_paths)
            .unwrap()
            .unwrap();
        make(
            &official_send_to,
            &discord.join("Discord.exe"),
            "--share-files",
        );
        assert_eq!(
            guard.restore_after_native_write().unwrap(),
            shortcut_journal::SendToOutcome::RestoredManaged,
        );
        assert_eq!(fs::read(&official_send_to).unwrap(), managed_send_to);
        assert_eq!(reconcile_context(&ctx).unwrap().changed, 0);
        assert_eq!(
            fs::read(ctx.store.join("journal.json")).unwrap(),
            managed_journal
        );

        assert_eq!(restore_context(&ctx).unwrap().edited, 1);
        for (path, original) in original_links.into_iter().chain(foreign_links) {
            assert_eq!(fs::read(path).unwrap(), original);
        }
        assert_eq!(fs::read(&user_pin).unwrap(), user_pin_bytes);
        assert!(!ctx.own.exists());
    }

    #[test]
    fn temporary_alias_install_repair_preserves_edits_and_restores_original_bytes() {
        let _com = Com::new().unwrap();
        let fixture = Fixture::new();
        let root = &fixture.0;
        let roots: Vec<_> = ["Desktop", "Startup", "TaskBar", "Programs", "SendTo"]
            .map(|folder| root.join(folder))
            .into();
        for folder in &roots {
            fs::create_dir(folder).unwrap();
        }
        let phoenix = root.join("DiscordPhoenix/app/Discord.exe");
        let ordinary = root.join("Discord/app/Discord.exe");
        let launcher = root.join("Installed/Embercord/Embercord.exe");
        let portable = root.join("Portable/Embercord.exe");
        let sunbird = root.join("Sunbird/sunbird.exe");
        for path in [&phoenix, &ordinary, &launcher, &portable, &sunbird] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"synthetic executable bytes; never executed").unwrap();
        }
        let ctx = Context {
            routing: Routing::Legacy,
            installation: None,
            own: roots[3].join("Embercord.lnk"),
            send_to: roots[4].join("Discord Phoenix.lnk"),
            desktops: vec![roots[0].clone()],
            roots,
            launcher: launcher.clone(),
            store: root.join("Roaming/Embercord/shortcut-backups"),
            targets: vec![
                (phoenix.clone(), Kind::Phoenix),
                (launcher, Kind::Embercord),
                (sunbird.clone(), Kind::Sunbird),
            ],
            runtimes: vec![root.join("Sunbird/phoenix-compat-2208.dll")],
            launcher_sha256: Some(sha256(b"synthetic executable bytes; never executed")),
        };
        let direct = ctx.roots[0].join("Phoenix.lnk");
        let startup = ctx.roots[1].join("PhoenixGate.lnk");
        let pin = ctx.roots[2].join("PhoenixPinned.lnk");
        let foreign = ctx.roots[3].join("RegularDiscord.lnk");
        let send_to = ctx.roots[4].join("Discord Phoenix.lnk");
        make(&direct, &phoenix, "--share-files \"quoted value\"");
        make(&startup, &sunbird, "--no-runtime --share-files");
        make(&pin, &portable, GATE);
        make(&foreign, &ordinary, "--ordinary-client-argument");
        make(&send_to, &phoenix, "--share-files");
        // A tiny injected directory budget represents the actual oversized unrelated tree.
        // Other standard roots and direct Desktop aliases must still be discovered.
        let unrelated = ctx.roots[0].join("UnrelatedProject");
        fs::create_dir(&unrelated).unwrap();
        for index in 0..9 {
            fs::write(
                unrelated.join(format!("source-{index}.txt")),
                b"synthetic unrelated file",
            )
            .unwrap();
        }
        let mut discovery = Summary::default();
        let bounded = scan_with_entry_limit(&ctx, &mut discovery, 8).unwrap();
        for expected in [&direct, &startup, &pin, &foreign, &send_to] {
            assert!(
                bounded
                    .iter()
                    .any(|path| path_key(path) == path_key(expected))
            );
        }
        assert!(discovery.skipped > 0);
        let original = fs::read(&direct).unwrap();
        let original_startup = fs::read(&startup).unwrap();
        let original_send_to = fs::read(&send_to).unwrap();
        let foreign_bytes = fs::read(&foreign).unwrap();

        assert_eq!(reconcile_context(&ctx).unwrap().changed, 5);
        {
            let changed = load(&send_to).unwrap();
            assert_eq!(path_key(&changed.target), path_key(&ctx.launcher));
            let args = arguments(&changed.arguments).unwrap();
            assert_eq!(args.len(), 2);
            assert!(is_arg(&args[0], GATE));
            assert!(is_arg(&args[1], "--share-files"));
        }
        {
            let changed = load(&direct).unwrap();
            assert_eq!(path_key(&changed.target), path_key(&ctx.launcher));
            let args = arguments(&changed.arguments).unwrap();
            assert!(is_arg(&args[0], GATE));
            assert!(is_arg(&args[1], "--share-files"));
            assert!(is_arg(&args[2], "quoted value"));
            unsafe {
                let mut description = [0u16; 128];
                changed.shell.GetDescription(&mut description).unwrap();
                let end = description.iter().position(|unit| *unit == 0).unwrap();
                assert!(
                    description[..end]
                        .iter()
                        .copied()
                        .eq("Synthetic original description".encode_utf16())
                );
                assert_eq!(changed.shell.GetHotkey().unwrap(), 0x0241);
                let mut icon = [0u16; 1024];
                let mut index = 0;
                changed
                    .shell
                    .GetIconLocation(&mut icon, &mut index)
                    .unwrap();
                let end = icon.iter().position(|unit| *unit == 0).unwrap();
                assert_eq!(
                    path_key(&PathBuf::from(OsString::from_wide(&icon[..end]))),
                    path_key(&phoenix)
                );
                assert_eq!(index, 3);
            }
        }
        let routed = fs::read(&direct).unwrap();
        assert_eq!(reconcile_context(&ctx).unwrap().changed, 0);
        assert_eq!(fs::read(&direct).unwrap(), routed);
        let original_backup = journal(&ctx)
            .unwrap()
            .0
            .records
            .into_iter()
            .find(|record| path_key(&record.path) == path_key(&send_to))
            .unwrap()
            .original_sha256;
        make(&send_to, &phoenix, "--share-files");
        assert_eq!(reconcile_context(&ctx).unwrap().changed, 1);
        assert_eq!(
            arguments(&load(&send_to).unwrap().arguments).unwrap(),
            vec![
                GATE.encode_utf16().collect::<Vec<_>>(),
                "--share-files".encode_utf16().collect::<Vec<_>>()
            ]
        );
        assert_eq!(
            journal(&ctx)
                .unwrap()
                .0
                .records
                .into_iter()
                .find(|record| path_key(&record.path) == path_key(&send_to))
                .unwrap()
                .original_sha256,
            original_backup
        );
        assert_eq!(reconcile_context(&ctx).unwrap().changed, 0);
        let send_to_paths = shortcut_journal::SendToPaths {
            journal: ctx.store.join("journal.json"),
            link: send_to.clone(),
            launcher: ctx.launcher.clone(),
        };
        let managed_send_to = fs::read(&send_to).unwrap();
        let journal_before_worker = fs::read(&send_to_paths.journal).unwrap();
        let guard = shortcut_journal::SendToGuard::capture(&send_to_paths)
            .unwrap()
            .unwrap();
        make(&send_to, &phoenix, "--share-files"); // The proven native worker's default rewrite.
        assert_eq!(
            guard.restore_after_native_write().unwrap(),
            shortcut_journal::SendToOutcome::RestoredManaged
        );
        assert_eq!(fs::read(&send_to).unwrap(), managed_send_to);
        {
            let edited = load(&send_to).unwrap();
            unsafe {
                edited
                    .shell
                    .SetDescription(PCWSTR(wide("User's later SendTo edit").as_ptr()))
                    .unwrap();
                let persist: IPersistFile = edited.shell.cast().unwrap();
                persist.Save(PCWSTR(wide(&send_to).as_ptr()), true).unwrap();
            }
        }
        let user_send_to = fs::read(&send_to).unwrap();
        let guard = shortcut_journal::SendToGuard::capture(&send_to_paths)
            .unwrap()
            .unwrap();
        make(&send_to, &phoenix, "--share-files");
        assert_eq!(
            guard.restore_after_native_write().unwrap(),
            shortcut_journal::SendToOutcome::PreservedUserEdit
        );
        assert_eq!(fs::read(&send_to).unwrap(), user_send_to);
        fs::remove_file(&send_to).unwrap();
        let guard = shortcut_journal::SendToGuard::capture(&send_to_paths)
            .unwrap()
            .unwrap();
        make(&send_to, &phoenix, "--share-files");
        assert_eq!(
            guard.restore_after_native_write().unwrap(),
            shortcut_journal::SendToOutcome::PreservedDeletion
        );
        assert!(!send_to.exists());
        assert_eq!(
            fs::read(&send_to_paths.journal).unwrap(),
            journal_before_worker
        );
        // Explicit fixture user recreation resumes the original repair/uninstall sequence.
        fs::write(&send_to, managed_send_to).unwrap();
        {
            let user_edited = load(&pin).unwrap();
            unsafe {
                user_edited
                    .shell
                    .SetDescription(PCWSTR(wide("User's later pin edit").as_ptr()))
                    .unwrap();
                let persist: IPersistFile = user_edited.shell.cast().unwrap();
                persist.Save(PCWSTR(wide(&pin).as_ptr()), true).unwrap();
            }
        }
        let edited = fs::read(&pin).unwrap();
        let repaired = reconcile_context(&ctx).unwrap();
        assert_eq!(repaired.changed, 0);
        assert_eq!(repaired.edited, 1);
        // Real Setup removes program files before restoring aliases; no target binary is needed.
        fs::remove_file(&ctx.launcher).unwrap();
        let restored = restore_context(&ctx).unwrap();
        assert_eq!(restored.changed, 4);
        assert_eq!(restored.edited, 1);
        assert_eq!(fs::read(&direct).unwrap(), original);
        assert_eq!(fs::read(&startup).unwrap(), original_startup);
        assert_eq!(fs::read(&send_to).unwrap(), original_send_to);
        assert_eq!(fs::read(&pin).unwrap(), edited);
        assert_eq!(fs::read(&foreign).unwrap(), foreign_bytes);
        assert!(!ctx.own.exists());
    }
}
