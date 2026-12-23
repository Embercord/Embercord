//! Native no-option text-command integration. Install only during suspended pre-entry startup.
//! Typed options, async execution and public responses remain unavailable. Local errors use the
//! separately validated native bot service; visible error parity still needs client verification.
use serde::{Deserialize, Serialize};
use crate::{
    command_locators,
    commands::{self, CommandIdentity},
    config, local_bot,
    reference_scan::ReferenceScan,
    ui_queue,
};
use phoenix_hook::{image::Image, pattern::Pattern, x86};
use std::{
    ffi::c_void,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

const IDENTITY: CommandIdentity<'static> = CommandIdentity {
    name: "link-inspector",
    id: "embercord:LinkInspector:link-inspector",
};
// One built-in plus at most 127 startup registrations. Callback filtering uses stack storage.
const MAX_COMMANDS: usize = 128;
/// Owned opening state copied before native command cleanup.
pub(crate) struct ExecuteContext {
    /// Independent global selection; never inferred from the submitting composer/channel.
    pub selection: Result<Selection, String>,
    /// Standard ChannelMessage identity only; other native composer modes remain None.
    pub channel_id: Option<u64>,
    /// Exact opening text before native command cleanup; no command stripping is applied.
    pub current_text: String,
}
pub(crate) enum Selection {
    Legacy(Option<u64>),
    Official(crate::workspace_route::OfficialSelection),
}
/// A separately validated, synchronous SelectedChannelStore projection. Neither a submitting
/// composer nor its channel may substitute for this global selection capability.
pub(crate) type SelectedChannel =
    unsafe fn(*mut c_void, *mut c_void) -> Result<Option<u64>, String>;
static SELECTED_CHANNEL: OnceLock<SelectedChannel> = OnceLock::new();
pub(crate) fn publish_selected_channel(provider: SelectedChannel) -> Result<(), String> {
    SELECTED_CHANNEL
        .set(provider)
        .map_err(|_| "Native selected-channel provider already published".into())
}
pub(crate) fn selected_channel_available() -> bool {
    SELECTED_CHANNEL.get().is_some()
}
unsafe fn selected_channel(
    window: usize,
    context: *const c_void,
    command: CommandIdentity<'_>,
) -> Result<Selection, String> {
    let official = state().found.official().is_some();
    if official && command.id != crate::draft_runtime::IDENTITY.id {
        return Err("This local command does not use a selected channel".into());
    }
    let bytes = x86::read_memory(context as usize, size_of::<usize>())
        .ok_or("Native command Context is unavailable")?;
    let app = usize::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| "Native command Context layout changed")?,
    );
    if app == 0 || window == 0 {
        return Err("Native command Window/App is unavailable".into());
    }
    let window = window as *mut c_void;
    let app = app as *mut c_void;
    // SAFETY: the live native composer callback lends Window/App. The independent provider
    // verifies current Workspace ownership and returns owned selection scalars only.
    if official {
        return unsafe { crate::workspace_route::official_selection(window, app) }
            .map(Selection::Official);
    }
    let provider = SELECTED_CHANNEL
        .get()
        .ok_or("Native selected-channel provider is unavailable")?;
    unsafe { provider(window, app) }.map(Selection::Legacy)
}
#[derive(Clone, Copy)]
/// Startup-only, option-free local command. Availability must represent real service capability;
/// execution queues owned work and must not retain borrowed native composer/App pointers.
pub(crate) struct Registration {
    pub plugin: &'static str,
    pub identity: CommandIdentity<'static>,
    pub description: &'static str,
    pub available: fn() -> bool,
    pub execute: fn(ExecuteContext) -> Result<(), String>,
}
const LINK_INSPECTOR: Registration = Registration {
    plugin: "LinkInspector",
    identity: IDENTITY,
    description: "Inspect a URL or customize link checks.",
    available: || true,
    execute: open_panel,
};
static REGISTRATIONS: Mutex<Option<Vec<Registration>>> = Mutex::new(Some(Vec::new()));
/// Register once before command attachment. Registration is sealed even if attachment later fails;
/// native descriptors and their namespaced kind identities remain fixed for the process lifetime.
pub(crate) fn register(command: Registration) -> Result<(), String> {
    if !config::plugin_in_scope(command.plugin) {
        return Err(format!(
            "{} is unavailable under the plugin scope policy",
            command.plugin
        ));
    }
    let mut registrations = REGISTRATIONS
        .lock()
        .map_err(|_| "command registry lock failed")?;
    let registrations = registrations
        .as_mut()
        .ok_or("native command registry is sealed")?;
    if command.plugin.is_empty()
        || registrations.len() >= MAX_COMMANDS - 1
        || std::iter::once(&LINK_INSPECTOR)
            .chain(registrations.iter())
            .any(|other| {
                other.identity.id == command.identity.id
                    || other
                        .identity
                        .name
                        .eq_ignore_ascii_case(command.identity.name)
            })
    {
        return Err("invalid or duplicate native command registration".into());
    }
    registrations.push(command);
    Ok(())
}

#[path = "command_official_locators.rs"]
pub(crate) mod official_locators;
enum Source {
    Legacy(command_locators::CommandSurfaces),
    Official(official_locators::Metadata),
}
#[derive(Clone, Copy)]
struct ComposerCore {
    entry: usize,
    selection_mode_offset: usize,
    selection_count_offset: usize,
    selection_confirm_offset: usize,
    entity_offset: usize,
    text_pointer_offset: usize,
    text_length_offset: usize,
    entity_read: usize,
    pending_edits: usize,
    pending_notify: usize,
    context_notify: usize,
    clear: usize,
    clone_string: usize,
}
impl Source {
    fn composer(&self) -> ComposerCore {
        macro_rules! copy {
            ($c:expr) => {{
                let c = $c;
                ComposerCore {
                    entry: c.entry,
                    selection_mode_offset: c.selection_mode_offset,
                    selection_count_offset: c.selection_count_offset,
                    selection_confirm_offset: c.selection_confirm_offset,
                    entity_offset: c.entity_offset,
                    text_pointer_offset: c.text_pointer_offset,
                    text_length_offset: c.text_length_offset,
                    entity_read: c.entity_read,
                    pending_edits: c.pending_edits,
                    pending_notify: c.pending_notify,
                    context_notify: c.context_notify,
                    clear: c.clear,
                    clone_string: c.clone_string,
                }
            }};
        }
        match self {
            Self::Legacy(s) => copy!(&s.composer),
            Self::Official(s) => copy!(&s.composer),
        }
    }
    fn descriptor_builder(&self) -> &command_locators::DescriptorBuilder {
        match self {
            Self::Legacy(s) => &s.descriptor_builder,
            Self::Official(s) => &s.descriptor_builder,
        }
    }
    fn builtin_name_query(&self) -> &command_locators::BuiltinNameQuery {
        match self {
            Self::Legacy(s) => &s.builtin_name_query,
            Self::Official(s) => &s.builtin_name_query,
        }
    }
    fn builtin_id_lookup(&self) -> &command_locators::BuiltinIdLookup {
        match self {
            Self::Legacy(s) => &s.builtin_id_lookup,
            Self::Official(s) => &s.builtin_id_lookup,
        }
    }
    fn enumeration_layout(&self) -> command_locators::EnumerationLayout {
        match self {
            Self::Legacy(s) => s.enumeration_layout,
            Self::Official(s) => s.enumeration_layout,
        }
    }
    fn builtin_table(&self) -> usize {
        match self {
            Self::Legacy(s) => s.builtin_table,
            Self::Official(s) => s.builtin_table,
        }
    }
    fn builtin_table_end(&self) -> usize {
        match self {
            Self::Legacy(s) => s.builtin_table_end,
            Self::Official(s) => s.builtin_table_end,
        }
    }
    fn append(&self) -> usize {
        match self {
            Self::Legacy(s) => s.append,
            Self::Official(s) => s.append,
        }
    }
    fn collect(&self) -> usize {
        match self {
            Self::Legacy(s) => s.collect,
            Self::Official(s) => s.collect,
        }
    }
    fn official(&self) -> Option<&official_locators::Metadata> {
        match self {
            Self::Official(s) => Some(s),
            _ => None,
        }
    }
    fn prefixes(&self) -> [&'static str; 5] {
        match self {
            Self::Legacy(_) => [
                "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 48 07 00 00",
                "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC A8 06 00 00",
                "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 68 05 00 00",
                "41 57 41 56 56 57 53 48 83 EC 40 4D 89 CE",
                "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC C8 04 00 00",
            ],
            Self::Official(s)
                if s.enumeration_layout == command_locators::EnumerationLayout::Words10 =>
            {
                official_locators::COMPACT_PREFIXES
            }
            Self::Official(_) => [
                "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC B8 02 00 00",
                "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 98 06 00 00",
                "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC D8 07 00 00",
                "41 57 41 56 56 57 53 48 83 EC 40 4D 89 CE",
                "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC C8 04 00 00",
            ],
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OfficialPrepared {
    found: official_locators::Metadata,
}
impl OfficialPrepared {
    pub(crate) fn metadata(&self) -> &official_locators::Metadata {
        &self.found
    }

    pub(crate) fn composer(&self) -> &official_locators::Composer {
        &self.found.composer
    }
}
pub(crate) fn prepare_official(scan: &ReferenceScan<'_, '_>) -> Result<OfficialPrepared, String> {
    let found = official_locators::locate_scanned(scan)?;
    let compact = found.enumeration_layout == command_locators::EnumerationLayout::Words10;
    if found.composer.eligibility.is_some() != compact
        || found.composer.pending_notify_getter.is_some() != compact
    {
        return Err("command submission checks and record version disagree".into());
    }
    let query = &found.builtin_name_query;
    let layout = commands::CommandObjectLayout {
        record: commands::CommandRecord::from_query(
            commands::QueryTailLayout {
                size: query.size,
                pointer_offset: query.tail_pointer_offset,
                length_offset: query.tail_length_offset,
            },
            query.extra_string_offset,
        )?,
        id_offset: found.descriptor_builder.id_offset,
        name_offset: found.descriptor_builder.name_offset,
    };
    layout.validate()?;
    validate_command_abi(found.enumeration_layout, layout.record)?;
    Ok(OfficialPrepared { found })
}
#[cfg(all(test, windows, target_arch = "x86_64"))]
#[test]
#[ignore = "explicit signed EMBERCORD_OFFLINE_PHOENIX image"]
fn official_command_ui_prepares_without_publication() {
    let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
    let scan = ReferenceScan::new(file.image());
    let prepared = prepare_official(&scan).expect("official command UI");
    let layout = phoenix_sigs::desktop::gpui(file.image()).unwrap();
    let gpui = phoenix_sigs::desktop::gpui_layouts(file.image(), &layout).unwrap();
    let cmd = prepared.composer();
    let clear = official_locators::composer_clear_target(&scan, cmd).expect("matching typed clear");
    let insertion = crate::composer_insertion_locators::locate(
        &scan,
        crate::composer_insertion_locators::Seed {
            clear,
            entity_read: cmd.entity_read,
            text_pointer: cmd.text_pointer_offset,
            text_length: cmd.text_length_offset,
        },
    );
    let pane = crate::workspace_route::OfficialPrimaryPane::prepare(&scan);
    let owner = (insertion.err(), pane.err());
    let controls = crate::composer_ui::official::prepare(&scan, prepared.composer());
    let tooltip = crate::composer_ui::prepare_official_tooltip_scanned(&scan, &layout, &gpui);
    let toolbar = (controls.err(), tooltip.err());
    assert_eq!(owner, (None, None), "editor insertion and primary pane");
    assert_eq!(toolbar, (None, None), "toolbar row and tooltip");
    assert!(!ready());
    assert!(STATE.get().is_none());
}
/// Same suspended pre-entry contract as attach; no caller is added by this implementation.
pub(crate) unsafe fn attach_official(
    image: &Image<'static>,
    prepared: OfficialPrepared,
) -> Result<(), String> {
    unsafe {
        attach_source(
            image,
            Source::Official(prepared.found),
            Err("Official local bot responses are not prepared".into()),
        )
    }
}

struct State {
    command_layout: commands::CommandObjectLayout,
    found: Source,
    table: commands::DescriptorTable,
    registrations: Vec<Registration>,
}
static STATE: OnceLock<State> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);
static ERROR: Mutex<Option<String>> = Mutex::new(None);
static BOT_INSTALL_ERROR: Mutex<Option<String>> = Mutex::new(None);
static COMPOSER: AtomicUsize = AtomicUsize::new(0);
static COLLECT: AtomicUsize = AtomicUsize::new(0);
static BUILD: AtomicUsize = AtomicUsize::new(0);
static NAME: AtomicUsize = AtomicUsize::new(0);
static LOOKUP: AtomicUsize = AtomicUsize::new(0);
static FORMAT: AtomicUsize = AtomicUsize::new(0);
// Development-only attach opt-in. This guards the proved ComposerSubmit entry's native
// fallbacks; local command execution/clear still use the normal path.
struct DevelopmentNoSendGuard {
    enabled: AtomicBool,
    suppressed: AtomicUsize,
}
impl DevelopmentNoSendGuard {
    const fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            suppressed: AtomicUsize::new(0),
        }
    }
    #[cfg(any(feature = "native-development-hooks", test))]
    fn latch(&self, official: bool, requested: bool) {
        self.enabled.store(official && requested, Ordering::Release);
    }
    fn forward(&self, original: impl FnOnce()) {
        if self.enabled.load(Ordering::Acquire) {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
        } else {
            original();
        }
    }
    fn status(&self) -> (bool, usize) {
        (
            self.enabled.load(Ordering::Acquire),
            self.suppressed.load(Ordering::Relaxed),
        )
    }
}
static NO_SEND_GUARD: DevelopmentNoSendGuard = DevelopmentNoSendGuard::new();
/// Coarse private diagnostic: no message text or identifiers are captured.
pub(crate) fn no_send_guard_status() -> (bool, usize) {
    NO_SEND_GUARD.status()
}
// Only development/test builds carry this launch-scoped fixture. Default builds neither read its
// environment override nor contain its synthetic reason; normal command syntax stays unchanged.
#[cfg(any(feature = "native-development-hooks", test))]
static TEST_FAILURE: AtomicBool = AtomicBool::new(false);
#[cfg(any(feature = "native-development-hooks", test))]
const TEST_FAILURE_REASON: &str = concat!(
    "Synthetic native local command failure. Public URL fixtures only:\n",
    "https://example.com/?utm_source=smoke&keep=1#frag\n",
    "https://example.com/?utm_source=smoke&keep=1#frag\n",
    "http://127.0.0.1/file.exe?ref=test"
);
pub fn test_failure_active() -> bool {
    #[cfg(any(feature = "native-development-hooks", test))]
    {
        TEST_FAILURE.load(Ordering::Acquire)
    }
    #[cfg(not(any(feature = "native-development-hooks", test)))]
    {
        false
    }
}
#[cfg(any(feature = "native-development-hooks", test))]
fn panel_action(
    test_failure: bool,
    actual: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    if test_failure {
        Err(TEST_FAILURE_REASON.into())
    } else {
        actual()
    }
}
fn open_panel(_: ExecuteContext) -> Result<(), String> {
    #[cfg(any(feature = "native-development-hooks", test))]
    {
        panel_action(test_failure_active(), ui_queue::open_link_inspector)
    }
    #[cfg(not(any(feature = "native-development-hooks", test)))]
    {
        ui_queue::open_link_inspector()
    }
}

pub fn ready() -> bool {
    READY.load(Ordering::Acquire)
}
pub fn last_error() -> Option<String> {
    ERROR.lock().ok().and_then(|error| error.clone())
}
pub fn local_errors_ready() -> bool {
    local_bot::ready()
}
pub fn local_error_install_failure() -> Option<String> {
    BOT_INSTALL_ERROR
        .lock()
        .ok()
        .and_then(|error| error.clone())
}
/// Shared local capability report for both suspended startup profiles.
pub(crate) fn write_status(result: &Result<(), String>) {
    let Ok(dir) = embercord_core::data_directory() else {
        return;
    };
    let status = match result {
        Ok(()) => "native local command installed; live parity pending".to_owned(),
        Err(error) => format!("native local command unavailable: {error}"),
    };
    let _ = std::fs::write(dir.join("native-command-status.txt"), status);
    let (guard_enabled, suppressed) = no_send_guard_status();
    let capabilities = serde_json::json!({
        "command_ready": ready(),
        "local_errors_ready": local_errors_ready(),
        "local_error_install_failure": local_error_install_failure(),
        "test_failure_active": test_failure_active(),
        "no_send_guard_enabled": guard_enabled,
        "no_send_suppressed_at_startup": suppressed,
    });
    if let Ok(bytes) = serde_json::to_vec_pretty(&capabilities) {
        let _ = std::fs::write(dir.join("native-command-capabilities.json"), bytes);
    }
}
fn failure(error: String) {
    if let Ok(mut stored) = ERROR.lock() {
        *stored = Some(error);
    }
}
fn enabled_commands() -> [bool; MAX_COMMANDS] {
    let effective = config::effective_enable_snapshot();
    let mut enabled = [false; MAX_COMMANDS];
    for (flag, command) in enabled.iter_mut().zip(&state().registrations) {
        *flag = (state().found.official().is_none() || official_local_command(command.identity.id))
            && ready()
            && effective.enabled(command.plugin)
            && std::panic::catch_unwind(command.available).unwrap_or(false);
    }
    enabled
}
fn official_local_command(id: &str) -> bool {
    id == IDENTITY.id
        || id == crate::notification_rules_command::IDENTITY.id
        || id == crate::draft_runtime::IDENTITY.id
}
fn selected_command(input: &str, composer: bool, by_id: bool) -> Option<Registration> {
    let enabled = enabled_commands();
    select_enabled(input, &enabled, composer, by_id)
}
fn select_enabled(
    input: &str,
    enabled: &[bool],
    composer: bool,
    by_id: bool,
) -> Option<Registration> {
    state()
        .registrations
        .iter()
        .zip(enabled.iter().copied())
        .filter_map(|(command, enabled)| {
            let matched = if by_id {
                enabled && input == command.identity.id
            } else if composer {
                commands::composer_plan_for(input, enabled, command.identity.name).is_some()
            } else {
                !input.trim_start().starts_with('/')
                    && commands::plan_for(input, enabled, command.identity.name).is_some()
            };
            matched.then_some(*command)
        })
        .max_by_key(|command| command.identity.name.len())
}
fn query_command(input: *const u8, length: usize, by_id: bool) -> Option<Registration> {
    if input.is_null() || length > if by_id { 256 } else { 65536 } {
        return None;
    }
    let bytes = x86::read_memory(input as usize, length)?;
    let input = std::str::from_utf8(&bytes).ok()?;
    selected_command(input, false, by_id)
}
fn state() -> &'static State {
    STATE
        .get()
        .expect("native command startup state is initialized before host resumes")
}
fn original(slot: &AtomicUsize) -> usize {
    let value = slot.load(Ordering::Acquire);
    assert_ne!(
        value, 0,
        "native command entry ran before suspended startup completed"
    );
    value
}
/// Read-only complete hook preflight, also callable against an owned mapped executable offline.
pub fn preflight(image: &Image<'_>) -> Result<command_locators::CommandSurfaces, String> {
    let scan = ReferenceScan::new(image);
    preflight_scanned(&scan)
}
fn preflight_scanned(
    image: &ReferenceScan<'_, '_>,
) -> Result<command_locators::CommandSurfaces, String> {
    let found = command_locators::locate_scanned(image)?;
    for (address, prefix, length) in [
        (
            found.composer.entry,
            "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 48 07 00 00",
            19,
        ),
        (
            found.descriptor_builder.entry,
            "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC A8 06 00 00",
            19,
        ),
        (
            found.builtin_name_query.entry,
            "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 68 05 00 00",
            19,
        ),
        (
            found.builtin_id_lookup.entry,
            "41 57 41 56 56 57 53 48 83 EC 40 4D 89 CE",
            14,
        ),
        (
            found.collect,
            "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC C8 04 00 00",
            19,
        ),
    ] {
        let bytes = image
            .read(address, length)
            .ok_or("native command hook prologue unreadable")?;
        if Pattern::new(prefix).find_in(bytes).first() != Some(&0)
            || !x86::relocatable(bytes, address)
        {
            return Err("native command hook prologue is not relocatable".into());
        }
    }
    let at = found.descriptor_builder.id_format_call;
    if image
        .read(at, 5)
        .and_then(|bytes| x86::call_target(image, bytes, at))
        .is_none_or(|(length, target)| {
            length != 5 || target != found.descriptor_builder.id_format_constructor
        })
    {
        return Err("native command ID-format call changed".into());
    }
    Ok(found)
}

/// Owned locator results only; no scan, host callback publication or descriptor backing storage.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    found: command_locators::CommandSurfaces,
    bot: Result<crate::local_bot_locators::BotSurfaces, String>,
}
impl Prepared {
    /// Reuse immutable command discovery for the shared composer service's own ABI validation.
    pub(crate) fn composer(&self) -> &command_locators::ComposerSubmit {
        &self.found.composer
    }
}

/// Read-only complete command and optional local-bot discovery using the caller's shared scan.
pub fn prepare(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    let found = preflight_scanned(scan)?;
    let bot = crate::local_bot_locators::locate_scanned(scan, &found);
    Ok(Prepared { found, bot })
}

/// Standalone installer. Shared startup should prepare every module with one scan, drop it, and
/// then call attach. Publication happens only after every consumption/identity hook succeeds.
/// # Safety
/// The launcher must still hold the main thread in its pre-entry loader APC, before any application
/// thread can execute command code. This must never be called to patch a running client. The
/// Embercord DLL and prepared backing data must remain loaded for the full process lifetime.
pub unsafe fn install(image: &Image<'static>) -> Result<(), String> {
    if STATE.get().is_some() {
        return Err("native command startup install was already attempted".into());
    }
    let prepared = {
        let scan = ReferenceScan::new(image);
        prepare(&scan)?
    }; // Scan/index allocation is dropped HERE, before the first hook_call/hook_entry below.
    // SAFETY: forwarded unchanged from this installer's suspended pre-entry caller.
    unsafe { attach(image, prepared) }
}

/// Attach the prepared native command and local-bot hooks without running any locator or scan.
/// Descriptor storage is allocated here and remains pinned in STATE before host publication.
/// # Safety
/// The scan used for preparation must be dropped before this call. Its image must be this same,
/// still-mapped host; the launcher must hold application execution before entry throughout prepare
/// and attachment. The Embercord DLL and published descriptor backing data remain process-pinned.
pub unsafe fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let Prepared { found, bot } = prepared;
    unsafe { attach_source(image, Source::Legacy(found), bot) }
}
unsafe fn attach_source(
    image: &Image<'static>,
    found: Source,
    bot: Result<crate::local_bot_locators::BotSurfaces, String>,
) -> Result<(), String> {
    if STATE.get().is_some() {
        return Err("native command startup install was already attempted".into());
    }
    // Populate the cached bundled dependency view during startup, never on first callback.
    let _ = config::effective_enable_snapshot();

    #[cfg(any(feature = "native-development-hooks", test))]
    {
        TEST_FAILURE.store(
            std::env::var_os("EMBERCORD_NATIVE_COMMAND_TEST_FAILURE")
                .is_some_and(|value| value == "1"),
            Ordering::Release,
        );
        NO_SEND_GUARD.latch(
            found.official().is_some(),
            std::env::var_os("EMBERCORD_COMMAND_NO_SEND").is_some_and(|value| value == "1"),
        );
    }
    let bot_install = match bot {
        Ok(bot) => unsafe { local_bot::install(image, bot) },
        Err(error) => Err(error),
    };
    if let Err(error) = bot_install
        && let Ok(mut stored) = BOT_INSTALL_ERROR.lock()
    {
        *stored = Some(error);
    }
    let count = (found.builtin_table_end() - found.builtin_table()) / 0x58;
    let bytes = image
        .read(found.builtin_table(), count * 0x58)
        .ok_or("native command table unreadable")?;
    let query = found.builtin_name_query();
    let command_layout = commands::CommandObjectLayout {
        record: commands::CommandRecord::from_query(
            commands::QueryTailLayout {
                size: query.size,
                pointer_offset: query.tail_pointer_offset,
                length_offset: query.tail_length_offset,
            },
            query.extra_string_offset,
        )?,
        id_offset: found.descriptor_builder().id_offset,
        name_offset: found.descriptor_builder().name_offset,
    };
    command_layout.validate()?;
    validate_command_abi(found.enumeration_layout(), command_layout.record)?;
    let original_records: Vec<_> = bytes
        .chunks_exact(0x58)
        .map(|bytes| commands::NativeDescriptor {
            bytes: bytes.try_into().unwrap(),
        })
        .collect();
    let registrations = {
        let extra = REGISTRATIONS
            .lock()
            .map_err(|_| "command registry lock failed")?
            .take()
            .ok_or("native command registry is sealed")?;
        std::iter::once(LINK_INSPECTOR)
            .chain(extra)
            .collect::<Vec<_>>()
    };
    let definitions: Vec<_> = registrations
        .iter()
        .map(|command| commands::NativeDefinition {
            identity: command.identity,
            description: command.description,
        })
        .collect();
    let table =
        unsafe { commands::DescriptorTable::prepare_commands(&original_records, &definitions) }?;
    STATE
        .set(State {
            command_layout,
            found,
            table,
            registrations,
        })
        .map_err(|_| "native command startup state already set")?;
    let state = state();
    let hook =
        |address, prefix: &'static str, length, detour, slot: &AtomicUsize| -> Result<(), String> {
            // SAFETY: all candidates were validated, prefixes cover whole relocatable instructions,
            // and the startup caller guarantees no host thread can enter until all originals are set.
            let trampoline =
                unsafe { image.hook_entry(address, Pattern::new(prefix), length, detour) }
                    .map_err(|error| error.to_string())?;
            slot.store(trampoline, Ordering::Release);
            Ok(())
        };
    let prefixes = state.found.prefixes();
    hook(
        state.found.composer().entry,
        prefixes[0],
        19,
        composer as *const () as usize,
        &COMPOSER,
    )?;
    hook(
        state.found.descriptor_builder().entry,
        prefixes[1],
        19,
        match state.command_layout.record {
            commands::CommandRecord::Original => build as *const () as usize,
            commands::CommandRecord::Compact => build_compact as *const () as usize,
        },
        &BUILD,
    )?;
    let formatter = unsafe {
        image.hook_call(
            state.found.descriptor_builder().id_format_call,
            &[],
            format_id as *const () as usize,
        )
    }
    .map_err(|error| error.to_string())?;
    FORMAT.store(formatter, Ordering::Release);
    hook(
        state.found.builtin_name_query().entry,
        prefixes[2],
        19,
        match state.command_layout.record {
            commands::CommandRecord::Original => name_query as *const () as usize,
            commands::CommandRecord::Compact => compact_name_query as *const () as usize,
        },
        &NAME,
    )?;
    hook(
        state.found.builtin_id_lookup().entry,
        prefixes[3],
        14,
        id_lookup as *const () as usize,
        &LOOKUP,
    )?;
    hook(
        state.found.collect(),
        prefixes[4],
        19,
        collect as *const () as usize,
        &COLLECT,
    )?;
    READY.store(true, Ordering::Release);
    Ok(())
}
unsafe extern "C" fn compact_clone_bytes(
    out: *mut commands::NativeString,
    bytes: *const u8,
    len: usize,
) -> *mut commands::NativeString {
    let clone = unsafe {
        std::mem::transmute::<usize, commands::CloneString>(state().found.composer().clone_string)
    };
    unsafe { commands::clone_borrowed_string(clone, out, bytes, len) }
}
fn string_host() -> commands::StringHost {
    let state = state();
    unsafe {
        commands::StringHost {
            clone_bytes: match state.command_layout.record {
                commands::CommandRecord::Compact => compact_clone_bytes,
                commands::CommandRecord::Original => std::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(
                        *mut commands::NativeString,
                        *const u8,
                        usize,
                    ) -> *mut commands::NativeString,
                >(
                    state.found.composer().clone_string
                ),
            },
            drop_string: std::mem::transmute::<
                usize,
                unsafe extern "C" fn(*mut commands::NativeString),
            >(state.found.descriptor_builder().drop_string),
        }
    }
}
fn command_layout() -> commands::CommandObjectLayout {
    state().command_layout
}
/// Mirror the current submit owner's ordinary local eligibility check. The
/// native callback owns all three input objects and the temporary lookup.
/// No pointer or result is retained after this invocation.
unsafe fn compact_submission_allowed(
    checks: official_locators::Eligibility,
    object: *mut u8,
    window: usize,
    context: *mut c_void,
) -> bool {
    use std::mem::MaybeUninit;
    if object.is_null() || context.is_null() || window == 0 || unsafe { object.read() } == 0 {
        return false;
    }
    if unsafe { object.add(0x228b).read() } != 0 {
        return true;
    }
    let app = unsafe { context.cast::<*mut c_void>().read_unaligned() };
    if app.is_null() {
        return false;
    }
    type WindowStore = unsafe extern "C" fn(usize, *mut c_void) -> *const c_void;
    type Snapshot = unsafe extern "C" fn(*const c_void) -> *const c_void;
    type Lookup = unsafe extern "C" fn(
        *mut MaybeUninit<usize>,
        *const c_void,
        u64,
    ) -> *mut MaybeUninit<usize>;
    let window_store = unsafe { std::mem::transmute::<usize, WindowStore>(checks.window_store) };
    let snapshot = unsafe { std::mem::transmute::<usize, Snapshot>(checks.store_snapshot) };
    let lookup = unsafe { std::mem::transmute::<usize, Lookup>(checks.lookup) };
    let channel = unsafe { object.add(8).cast::<u64>().read_unaligned() };
    let owner = unsafe { window_store(window, app) };
    if owner.is_null() {
        return false;
    }
    let source = unsafe { snapshot(owner) };
    if source.is_null() {
        return false;
    }
    let mut result = [MaybeUninit::<usize>::uninit(); 3];
    let out = result.as_mut_ptr();
    unsafe { lookup(out, source, channel) == out && out.cast::<u8>().add(0x11).read() == 0xff }
}
unsafe extern "C" fn composer(object: *mut u8, kind: u32, window: usize, context: *mut c_void) {
    let original = unsafe {
        std::mem::transmute::<usize, unsafe extern "C" fn(*mut u8, u32, usize, *mut c_void)>(
            original(&COMPOSER),
        )
    };
    // Every native-original submission fallback passes through this one guard. In the
    // opt-in official development mode it neither calls the host nor changes input.
    let forward = || {
        NO_SEND_GUARD.forward(|| unsafe { original(object, kind, window, context) });
    };
    let enabled = enabled_commands();
    if !enabled.iter().any(|value| *value) {
        forward();
        return;
    }
    let found = &state().found.composer();
    let mut host = unsafe {
        commands::ComposerHost {
            identity: IDENTITY,
            selection: commands::SelectionLayout {
                mode_offset: found.selection_mode_offset,
                count_offset: found.selection_count_offset,
                confirm_offset: found.selection_confirm_offset,
            },
            input: commands::ComposerInput {
                entity_offset: found.entity_offset,
                text_pointer_offset: found.text_pointer_offset,
                text_length_offset: found.text_length_offset,
                entity_read: std::mem::transmute::<
                    usize,
                    unsafe extern "C" fn(*const u8, *mut c_void) -> *const u8,
                >(found.entity_read),
            },
            pending_edits: std::mem::transmute::<
                usize,
                unsafe extern "C" fn(*const u8, usize, *mut c_void) -> bool,
            >(found.pending_edits),
            pending_notify_getter: state()
                .found
                .official()
                .and_then(|current| current.composer.pending_notify_getter)
                .map(|p| std::mem::transmute::<usize, commands::PendingGetter>(p)),
            pending_notify: std::mem::transmute::<usize, unsafe extern "C" fn(*mut u8, *mut c_void)>(
                found.pending_notify,
            ),
            context_notify: std::mem::transmute::<usize, unsafe extern "C" fn(*mut c_void)>(
                found.context_notify,
            ),
            clear: std::mem::transmute::<usize, unsafe extern "C" fn(*mut u8, usize, *mut c_void)>(
                found.clear,
            ),
        }
    };
    let input = std::panic::catch_unwind(|| unsafe {
        commands::composer_text(host.input, object, context)
    });
    let input = match input {
        Ok(Ok(input)) => input,
        _ => {
            forward();
            return;
        }
    };
    let command = select_enabled(&input, &enabled, true, false);
    let Some(command) = command else {
        forward();
        return;
    };
    host.identity = command.identity;
    if let Some(checks) = state()
        .found
        .official()
        .and_then(|current| current.composer.eligibility)
    {
        // Selection is handled by the host before normal submission eligibility.
        // On refusal retain a recognized local draft without executing or clearing it.
        match unsafe { commands::native_selection_pending(host.selection, object) } {
            Ok(true) => {
                forward();
                return;
            }
            Ok(false) => {}
            Err(_) => return,
        }
        if !unsafe { compact_submission_allowed(checks, object, window, context) } {
            return;
        }
    }
    let channel_id = if state().found.official().is_some() {
        None
    } else {
        crate::composer_service::capture_channel(object)
    };
    let result = std::panic::catch_unwind(|| unsafe {
        commands::consume_native_composer_input(host, &input, object, window, context, true, || {
            // Preserve native selection and pending-edit deferral before any readiness/action.
            // A missing/wrong clear service here is a consumed local failure with input retained.
            if let Some(current) = state().found.official() {
                if !official_clear_ready(current, context) {
                    return Err(
                        "Native local command clearing is unavailable; input retained".into(),
                    );
                }
            }
            (command.execute)(ExecuteContext {
                selection: selected_channel(window, context, command.identity),
                channel_id,
                current_text: input.clone(),
            })
        })
    });
    match result {
        Ok(Ok(commands::Submission::Native)) => forward(),
        Ok(Ok(commands::Submission::Deferred)) => {}
        Ok(Ok(commands::Submission::Local(Ok(())))) => {
            if let Ok(mut stored) = ERROR.lock() {
                *stored = None;
            }
        }
        Ok(Ok(commands::Submission::Local(Err(error)))) | Ok(Err(error)) => unsafe {
            failure_with_response(error, object, window, context, command.identity.name)
        },
        Err(_) => unsafe {
            failure_with_response(
                "Native local command failed; submission was consumed.".into(),
                object,
                window,
                context,
                command.identity.name,
            )
        },
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn official_no_send_guard_preserves_input_and_default_forwards_once() {
        use super::DevelopmentNoSendGuard;
        use std::cell::{Cell, RefCell};
        let guard = DevelopmentNoSendGuard::new();
        let calls = Cell::new(0);
        let input = RefCell::new(String::from("unmatched native input"));
        let native = || {
            calls.set(calls.get() + 1);
            input.borrow_mut().clear();
        };
        guard.latch(true, false);
        guard.forward(native);
        assert_eq!(calls.get(), 1);
        assert!(input.borrow().is_empty());
        assert_eq!(guard.status(), (false, 0));

        *input.borrow_mut() = "unmatched native input".into();
        calls.set(0);
        guard.latch(true, true);
        guard.forward(native);
        assert_eq!(calls.get(), 0);
        assert_eq!(input.borrow().as_str(), "unmatched native input");
        assert_eq!(guard.status(), (true, 1));

        // The same development environment opt-in never changes the legacy source.
        guard.latch(false, true);
        guard.forward(native);
        assert_eq!(calls.get(), 1);
        assert!(input.borrow().is_empty());
        assert_eq!(guard.status(), (false, 1));
    }

    #[test]
    fn development_failure_seam_does_not_open_or_send_and_default_path_delegates_once() {
        let calls = std::cell::Cell::new(0);
        assert_eq!(
            super::panel_action(true, || {
                calls.set(calls.get() + 1);
                Ok(())
            }),
            Err(super::TEST_FAILURE_REASON.into())
        );
        assert_eq!(
            super::TEST_FAILURE_REASON
                .matches("https://example.com/?utm_source=smoke&keep=1#frag")
                .count(),
            2
        );
        assert_eq!(
            super::TEST_FAILURE_REASON
                .matches("http://127.0.0.1/file.exe?ref=test")
                .count(),
            1
        );
        assert_eq!(calls.get(), 0);
        assert!(
            super::panel_action(false, || {
                calls.set(calls.get() + 1);
                Ok(())
            })
            .is_ok()
        );
        assert_eq!(calls.get(), 1);
    }
}
unsafe fn failure_with_response(
    error: String,
    object: *const u8,
    window: usize,
    context: *mut c_void,
    command_name: &str,
) {
    if state().found.official().is_some() {
        failure(error);
        return;
    }
    let response = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        local_bot::error_from_composer(object, window, context, command_name, &error)
    }));
    failure(match response {
        Ok(Ok(())) => error,
        Ok(Err(reason)) => format!("{error} Local error response unavailable: {reason}"),
        Err(_) => format!("{error} Local error response failed."),
    });
}
unsafe extern "C" fn collect(output: *mut usize, iterator: *mut c_void) -> *mut usize {
    // Select the validated extent before reading any native environment word.
    match state().found.enumeration_layout() {
        command_locators::EnumerationLayout::Words8 => unsafe {
            collect_with::<8>(output, iterator.cast())
        },
        command_locators::EnumerationLayout::Words9 => unsafe {
            collect_with::<9>(output, iterator.cast())
        },
        command_locators::EnumerationLayout::Words10 => unsafe {
            collect_with::<10>(output, iterator.cast())
        },
    }
}
unsafe fn collect_with<const WORDS: usize>(
    output: *mut usize,
    iterator: *mut commands::NativeEnumeration<WORDS>,
) -> *mut usize {
    let state = state();
    let callback = unsafe {
        std::mem::transmute::<usize, commands::NativeCollector<WORDS>>(original(&COLLECT))
    };
    let append = unsafe {
        std::mem::transmute::<usize, commands::NativeAppender<WORDS>>(state.found.append())
    };
    let enabled = enabled_commands();
    unsafe {
        commands::collect_filtered_descriptors(
            callback,
            append,
            output,
            iterator,
            (state.found.builtin_table(), state.found.builtin_table_end()),
            &state.table,
            &enabled[..state.registrations.len()],
        )
    }
}
fn validate_command_abi(
    environment: command_locators::EnumerationLayout,
    record: commands::CommandRecord,
) -> Result<(), String> {
    use command_locators::EnumerationLayout::*;
    use commands::CommandRecord::*;
    match (environment, record) {
        (Words8 | Words9, Original) | (Words10, Compact) => Ok(()),
        _ => Err("native command iterator and result layout disagree".into()),
    }
}

#[test]
fn command_iterator_must_match_the_active_builder() {
    use command_locators::EnumerationLayout::*;
    use commands::CommandRecord::*;
    for words in [Words8, Words9, Words10] {
        assert_eq!(
            validate_command_abi(words, Original).is_ok(),
            words != Words10
        );
        assert_eq!(
            validate_command_abi(words, Compact).is_ok(),
            words == Words10
        );
    }
}

unsafe extern "C" fn build_compact(
    output: *mut u8,
    store: usize,
    descriptor: usize,
    translation_data: usize,
    translation_vtable: usize,
) -> *mut u8 {
    let descriptor = commands::take_local_descriptor(descriptor).unwrap_or(descriptor);
    let callback =
        unsafe { std::mem::transmute::<usize, commands::CompactBuilder>(original(&BUILD)) };
    let result = unsafe {
        callback(
            output,
            store,
            descriptor,
            translation_data,
            translation_vtable,
        )
    };
    if let Some(identity) = state().table.identity_for_descriptor(descriptor) {
        // Only Some owns two strings. An empty result has no readable name.
        let assigned =
            unsafe { commands::compact_builder_present(output, result) }.and_then(|present| {
                if present {
                    unsafe {
                        commands::assign_command_identity(
                            string_host(),
                            command_layout(),
                            output,
                            identity,
                        )
                    }
                } else {
                    Ok(false)
                }
            });
        if let Err(error) = assigned {
            failure(error);
        }
    }
    result
}
unsafe extern "C" fn build(
    output: *mut u8,
    descriptor: usize,
    translation_data: usize,
    translation_vtable: usize,
    flags: u32,
    experiment: u8,
) -> *mut u8 {
    let state = state();
    let descriptor = commands::take_local_descriptor(descriptor).unwrap_or(descriptor);
    let original = unsafe {
        std::mem::transmute::<usize, commands::NativeDescriptorBuilder>(original(&BUILD))
    };
    // IDs are namespaced by the builder-specific formatter before any native consumer sees them.
    let result = unsafe {
        original(
            output,
            descriptor,
            translation_data,
            translation_vtable,
            flags,
            experiment,
        )
    };
    if let Some(identity) = state.table.identity_for_descriptor(descriptor) {
        // This is a defensive identity check, not a change to the non-optional return enum.
        if let Err(error) = unsafe {
            commands::assign_command_identity(string_host(), command_layout(), output, identity)
        } {
            failure(error);
        }
    }
    result
}
unsafe extern "C" fn format_id(
    output: *mut commands::NativeString,
    template: usize,
    arguments: usize,
) -> *mut commands::NativeString {
    let state = state();
    let callback =
        unsafe { std::mem::transmute::<usize, commands::NativeFormatString>(original(&FORMAT)) };
    if template != state.found.descriptor_builder().id_format_template {
        return unsafe { callback(output, template, arguments) };
    }
    let kind = if arguments != 0 && arguments & 1 == 0 {
        unsafe { (arguments as *const usize).read_unaligned() }
    } else {
        0
    };
    let Some(identity) = state.table.identity_for_kind(kind) else {
        return unsafe { callback(output, template, arguments) };
    };
    let host = commands::IdFormatHost {
        identity,
        original: callback,
        clone_bytes: string_host().clone_bytes,
        template: state.found.descriptor_builder().id_format_template,
        local_kind: kind,
    };
    unsafe { commands::format_native_command_id(host, output, template, arguments) }
}
unsafe extern "C" fn name_query(
    output: *mut u8,
    snapshot: usize,
    channel: u64,
    input: *const u8,
    length: usize,
    translation_data: usize,
    translation_vtable: usize,
) -> *mut u8 {
    let query = commands::QueryCall::Original(unsafe {
        std::mem::transmute::<usize, commands::NativeNameQuery>(original(&NAME))
    });
    let context = commands::QueryContext {
        snapshot,
        channel,
        translation_data,
        translation_vtable,
    };
    unsafe { query_name(query, context, output, input, length) }
}
unsafe extern "C" fn compact_name_query(
    output: *mut u8,
    snapshot: usize,
    channel: u64,
    input: *const u8,
    length: usize,
    access: usize,
    flag: u8,
    translation_data: usize,
    translation_vtable: usize,
) {
    let query = commands::QueryCall::Compact {
        query: unsafe { std::mem::transmute::<usize, commands::CompactNameQuery>(original(&NAME)) },
        access,
        flag,
    };
    let context = commands::QueryContext {
        snapshot,
        channel,
        translation_data,
        translation_vtable,
    };
    unsafe {
        query_name(query, context, output, input, length);
    }
}
unsafe fn query_name(
    callback: commands::QueryCall,
    context: commands::QueryContext,
    output: *mut u8,
    input: *const u8,
    length: usize,
) -> *mut u8 {
    let state = state();
    let Some(command) = query_command(input, length, false) else {
        return unsafe { callback.invoke(output, context, input, length) }.unwrap_or(output);
    };
    let host = commands::NameQueryHost {
        identity: command.identity,
        query: callback,
        drop_command: unsafe {
            std::mem::transmute::<usize, unsafe extern "C" fn(*mut u8)>(
                state.found.builtin_name_query().drop_command,
            )
        },
        strings: string_host(),
        command_layout: command_layout(),
        tail_layout: commands::QueryTailLayout {
            size: state.found.builtin_name_query().size,
            pointer_offset: state.found.builtin_name_query().tail_pointer_offset,
            length_offset: state.found.builtin_name_query().tail_length_offset,
        },
        template_descriptor: state.found.builtin_id_lookup().template_descriptor,
        local_descriptor: state.table.descriptor_for_id(command.identity.id).unwrap(),
    };
    match unsafe { commands::prepare_native_name_query(host, context, output, input, length, true) }
    {
        Ok(false) => unsafe { callback.invoke(output, context, input, length) }.unwrap_or(output),
        Ok(true) => output,
        Err(error) => {
            failure(error);
            if !output.is_null() {
                unsafe {
                    output
                        .cast::<usize>()
                        .write(state.command_layout.record.empty())
                };
            }
            output
        }
    }
}
unsafe extern "C" fn id_lookup(
    output: *mut u8,
    snapshot: usize,
    channel: u64,
    input: *const u8,
    length: usize,
    translation_data: usize,
    translation_vtable: usize,
) -> *mut u8 {
    let state = state();
    let callback =
        unsafe { std::mem::transmute::<usize, commands::NativeIdLookup>(original(&LOOKUP)) };
    let Some(command) = query_command(input, length, true) else {
        return unsafe {
            callback(
                output,
                snapshot,
                channel,
                input,
                length,
                translation_data,
                translation_vtable,
            )
        };
    };
    let host = commands::IdLookupHost {
        identity: command.identity,
        lookup: callback,
        drop_command: unsafe {
            std::mem::transmute::<usize, unsafe extern "C" fn(*mut u8)>(
                state.found.builtin_name_query().drop_command,
            )
        },
        strings: string_host(),
        command_layout: command_layout(),
        template_descriptor: state.found.builtin_id_lookup().template_descriptor,
        local_descriptor: state.table.descriptor_for_id(command.identity.id).unwrap(),
    };
    match unsafe {
        commands::prepare_native_id_lookup(
            host,
            commands::QueryContext {
                snapshot,
                channel,
                translation_data,
                translation_vtable,
            },
            output,
            input,
            length,
            true,
        )
    } {
        Ok(false) => unsafe {
            callback(
                output,
                snapshot,
                channel,
                input,
                length,
                translation_data,
                translation_vtable,
            )
        },
        Ok(true) => output,
        Err(error) => {
            failure(error);
            if !output.is_null() {
                unsafe {
                    output
                        .cast::<usize>()
                        .write(state.command_layout.record.empty())
                };
            }
            output
        }
    }
}

/// Getter copies function pointers synchronously; native None initializes word0 only.
unsafe fn official_clear_ready(m: &official_locators::Metadata, context: *mut c_void) -> bool {
    let Some(bytes) = x86::read_memory(context as usize, std::mem::size_of::<usize>()) else {
        return false;
    };
    let Ok(bytes) = <[u8; std::mem::size_of::<usize>()]>::try_from(bytes) else {
        return false;
    };
    let app = usize::from_le_bytes(bytes);
    if app == 0 {
        return false;
    }
    let mut storage = [std::mem::MaybeUninit::<usize>::uninit(); 13];
    let getter: unsafe extern "C" fn(
        *mut std::mem::MaybeUninit<usize>,
        *mut c_void,
    ) -> *mut std::mem::MaybeUninit<usize> =
        unsafe { std::mem::transmute(m.composer.service_getter) };
    unsafe { getter(storage.as_mut_ptr(), app as *mut c_void) };
    unsafe { copied_service_pair_matches(&storage, m.composer.service_submit, m.composer.clear) }
}
/// Native None initializes its niche word only; Some contains thirteen initialized fn slots.
unsafe fn copied_service_pair_matches(
    storage: &[std::mem::MaybeUninit<usize>; 13],
    submit: usize,
    clear: usize,
) -> bool {
    let first = unsafe { storage[0].assume_init() };
    first != 0 && first == submit && unsafe { storage[3].assume_init() } == clear
}
#[cfg(test)]
mod official_readiness_tests {
    #[test]
    fn excluded_plugins_cannot_register_commands_or_import_drafts() {
        for plugin in [
            "DraftWorkspace",
            "VoiceSessionToolkit",
            "NotificationRules",
            "MultiCallCompanion",
        ] {
            let result = super::register(super::Registration {
                plugin,
                ..super::LINK_INSPECTOR
            });
            assert!(result.unwrap_err().contains("plugin scope policy"));
        }
        assert!(crate::draft_workspace::begin_import().is_none());
    }

    #[test]
    fn service_none_reads_only_niche_and_wrong_pair_refuses() {
        use std::mem::MaybeUninit;
        let mut words = [MaybeUninit::<usize>::uninit(); 13];
        words[0].write(0);
        assert!(!unsafe { super::copied_service_pair_matches(&words, 0x1000, 0x2000) });
        words[0].write(0x1000);
        words[3].write(0x3000);
        assert!(!unsafe { super::copied_service_pair_matches(&words, 0x1000, 0x2000) });
        words[3].write(0x2000);
        assert!(unsafe { super::copied_service_pair_matches(&words, 0x1000, 0x2000) });
    }
}

