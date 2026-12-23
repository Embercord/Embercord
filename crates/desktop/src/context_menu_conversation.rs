//! Verified private, guild-channel and forum menus. Only trials can seed data.
use serde::{Deserialize, Serialize};
use super::{Call, RawMenuVec, locators};
#[cfg(feature = "native-development-hooks")]
use crate::command_runtime;
use crate::message_logger_ui;
use crate::reference_scan::ReferenceScan;
use phoenix_hook::{image::Image, x86};
use std::{ffi::c_void, mem::MaybeUninit, num::NonZeroU64, sync::OnceLock};

#[path = "pin_dms/menu_placement.rs"]
pub(crate) mod pin_placement;

pub(crate) fn requested() -> bool {
    #[cfg(feature = "native-development-hooks")]
    return std::env::var_os("EMBERCORD_OFFICIAL_CONVERSATION_MENU").is_some_and(|s| s == "1");
    #[cfg(not(feature = "native-development-hooks"))]
    false
}

/// The row fixture can share the conversation cache without subscribing to real
/// gateway traffic. Startup requires this launch's no-send guard.
#[cfg(feature = "native-development-hooks")]
pub(crate) fn rendered_fixture_requested() -> bool {
    requested()
        && std::env::var_os("EMBERCORD_COMMAND_NO_SEND").is_some_and(|v| v == "1")
        && crate::message_logger_fixture::enabled()
        && !crate::message_logger_fixture::watch_requested()
        && std::env::var_os("EMBERCORD_OFFICIAL_MESSAGE_LOGGER_RETAINED_ROWS")
            .is_some_and(|v| v == "1")
}

#[derive(Clone, Copy, Serialize, Deserialize)]
enum MenuLayout {
    Direct,
    Tuple,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    layout: MenuLayout,
    builder: usize,
    calls: Vec<Call>,
    group: GroupCall,
    guild_menus: Option<GuildMenus>,
    mode: Mode,
}

impl Prepared {
    pub(super) fn is_trial(&self) -> bool {
        self.mode != Mode::Local
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Mode {
    Local,
    #[cfg(feature = "native-development-hooks")]
    Trial,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuildMenus {
    guild: [GuildCall; 3],
    posts: [GroupCall; 2],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupCall {
    call: Call,
    converter: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuildCall {
    conversion: GroupCall,
    channel_slot: i32,
}

fn checked_call(
    scan: &ReferenceScan<'_, '_>,
    address: usize,
    target: usize,
) -> Result<Call, String> {
    let bytes: [u8; 5] = scan
        .read(address, 5)
        .and_then(|b| b.try_into().ok())
        .ok_or("Conversation menu caller unavailable")?;
    if x86::call_target(scan, &bytes, address) != Some((5, target)) {
        return Err("Conversation menu caller changed".into());
    }
    Ok(Call { address, bytes })
}

pub(super) fn prepare(
    scan: &ReferenceScan<'_, '_>,
    checks: crate::config::StartupChecks,
    menu: (&locators::Metadata, &locators::ContributionMetadata),
) -> Result<Option<Prepared>, String> {
    if requested() {
        #[cfg(not(feature = "native-development-hooks"))]
        return Ok(None);
        #[cfg(feature = "native-development-hooks")]
        {
            if !std::env::var_os("EMBERCORD_COMMAND_NO_SEND").is_some_and(|v| v == "1")
                || crate::message_logger_background::requested()
                || (crate::message_logger_fixture::enabled() && !rendered_fixture_requested())
            {
                return Err("DM menu verification requires isolated no-send mode".into());
            }
            let mut prepared = prepare_dms(scan, menu)?;
            prepared.guild_menus =
                Some(prepare_guild_menus(scan, menu.0, prepared.group.converter)?);
            prepared.mode = Mode::Trial;
            return Ok(Some(prepared));
        }
    }

    let history = !cfg!(feature = "native-development-hooks")
        && crate::config::active_profile("MessageLogger").is_some();
    if crate::pin_dms::startup_enabled_for(checks) || history || checks.all() {
        let local = prepare_dms(scan, menu).and_then(|mut prepared| {
            if history || (checks.all() && !cfg!(feature = "native-development-hooks")) {
                let guild = prepare_guild_menus(scan, menu.0, prepared.group.converter);
                // A missing guild surface must not take away the private menus.
                prepared.guild_menus = if checks.all() {
                    Some(guild?)
                } else {
                    guild
                        .inspect_err(|error| {
                            log::warn!("Server conversation menus unavailable: {error}")
                        })
                        .ok()
                };
            }
            Ok::<_, String>(prepared)
        });
        // Keep locator failures explicit in the signed-file test without
        // requiring this optional menu for normal startup.
        if checks.all() {
            return local.map(Some);
        }
        return Ok(local
            .inspect_err(|error| log::warn!("Private conversation menus unavailable: {error}"))
            .ok());
    }
    Ok(None)
}

fn prepare_dms(
    scan: &ReferenceScan<'_, '_>,
    menu: (&locators::Metadata, &locators::ContributionMetadata),
) -> Result<Prepared, String> {
    let layout = match (menu.0.item_bytes, menu.0.insertion) {
        (0x210, locators::Insertion::Push(_)) => MenuLayout::Direct,
        (0x220, locators::Insertion::Grow(_)) => MenuLayout::Tuple,
        _ => return Err("unsupported conversation menu layout".into()),
    };
    let (builder, sites) = locators::verify_user_menu(scan, menu)?;
    if sites.is_empty() {
        return Err("no verified conversation menu calls".into());
    }
    let calls = sites
        .into_iter()
        .map(|site| checked_call(scan, site, builder))
        .collect::<Result<_, _>>()?;
    let (site, converter) = locators::verify_group_dm_menu(scan, menu.0)?;
    let group = GroupCall {
        call: checked_call(scan, site, converter)?,
        converter,
    };
    Ok(Prepared {
        layout,
        builder,
        calls,
        group,
        guild_menus: None,
        mode: Mode::Local,
    })
}

fn prepare_guild_menus(
    scan: &ReferenceScan<'_, '_>,
    menu: &locators::Metadata,
    converter: usize,
) -> Result<GuildMenus, String> {
    let guild = locators::verify_guild_channel_menu(scan, menu, converter)?
        .into_iter()
        .map(|(site, converter, channel_slot)| {
            Ok::<_, String>(GuildCall {
                conversion: GroupCall {
                    call: checked_call(scan, site, converter)?,
                    converter,
                },
                channel_slot,
            })
        })
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| "Guild menu conversion count changed")?;
    let [
        (first_site, first_converter),
        (second_site, second_converter),
    ] = locators::verify_forum_post_menus(scan, menu)?;
    let posts = [
        GroupCall {
            call: checked_call(scan, first_site, first_converter)?,
            converter: first_converter,
        },
        GroupCall {
            call: checked_call(scan, second_site, second_converter)?,
            converter: second_converter,
        },
    ];
    Ok(GuildMenus { guild, posts })
}

// The optional guild payload can be inactive. Never interpret it or assume
// the inactive word is initialized, including when forwarding the call.
type Build = unsafe extern "C" fn(
    *mut RawMenuVec,
    u64,
    u64,
    MaybeUninit<u64>,
    *mut u8,
    *mut c_void,
    *mut c_void,
) -> *mut RawMenuVec;
static ORIGINAL: OnceLock<Build> = OnceLock::new();

// The current popup passes borrowed pointers to the user, optional guild
// and owned options. Only the synchronous original consumes those options.
#[repr(C)]
struct PopupArgs {
    user: *const u64,
    guild: *const u64,
    options: *mut u8,
}

type BuildPopup = unsafe extern "C" fn(
    *mut RawMenuVec,
    *mut c_void,
    *mut c_void,
    *const PopupArgs,
) -> *mut RawMenuVec;
static POPUP: OnceLock<BuildPopup> = OnceLock::new();
type ConvertGroup = unsafe extern "C" fn(*mut RawMenuVec, *mut RawMenuVec) -> *mut RawMenuVec;
static GROUP: OnceLock<ConvertGroup> = OnceLock::new();
static MODE: OnceLock<Mode> = OnceLock::new();
type ConvertPost = unsafe extern "C" fn(*mut RawMenuVec, *mut c_void) -> *mut RawMenuVec;
static GUILD: OnceLock<[ConvertPost; 3]> = OnceLock::new();
static POSTS: OnceLock<[ConvertPost; 2]> = OnceLock::new();

#[cfg(feature = "native-development-hooks")]
fn guard_ready() -> bool {
    MODE.get() == Some(&Mode::Trial)
        && super::available()
        && command_runtime::ready()
        && command_runtime::no_send_guard_status().0
}

fn active_mode() -> Option<Mode> {
    if !super::available() {
        return None;
    }
    match MODE.get().copied()? {
        Mode::Local => Some(Mode::Local),
        #[cfg(feature = "native-development-hooks")]
        Mode::Trial => guard_ready().then_some(Mode::Trial),
    }
}

pub(crate) fn local_available() -> bool {
    active_mode() == Some(Mode::Local)
}

fn guild_ready() -> bool {
    #[cfg(feature = "native-development-hooks")]
    return guard_ready();
    #[cfg(not(feature = "native-development-hooks"))]
    local_available()
}

/// # Safety
/// Same pre-entry quiescence and signed image as the shared official menu.
pub(super) unsafe fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    let mode = prepared.mode;
    let valid = |call: &Call| image.read(call.address, 5) == Some(call.bytes.as_slice());
    if !prepared.calls.iter().all(valid) || !valid(&prepared.group.call) {
        return Err("DM menu call changed since preflight".into());
    }
    if let Some(menus) = &prepared.guild_menus
        && !menus
            .guild
            .iter()
            .map(|route| &route.conversion.call)
            .chain(menus.posts.iter().map(|post| &post.call))
            .all(valid)
    {
        return Err("Server conversation menu call changed since preflight".into());
    }
    // SAFETY: the corresponding verifier establishes the argument form
    // and each caller before any native frame is forwarded.
    let renderer = match prepared.layout {
        MenuLayout::Direct => {
            ORIGINAL
                .set(unsafe { std::mem::transmute::<usize, Build>(prepared.builder) })
                .map_err(|_| "DM menu already attached")?;
            render as *const () as usize
        }
        MenuLayout::Tuple => {
            POPUP
                .set(unsafe { std::mem::transmute::<usize, BuildPopup>(prepared.builder) })
                .map_err(|_| "DM popup already attached")?;
            render_popup as *const () as usize
        }
    };
    for call in prepared.calls {
        // SAFETY: only the verified menu calls during quiescent startup.
        let target =
            unsafe { image.hook_call(call.address, &[], renderer) }.map_err(|e| e.to_string())?;
        if target != prepared.builder {
            return Err("DM menu builder changed".into());
        }
    }
    let GroupCall { call, converter } = prepared.group;
    // SAFETY: the converter borrows the result slot and consumes the input Vec.
    let original = unsafe { std::mem::transmute::<usize, ConvertGroup>(converter) };
    GROUP
        .set(original)
        .map_err(|_| "Group DM converter already attached")?;
    // Both verified native converters use two arguments. Preserve the
    // channel from the register that also supplied Copy Channel ID.
    let channel_source: &[u8] = match prepared.layout {
        MenuLayout::Direct => &[0x4d, 0x89, 0xf0], // mov r8, r14
        MenuLayout::Tuple => &[0x49, 0x89, 0xf8],  // mov r8, rdi
    };
    let target = unsafe {
        image.hook_call(
            call.address,
            channel_source,
            render_group as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    if target != converter {
        return Err("Group DM converter changed".into());
    }
    if let Some(menus) = prepared.guild_menus {
        unsafe { attach_guild_menus(image, menus, prepared.layout)? };
    }
    MODE.set(mode)
        .map_err(|_| "Conversation menu mode already published".into())
}

unsafe fn attach_guild_menus(
    image: &Image<'static>,
    menus: GuildMenus,
    layout: MenuLayout,
) -> Result<(), String> {
    // SAFETY: all guild converters take an output Vec and an owned aggregate.
    // The Rust wrapper forwards each aggregate through its original converter.
    let original = menus.guild.each_ref().map(|route| unsafe {
        std::mem::transmute::<usize, ConvertPost>(route.conversion.converter)
    });
    GUILD
        .set(original)
        .map_err(|_| "Guild channel builder already attached")?;
    let callbacks = [
        render_guild::<0> as *const () as usize,
        render_guild::<1> as *const () as usize,
        render_guild::<2> as *const () as usize,
    ];
    for (route, detour) in menus.guild.into_iter().zip(callbacks) {
        // mov r8, [rbp + channel_slot]. The pin establishes the initialized
        // scalar and the converter uses RCX and RDX only for its native input.
        let mut prefix = [0x4c, 0x8b, 0x85, 0, 0, 0, 0];
        prefix[3..].copy_from_slice(&route.channel_slot.to_le_bytes());
        let target = unsafe { image.hook_call(route.conversion.call.address, &prefix, detour) }
            .map_err(|e| e.to_string())?;
        if target != route.conversion.converter {
            return Err("Guild channel converter changed".into());
        }
    }
    // SAFETY: the post converters consume distinct opaque aggregates and
    // write the same output Vec. Forward the aggregate without reading it.
    let post_converters = menus
        .posts
        .each_ref()
        .map(|post| unsafe { std::mem::transmute::<usize, ConvertPost>(post.converter) });
    POSTS
        .set(post_converters)
        .map_err(|_| "Post menu converters already attached")?;
    let callbacks = [
        render_post::<0> as *const () as usize,
        render_post::<1> as *const () as usize,
    ];
    let thread_source: &[u8] = match layout {
        MenuLayout::Direct => &[0x4d, 0x89, 0xf8], // mov r8, r15
        MenuLayout::Tuple => &[0x49, 0x89, 0xd8],  // mov r8, rbx
    };
    for (post, detour) in menus.posts.into_iter().zip(callbacks) {
        let target = unsafe { image.hook_call(post.call.address, thread_source, detour) }
            .map_err(|e| e.to_string())?;
        if target != post.converter {
            return Err("Post menu converter changed".into());
        }
    }
    Ok(())
}

unsafe fn channel(options: *const u8) -> Option<NonZeroU64> {
    // SAFETY: only the first Option in the synchronous native options argument.
    // Read the payload exclusively when the builder's discriminant is Some.
    if options.is_null() || unsafe { options.cast::<u64>().read_unaligned() } != 1 {
        return None;
    }
    NonZeroU64::new(unsafe { options.add(8).cast::<u64>().read_unaligned() })
}

unsafe fn direct_target(mode: Mode, guild_tag: u64, options: *const u8) -> Option<NonZeroU64> {
    if mode == Mode::Local && guild_tag != 0 {
        return None;
    }
    // SAFETY: the verified builder still owns this synchronous options borrow.
    unsafe { channel(options) }
}

unsafe extern "C" fn render(
    out: *mut RawMenuVec,
    user: u64,
    guild_tag: u64,
    guild: MaybeUninit<u64>,
    options: *mut u8,
    window: *mut c_void,
    app: *mut c_void,
) -> *mut RawMenuVec {
    let Some(original) = ORIGINAL.get() else {
        return out;
    };
    let target = active_mode().and_then(|mode| {
        // SAFETY: only the current native options, before Phoenix consumes them.
        unsafe { direct_target(mode, guild_tag, options) }.map(|target| (mode, target))
    });
    // SAFETY: all seven arguments forwarded once, options consumed by Phoenix.
    let result = unsafe { original(out, user, guild_tag, guild, options, window, app) };
    if let Some((mode, target)) = target
        && !out.is_null()
        && result == out
    {
        // The user builder has consumed its options and returned the completed menu.
        unsafe { contribute(out, pin_placement::Kind::Direct, target, mode) };
    }
    result
}

/// # Safety
/// Caller metadata proves the three borrowed pointers and the options
/// lifetime. Read neither the user nor an inactive guild or channel payload.
unsafe fn popup_target(args: *const PopupArgs) -> Option<NonZeroU64> {
    let args = unsafe { args.as_ref() }?;
    if args.guild.is_null() || unsafe { args.guild.read_unaligned() } != 0 {
        return None;
    }
    unsafe { channel(args.options) }
}

unsafe extern "C" fn render_popup(
    out: *mut RawMenuVec,
    window: *mut c_void,
    app: *mut c_void,
    args: *const PopupArgs,
) -> *mut RawMenuVec {
    let Some(original) = POPUP.get() else {
        return out;
    };
    unsafe { forward_popup(*original, active_mode(), out, window, app, args) }
}

/// # Safety
/// Caller supplies the verified popup builder and its original live frame.
unsafe fn forward_popup(
    original: BuildPopup,
    mode: Option<Mode>,
    out: *mut RawMenuVec,
    window: *mut c_void,
    app: *mut c_void,
    args: *const PopupArgs,
) -> *mut RawMenuVec {
    // SAFETY: read the optional target before the builder consumes the packet.
    let target = mode.and_then(|mode| unsafe { popup_target(args) }.map(|id| (mode, id)));
    let result = unsafe { original(out, window, app, args) };
    if let Some((mode, id)) = target
        && !out.is_null()
        && result == out
    {
        // The popup is also used outside the sidebar. As on the old path,
        // placement requires a unique native Close DM section.
        unsafe { contribute(out, pin_placement::Kind::Direct, id, mode) };
    }
    result
}

#[test]
fn current_popup_forwards_once_before_using_initialized_output() {
    struct Frame {
        calls: usize,
        window: *mut c_void,
        args: *const PopupArgs,
    }
    unsafe extern "C" fn build(
        out: *mut RawMenuVec,
        window: *mut c_void,
        app: *mut c_void,
        args: *const PopupArgs,
    ) -> *mut RawMenuVec {
        let frame = unsafe { &mut *app.cast::<Frame>() };
        frame.calls += 1;
        frame.window = window;
        frame.args = args;
        // The builder consumes the settings, then returns an empty native Vec.
        unsafe {
            (*args).options.cast::<u64>().write_unaligned(0);
            out.write(RawMenuVec {
                cap: 0,
                ptr: std::ptr::NonNull::<u64>::dangling().as_ptr().cast(),
                len: 0,
            });
        }
        out
    }
    let mut packet = [1u64, 81];
    let args = PopupArgs {
        user: &1,
        guild: &0,
        options: packet.as_mut_ptr().cast(),
    };
    let mut frame = Frame {
        calls: 0,
        window: std::ptr::null_mut(),
        args: std::ptr::null(),
    };
    let mut token = 0u64;
    let window = (&raw mut token).cast();
    let mut output = MaybeUninit::uninit();
    let result = unsafe {
        forward_popup(
            build,
            Some(Mode::Local),
            output.as_mut_ptr(),
            window,
            (&raw mut frame).cast(),
            &args,
        )
    };
    assert_eq!(frame.calls, 1);
    assert_eq!(frame.window, window);
    assert_eq!(frame.args, &raw const args);
    assert_eq!(packet[0], 0);
    assert_eq!(result, output.as_mut_ptr());
    assert_eq!(unsafe { output.assume_init() }.len, 0);
}

#[test]
fn popup_only_borrows_a_present_channel_outside_guilds() {
    assert_eq!(size_of::<PopupArgs>(), 24);
    let mut args = PopupArgs {
        user: std::ptr::null(),
        guild: &0,
        options: std::ptr::null_mut(),
    };
    let mut present = [1u64, 81];
    let mut absent = [0u64];
    unsafe {
        assert!(popup_target(std::ptr::null()).is_none());
        assert!(popup_target(&args).is_none());
        args.options = absent.as_mut_ptr().cast();
        assert!(popup_target(&args).is_none());
        args.options = present.as_mut_ptr().cast();
        assert_eq!(popup_target(&args), NonZeroU64::new(81));
        args.guild = &1;
        assert!(popup_target(&args).is_none());
        args.guild = std::ptr::null();
        assert!(popup_target(&args).is_none());
    }
}

unsafe extern "C" fn render_group(
    out: *mut RawMenuVec,
    items: *mut RawMenuVec,
    channel: u64,
) -> *mut RawMenuVec {
    let Some(original) = GROUP.get() else {
        return out;
    };
    // SAFETY: both Vec arguments are forwarded once to Phoenix.
    let result = unsafe { original(out, items) };
    if let Some(mode) = active_mode()
        && !out.is_null()
        && result == out
        && let Some(target) = NonZeroU64::new(channel)
    {
        unsafe { contribute(out, pin_placement::Kind::Group, target, mode) };
    }
    result
}

/// # Safety
/// The verified native builder has returned its initialized output Vec.
unsafe fn contribute(
    out: *mut RawMenuVec,
    kind: pin_placement::Kind,
    target: NonZeroU64,
    mode: Mode,
) {
    match mode {
        Mode::Local => {
            // A user menu outside the private list can also carry a channel.
            // Require the verified Close DM or Leave Group section even when
            // PinDMs is off. Reacquire the menu after any pin action insertion.
            let confirmed = unsafe { pin_placement::contribute_local(out, kind, target) };
            #[cfg(not(feature = "native-development-hooks"))]
            if confirmed {
                unsafe { append_item(out, || message_logger_ui::local_conversation_item(target)) };
            }
            #[cfg(feature = "native-development-hooks")]
            let _ = confirmed;
        }
        #[cfg(feature = "native-development-hooks")]
        Mode::Trial => unsafe {
            pin_placement::contribute_trial(out, kind, target);
            append_item(out, || match kind {
                pin_placement::Kind::Direct => message_logger_ui::conversation_item(target),
                pin_placement::Kind::Group => message_logger_ui::group_conversation_item(target),
            });
        },
    }
}

unsafe extern "C" fn render_guild<const INDEX: usize>(
    out: *mut RawMenuVec,
    items: *mut c_void,
    channel: u64,
) -> *mut RawMenuVec {
    let Some(original) = GUILD.get().and_then(|converters| converters.get(INDEX)) else {
        return out;
    };
    let result = unsafe { original(out, items) };
    if guild_ready()
        && !out.is_null()
        && result == out
        && let Some(target) = NonZeroU64::new(channel)
    {
        unsafe { append_item(out, || message_logger_ui::guild_conversation_item(target)) };
    }
    result
}

unsafe extern "C" fn render_post<const INDEX: usize>(
    out: *mut RawMenuVec,
    items: *mut c_void,
    thread: u64,
) -> *mut RawMenuVec {
    let Some(original) = POSTS.get().and_then(|posts| posts.get(INDEX)) else {
        return out;
    };
    let result = unsafe { original(out, items) };
    if guild_ready()
        && !out.is_null()
        && result == out
        && let Some(target) = NonZeroU64::new(thread)
    {
        unsafe { append_item(out, || message_logger_ui::guild_conversation_item(target)) };
    }
    result
}

/// # Safety
/// Caller owns a native output Vec of the verified item type until return.
unsafe fn append_item(out: *mut RawMenuVec, item: impl FnOnce() -> Option<super::Contribution>) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Some(symbols) = super::SYMBOLS.get()
            && let Some(item) = item()
        {
            let clearing = item.id == "vc-ml-clear-channel";
            let before = unsafe { (*out).len };
            // SAFETY: the verified final conversion returns an owned Vec of
            // the same native items. Reuse shared callback and item ownership.
            unsafe { super::append(symbols, out, vec![item]) };
            // Push may relocate storage. Only access the initialized prefix
            // after a successful single insertion, never through an old pointer.
            if clearing && before.checked_add(1) == Some(unsafe { (*out).len }) {
                match symbols.item_bytes {
                    0x210 => unsafe { position_clear::<0x210>(&mut *out) },
                    0x220 => unsafe { position_clear::<0x220>(&mut *out) },
                    _ => {}
                }
            }
        }
    }));
}

type MenuItem<const N: usize = 0x210> = MaybeUninit<[u8; N]>;

/// # Safety
/// The freshly reloaded, exclusively owned native output uses N-byte items.
unsafe fn position_clear<const N: usize>(menu: &mut RawMenuVec) {
    if !pin_placement::valid_storage::<N>(menu) {
        return;
    }
    let items = unsafe { std::slice::from_raw_parts_mut(menu.ptr.cast::<MenuItem<N>>(), menu.len) };
    unsafe { arrange_clear(items) };
}

/// # Safety
/// Only a freshly constructed native Item with a verified conversation
/// layout and initialized tag. Never project props of a different variant.
pub(super) unsafe fn style_danger(item: *mut u8, item_bytes: usize) {
    let field = match item_bytes {
        0x210 => 0x1dd,
        0x220 => 0x1ee,
        _ => return,
    };
    if unsafe { item.cast::<u64>().read_unaligned() } == 2 {
        // The verified Leave Group setter writes a single byte relative to props.
        unsafe { item.add(0x20 + field).write(2) };
    }
}

/// # Safety
/// Only verified native Items with an initialized tag and active props.
/// The final item is our freshly appended Action2. Move whole opaque items
/// together so every label and handler retains exactly one native owner.
unsafe fn arrange_clear<const N: usize>(items: &mut [MenuItem<N>]) {
    let Some((clear, previous)) = items.split_last_mut() else {
        return;
    };
    const MARK: &[u8] = b"mark-channel-read";
    let action = |item: &MenuItem<N>| unsafe { item.as_ptr().cast::<u64>().read_unaligned() == 2 };
    if !action(clear) {
        return;
    }
    let mark = previous.iter().position(|item| {
        if !action(item) {
            return false;
        }
        // Read inline payload only after checking the SharedString variant.
        unsafe {
            let id = item.as_ptr().cast::<u8>().add(0x20 + 0xa8);
            id.read() == MARK.len() as u8
                && std::slice::from_raw_parts(id.add(1), MARK.len()) == MARK
        }
    });
    if let Some(index) = mark {
        items[index + 1..].rotate_right(1);
    }
}

#[test]
fn clear_follows_mark_read_or_stays_at_root_without_touching_inactive_bytes() {
    fn action(label: &[u8]) -> MenuItem {
        let mut item = MenuItem::uninit();
        unsafe {
            let base = item.as_mut_ptr().cast::<u8>();
            base.cast::<u64>().write_unaligned(2);
            base.add(0xc8).write(label.len() as u8);
            base.add(0xc9)
                .copy_from_nonoverlapping(label.as_ptr(), label.len());
        }
        item
    }
    let mut separator = MenuItem::uninit();
    unsafe { separator.as_mut_ptr().cast::<u64>().write_unaligned(4) };
    for (id, index) in [
        (b"mark-channel-read".as_slice(), 1),
        (b"other".as_slice(), 2),
    ] {
        let mut items = [action(id), separator, action(b"clear")];
        unsafe {
            style_danger(items[2].as_mut_ptr().cast(), 0x210);
            arrange_clear(&mut items);
            let clear = items[index].as_ptr().cast::<u8>();
            assert_eq!(clear.add(0xc8).read(), 5);
            assert_eq!(clear.add(0x1fd).read(), 2);
            assert_eq!(items[3 - index].as_ptr().cast::<u64>().read_unaligned(), 4);
        }
    }
}

#[test]
fn danger_style_does_not_change_other_menu_variants_or_neighbouring_fields() {
    for (size, field) in [(0x210, 0x1fd), (0x220, 0x20e), (0x218, 0)] {
        for tag in [2_u64, 4] {
            let mut item = [0x55_u8; 0x220];
            item[..8].copy_from_slice(&tag.to_ne_bytes());
            let mut wanted = item;
            if field != 0 && tag == 2 {
                wanted[field] = 2;
            }
            unsafe { style_danger(item.as_mut_ptr(), size) };
            assert_eq!(item, wanted);
        }
    }
}

#[test]
fn current_conversation_placement_moves_whole_items_without_changing_neighbors() {
    fn slot(tag: u64, id: &[u8], fill: u8) -> MenuItem<0x220> {
        let mut item = [fill; 0x220];
        item[..8].copy_from_slice(&tag.to_ne_bytes());
        item[0xc8] = id.len() as u8;
        item[0xc9..0xc9 + id.len()].copy_from_slice(id);
        MaybeUninit::new(item)
    }
    let mark = slot(2, b"mark-channel-read", 0x11);
    let divider = slot(4, b"", 0x22);
    let other = slot(2, b"other", 0x33);
    let clear = slot(2, b"clear", 0x44);
    let mut items = [other, mark, divider, other, clear, divider];
    unsafe { arrange_clear(&mut items[..5]) };
    for (got, expected) in items
        .into_iter()
        .zip([other, mark, clear, divider, other, divider])
    {
        // Every byte was initialized, including the additional 16-byte tail.
        assert_eq!(unsafe { got.assume_init() }, unsafe {
            expected.assume_init()
        });
    }
}

#[test]
fn menu_reads_only_an_active_nonzero_target() {
    let absent = [0u64];
    let present = [1u64, 81];
    let invalid = [1u64, 0];
    unsafe {
        assert!(channel(absent.as_ptr().cast()).is_none());
        assert_eq!(channel(present.as_ptr().cast()), NonZeroU64::new(81));
        assert!(channel(invalid.as_ptr().cast()).is_none());
        assert_eq!(
            direct_target(Mode::Local, 0, present.as_ptr().cast()),
            NonZeroU64::new(81)
        );
        assert!(direct_target(Mode::Local, 1, present.as_ptr().cast()).is_none());
        assert!(direct_target(Mode::Local, u64::MAX, present.as_ptr().cast()).is_none());
    }
}
