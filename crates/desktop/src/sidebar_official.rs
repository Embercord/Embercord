//! Scoped official sidebar adapter. Preparation is inert; attachment belongs to the single
//! suspended startup commit. No native page discriminator or service publication is changed.
#![cfg(all(windows, target_arch = "x86_64"))]
use serde::{Deserialize, Serialize};
use crate::{
    native_entities::RawContext,
    settings_navigation::{self, Insertion},
    settings_official_runtime,
    sidebar::{self, Position, Tab},
    sidebar_official_items::{Factory, RawItem, RawVec},
    sidebar_official_locators::Sidebar,
};
use phoenix_hook::{image::Image, x86};
use std::{
    cell::RefCell,
    ffi::c_void,
    mem::MaybeUninit,
    ptr,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

type Render = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut RawContext,
) -> *mut c_void;
type Header = unsafe extern "C" fn(*mut RawItem, *const u8) -> *mut RawItem;
type Normalize = unsafe extern "C" fn(u8) -> u8;
type Getter = unsafe extern "C" fn(*mut c_void) -> *const u8;
type Construct = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut RawVec,
    *mut RawVec,
    *mut c_void,
    *mut c_void,
) -> *mut c_void;
type Frame = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    usize,
    usize,
    *mut c_void,
    f32,
    *const u8,
    *mut c_void,
    *mut c_void,
) -> *mut c_void;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    symbols: Sidebar,
    keys: [(usize, usize); 6],
    header_calls: [usize; 2],
    factory: Factory,
    icons: Option<[Option<u16>; 6]>,
}
struct Config {
    prepared: Prepared,
    render: Render,
    header: Header,
    normalize: Normalize,
    getter: Getter,
    construct: Construct,
    frame: Frame,
}
static CONFIG: OnceLock<Config> = OnceLock::new();
static READY: AtomicBool = AtomicBool::new(false);

/// Accept only successful current-image discovery. No native callback, allocation or constructor
/// runs here. Each supplied icon has an independent current-image proof. A missing glyph borrows
/// an ordinary native row's icon with the validated native callback vtable.
pub(crate) fn prepare(
    image: &Image<'_>,
    symbols: Sidebar,
    icons: Option<[Option<u16>; 6]>,
) -> Result<Prepared, String> {
    let a = symbols.render_abi;
    let g = symbols.geometry;
    if image.pointer_width != 8
        || a.arguments != 5
        || a.return_bytes != 32
        || a.context_argument != 5
        || a.window_argument != 4
        || a.auxiliary_argument != 3
        || a.context_bytes != size_of::<RawContext>()
        || a.context_app_offset != 0
        || a.context_weak_offset != 8
        || g.metadata_bytes != 24
        || g.present_offset != 0
        || g.index_offset != 8
        || g.page_offset != 16
        || g.mode_offset != 17
        || g.some_tag != 1
        || g.none_tag != 0
        || g.metadata_argument != 8
        || g.items_vec_argument != 5
        || g.constructor_arguments != 7
        || g.frame_arguments != 10
        || a.construct_window_argument != 6
        || a.construct_app_argument != 7
        || a.frame_window_argument != 9
        || a.frame_app_argument != 10
        || symbols.native_comparison.virtual_selection_mode != 2
        || symbols.construct.dispatch_pointer != symbols.frame.dispatch_pointer
    {
        return Err("official sidebar runtime ABI proof is incomplete".into());
    }
    for (site, target) in [
        (a.call, symbols.render),
        (symbols.header_call, symbols.header),
        (symbols.native_comparison.call, g.normalize_page),
    ] {
        check_direct(image, site, target)?;
    }
    for boundary in [symbols.construct, symbols.frame] {
        check_indirect(image, boundary.call, boundary.dispatch_pointer)?;
    }
    // One ordinary group-loop header and the separately emitted utility header belong to the
    // already proved render. Derive the latter from its source descriptor, without another scan.
    let (begin, end) = image
        .function_bounds(symbols.render)
        .filter(|&(begin, end)| begin == symbols.render && end > begin)
        .ok_or("official sidebar render bounds unavailable")?;
    let body = x86::disasm(
        image
            .read(begin, end - begin)
            .ok_or("official sidebar render body unavailable")?,
        begin,
        usize::MAX,
    );
    let calls: Vec<_> = body
        .iter()
        .enumerate()
        .filter(|(_, line)| line.text.starts_with("call ") && line.target == Some(symbols.header))
        .collect();
    if calls.len() != 2
        || !calls
            .iter()
            .any(|(_, line)| line.addr == symbols.header_call)
    {
        return Err("official sidebar header call family changed".into());
    }
    let (utility_index, utility) = calls
        .iter()
        .find(|(_, line)| line.addr != symbols.header_call)
        .ok_or("official sidebar utility header absent")?;
    if !body[utility_index.saturating_sub(4)..*utility_index]
        .iter()
        .any(|line| {
            line.text.starts_with("lea rdx,[")
                && line.target == Some(symbols.group_table + 5 * 0x40)
        })
    {
        return Err("official sidebar utility header source changed".into());
    }
    let header_calls = [symbols.header_call, utility.addr];
    for &site in &header_calls {
        check_direct(image, site, symbols.header)?;
    }
    let mut keys = [(0, 0); 6];
    for (group, key) in keys.iter_mut().enumerate() {
        let at = symbols.group_table + group * 0x40;
        *key = (
            image
                .read_usize(at + 8)
                .ok_or("official header key pointer absent")?,
            image
                .read_usize(at + 16)
                .ok_or("official header key length absent")?,
        );
        if key.0 == 0 || key.1 == 0 || key.1 > 128 || image.read(key.0, key.1).is_none() {
            return Err("official header source identity is invalid".into());
        }
    }
    // SAFETY: this operation only validates layouts and binds proven function addresses.
    let factory = unsafe { Factory::from_validated(&symbols) }?;
    Ok(Prepared {
        symbols,
        keys,
        header_calls,
        factory,
        icons,
    })
}

fn check_direct(image: &Image<'_>, site: usize, target: usize) -> Result<(), String> {
    let call = image
        .read(site, 5)
        .ok_or("official sidebar direct call unmapped")?;
    if call[0] != 0xe8 || x86::call_target(image, call, site) != Some((5, target)) {
        return Err("official sidebar direct call changed".into());
    }
    Ok(())
}
fn check_indirect(image: &Image<'_>, site: usize, slot: usize) -> Result<(), String> {
    let call = image
        .read(site, 6)
        .ok_or("official sidebar dispatch call unmapped")?;
    let found = site.checked_add(6).and_then(|next| {
        next.checked_add_signed(i32::from_le_bytes(call[2..6].try_into().unwrap()) as isize)
    });
    if call[..2] != [0xff, 0x15] || found != Some(slot) || image.read(slot, 8).is_none() {
        return Err("official sidebar dispatch slot changed".into());
    }
    Ok(())
}

/// Preserve RAX and every native argument/stack slot when CFG receives an unexpected method.
/// R11 and flags are volatile. The following absolute jump (supplied by Image) enters Rust only
/// for the exact publication-proven method; the fallback remains the original CFG dispatcher.
fn dispatch_prefix(method: usize, dispatcher: usize) -> Vec<u8> {
    let mut prefix = vec![0x49, 0xbb]; // mov r11, method
    prefix.extend(method.to_le_bytes());
    prefix.extend([0x4c, 0x39, 0xd8, 0x74, 14]); // cmp rax,r11; je past fallback
    prefix.extend([0xff, 0x25, 0, 0, 0, 0]);
    prefix.extend(dispatcher.to_le_bytes());
    prefix
}

fn header_prefix(footer: bool) -> [u8; 6] {
    let mut prefix = [0x41, 0xb8, 0, 0, 0, 0]; // mov r8d, source-kind
    prefix[2..].copy_from_slice(&u32::from(footer).to_le_bytes());
    prefix
}

/// Publish originals before the first patch and READY only after every patch succeeds. The caller
/// must prepare/publish the owned controller and GPUI builders and attach navigation/title/page
/// adapters in the same suspended pre-entry transaction. A partial failure must abort startup;
/// while READY is false every installed thunk merely forwards its proven original method.
/// # Safety
/// Live image, native modules and this code stay mapped for process life. Exclude all execution
/// and competing call/slot writers for the complete transaction. This function invokes no host UI.
pub(crate) unsafe fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    if CONFIG.get().is_some() {
        return Err("official sidebar already published".into());
    }
    let s = &prepared.symbols;
    for (site, target) in [
        (s.render_abi.call, s.render),
        (s.header_call, s.header),
        (s.native_comparison.call, s.geometry.normalize_page),
    ] {
        check_direct(image, site, target)?;
    }
    for &site in &prepared.header_calls {
        check_direct(image, site, s.header)?;
    }
    for b in [s.construct, s.frame] {
        check_indirect(image, b.call, b.dispatch_pointer)?;
    }
    let dispatcher = image
        .read_usize(s.construct.dispatch_pointer)
        .filter(|&p| p != 0)
        .ok_or("official sidebar CFG dispatcher unavailable")?;
    // The loader may publish a guard in an executable system mapping outside PE sections.
    // Validate its live protection while preserving the original native dispatcher semantics.
    if !crate::native_code::executable_pointer(dispatcher) {
        return Err("official sidebar CFG dispatcher mapping is not executable".into());
    }
    // SAFETY: every typed target comes from successful immutable locator proof. The dispatcher
    // is deliberately never cast to a method; island prefixes guard the RAX-carried method.
    let config = unsafe {
        Config {
            render: std::mem::transmute::<usize, Render>(s.render),
            header: std::mem::transmute::<usize, Header>(s.header),
            normalize: std::mem::transmute::<usize, Normalize>(s.geometry.normalize_page),
            getter: std::mem::transmute::<usize, Getter>(s.publication.getter),
            construct: std::mem::transmute::<usize, Construct>(s.publication.construct),
            frame: std::mem::transmute::<usize, Frame>(s.publication.frame),
            prepared,
        }
    };
    CONFIG
        .set(config)
        .map_err(|_| "official sidebar publication raced")?;
    let s = &CONFIG.get().unwrap().prepared.symbols;
    for (site, original, detour) in [
        (s.render_abi.call, s.render, render as *const () as usize),
        (
            s.native_comparison.call,
            s.geometry.normalize_page,
            normalize as *const () as usize,
        ),
    ] {
        // SAFETY: exact direct call validated above; caller excludes execution and pins targets.
        let target = unsafe { image.hook_call(site, &[], detour) }.map_err(|e| e.to_string())?;
        if target != original {
            return Err("official sidebar original call changed".into());
        }
    }
    for (kind, &site) in CONFIG
        .get()
        .unwrap()
        .prepared
        .header_calls
        .iter()
        .enumerate()
    {
        // SAFETY: both exact render-owned calls have proved static group descriptor provenance.
        // Header reads only RCX/RDX. R8 is volatile and unused at the two-argument native entry.
        let target = unsafe {
            image.hook_call(
                site,
                &header_prefix(kind == 1),
                header as *const () as usize,
            )
        }
        .map_err(|e| e.to_string())?;
        if target != s.header {
            return Err("official sidebar header target changed".into());
        }
    }
    for (b, method, detour) in [
        (
            s.construct,
            s.publication.construct,
            construct as *const () as usize,
        ),
        (s.frame, s.publication.frame, frame as *const () as usize),
    ] {
        let prefix = dispatch_prefix(method, dispatcher);
        // SAFETY: the original native CFG slot supplies the validated executable dispatcher;
        // its native lifetime is unchanged. The exact method
        // enters the typed thunk and every other RAX value tail-forwards with arguments intact.
        let target = unsafe {
            image.hook_indirect_call_checked(
                b.call,
                b.dispatch_pointer,
                dispatcher,
                &prefix,
                detour,
            )
        }
        .map_err(|e| e.to_string())?;
        if target != dispatcher {
            return Err("official sidebar CFG dispatcher changed".into());
        }
    }
    READY.store(true, Ordering::Release);
    Ok(())
}

#[derive(Clone)]
struct HeaderObservation {
    group: usize,
    text: String,
    footer: bool,
}
struct Scope {
    context: *mut RawContext,
    native_page: u8,
    selected: Option<Tab>,
    service: bool,
    headers: Vec<HeaderObservation>,
    invalid: bool,
    insertion: Option<Insertion>,
    constructed: bool,
    framed: bool,
}
thread_local! { static SCOPES: RefCell<Vec<Scope>> = const { RefCell::new(Vec::new()) }; }
struct ScopeGuard {
    depth: usize,
}
impl ScopeGuard {
    fn push(scope: Scope) -> Option<Self> {
        SCOPES.with(|stack| {
            let mut stack = stack.try_borrow_mut().ok()?;
            let depth = stack.len();
            stack.push(scope);
            Some(Self { depth })
        })
    }
}
impl Drop for ScopeGuard {
    fn drop(&mut self) {
        SCOPES.with(|stack| {
            if let Ok(mut stack) = stack.try_borrow_mut() {
                stack.truncate(self.depth);
            }
        });
    }
}
fn current<R>(read: impl FnOnce(&Scope) -> R) -> Option<R> {
    SCOPES.with(|stack| Some(read(stack.try_borrow().ok()?.last()?)))
}
fn change<R>(write: impl FnOnce(&mut Scope) -> R) -> Option<R> {
    SCOPES.with(|stack| Some(write(stack.try_borrow_mut().ok()?.last_mut()?)))
}
fn contained<R>(f: impl FnOnce() -> R) -> Option<R> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

/// Read only during this exact original sidebar call. No borrowed Context escapes the closure.
pub(crate) fn selected_in_render() -> Option<Tab> {
    current(|scope| {
        if scope.service && !scope.invalid {
            scope.selected
        } else {
            None
        }
    })
    .flatten()
}

unsafe fn service_current(c: &Config, context: &RawContext) -> bool {
    // SAFETY: the proven getter checks native Once state and returns a borrowed immutable table.
    let table = unsafe { (c.getter)(context.app) };
    let s = &c.prepared.symbols;
    let expected = s
        .publication
        .root_record
        .checked_add(s.publication.table_offset);
    if table.is_null() || expected != Some(table as usize) {
        return false;
    }
    // SAFETY: equality above identifies the current-image publication record and its proven slots.
    unsafe {
        table
            .add(s.construct.method_offset)
            .cast::<usize>()
            .read_unaligned()
            == s.publication.construct
            && table
                .add(s.frame.method_offset)
                .cast::<usize>()
                .read_unaligned()
                == s.publication.frame
    }
}

unsafe extern "C" fn render(
    out: *mut c_void,
    native_self: *mut c_void,
    auxiliary: *mut c_void,
    window: *mut c_void,
    context: *mut RawContext,
) -> *mut c_void {
    let c = CONFIG
        .get()
        .expect("sidebar originals published before patch");
    if !READY.load(Ordering::Acquire) || context.is_null() || native_self.is_null() {
        // SAFETY: exact five-argument original, including untouched auxiliary and borrowed Context.
        return unsafe { (c.render)(out, native_self, auxiliary, window, context) };
    }
    let guard = contained(|| {
        // SAFETY: locator proves Self/page and the live Context throughout this synchronous call.
        let native_page = unsafe {
            native_self
                .cast::<u8>()
                .add(c.prepared.symbols.page_offset)
                .read()
        };
        let context_ref = unsafe { &*context };
        let service = unsafe { service_current(c, context_ref) };
        let selected = settings_official_runtime::selected(context_ref, native_page);
        ScopeGuard::push(Scope {
            context,
            native_page,
            selected,
            service,
            headers: Vec::new(),
            invalid: false,
            insertion: None,
            constructed: false,
            framed: false,
        })
    })
    .flatten();
    // SAFETY: no RefCell borrow survives into native code; guard permits properly nested renders.
    let result = unsafe { (c.render)(out, native_self, auxiliary, window, context) };
    if guard.is_some() {
        let refused = current(|s| {
            s.selected.is_some() && (!s.service || s.invalid || !s.constructed || !s.framed)
        })
        .unwrap_or(true);
        // Clear after the original call so reentrant notification cannot reuse partial build state.
        drop(guard);
        if refused {
            // SAFETY: Context is still borrowed by our original native caller on this UI thread.
            unsafe { settings_official_runtime::revoke_and_notify(&*context) };
        }
    }
    result
}

unsafe extern "C" fn normalize(page: u8) -> u8 {
    let c = CONFIG
        .get()
        .expect("sidebar normalization original published");
    // SAFETY: the native normalizer receives the real native enum, never the transient marker.
    let original = unsafe { (c.normalize)(page) };
    if READY.load(Ordering::Acquire) && selected_in_render().is_some() {
        c.prepared.symbols.native_comparison.marker
    } else {
        original
    }
}

/// Decode only initialized native string fields/text, including compact text. Never compare the
/// padded SharedString representation or create a Rust reference to a foreign complete RawItem.
unsafe fn text(string: *const u8) -> Option<String> {
    // SAFETY: caller identifies an initialized native SharedString variant.
    let tag = unsafe { string.read() };
    let (pointer, length) = match tag {
        0..=0x17 => (unsafe { string.add(1) }, usize::from(tag)),
        0x18 | 0x19 => {
            let p = unsafe { string.add(8).cast::<*const u8>().read_unaligned() };
            let n = unsafe { string.add(16).cast::<usize>().read_unaligned() };
            (if tag == 0x19 { p.wrapping_add(16) } else { p }, n)
        }
        _ => return None,
    };
    if pointer.is_null() || length > 1024 {
        return None;
    }
    // SAFETY: native string owns these length-bounded initialized text bytes during observation.
    std::str::from_utf8(unsafe { std::slice::from_raw_parts(pointer, length) })
        .ok()
        .map(str::to_owned)
}

unsafe extern "C" fn header(out: *mut RawItem, descriptor: *const u8, kind: u32) -> *mut RawItem {
    let c = CONFIG.get().expect("sidebar header original published");
    // Observe source identity before its localized descriptor is consumed; only +8/+16 are read.
    let group = if READY.load(Ordering::Acquire) && !descriptor.is_null() {
        contained(|| {
            let key = unsafe {
                (
                    descriptor.add(8).cast::<usize>().read_unaligned(),
                    descriptor.add(16).cast::<usize>().read_unaligned(),
                )
            };
            c.prepared
                .keys
                .iter()
                .position(|&candidate| candidate == key)
        })
        .flatten()
    } else {
        None
    };
    // SAFETY: unchanged native header conversion owns the input/output according to its proof.
    let result = unsafe { (c.header)(out, descriptor) };
    if READY.load(Ordering::Acquire) && current(|s| s.service).unwrap_or(false) {
        let observation = contained(|| {
            let group = group?;
            if out.is_null() {
                return None;
            }
            let tag = unsafe { out.cast::<u32>().read_unaligned() };
            let h = c.prepared.symbols.header_divider;
            if tag != h.header_tag && tag != h.alternate_header_tag {
                return None;
            }
            let text = unsafe { text(out.cast::<u8>().add(h.label_offset)) }?;
            Some(HeaderObservation {
                group,
                text,
                footer: kind == 1,
            })
        })
        .flatten();
        change(|scope| match observation {
            Some(observation)
                if kind <= 1
                    && scope.headers.len() < 7
                    && scope.headers.last().is_none_or(|last| !last.footer)
                    && (if observation.footer {
                        observation.group == 5
                    } else {
                        scope
                            .headers
                            .last()
                            .is_none_or(|last| last.group < observation.group)
                    }) =>
            {
                scope.headers.push(observation)
            }
            None if group.is_none() => {} // Preserve headers outside the six source groups.
            _ => scope.invalid = true,
        });
    }
    result
}

/// Native header calls and the final Vec preserve source order. Match successive observations
/// rather than treating translated text as a unique identity: Developer and the Logout footer
/// legitimately share group5's descriptor and label. Unknown headers remain in their native slots.
fn header_insertion(
    headers: &[HeaderObservation],
    native: &[(usize, String)],
    position: Position,
    native_len: usize,
) -> Option<usize> {
    let mut native = native.iter();
    let mut groups = Vec::new();
    let mut footer = None;
    for observation in headers {
        let &(row, _) = native.find(|(_, label)| *label == observation.text)?;
        if row >= native_len || footer.is_some() {
            return None;
        }
        if observation.footer {
            if observation.group != 5 {
                return None;
            }
            footer = Some(row);
        } else {
            groups.push((row, observation.group));
        }
    }
    if position == Position::Bottom {
        return footer;
    }
    // The loop's group5 is the next visible group for placement. Only substitute the footer
    // when filtering removed that loop group, as shared policy accepts one identity per group.
    if !groups.iter().any(|&(_, group)| group == 5) {
        if let Some(row) = footer {
            groups.push((row, 5));
        }
    }
    settings_navigation::insertion_at(&groups, position, native_len)
}

unsafe fn adapt(c: &Config, items: *mut RawVec, app: *mut c_void) -> Option<Insertion> {
    let (context, selected, headers, eligible) = current(|s| {
        (
            s.context,
            s.selected,
            s.headers.clone(),
            s.service && !s.invalid && !s.constructed,
        )
    })?;
    if !eligible || items.is_null() {
        return None;
    }
    // SAFETY: this constructor's fifth argument exclusively owns the native Item Vec.
    let items = unsafe { &mut *items };
    if items.len > items.cap
        || items.len > 248
        || items.ptr.is_null()
        || !(items.ptr as usize).is_multiple_of(align_of::<RawItem>())
        || items.cap > isize::MAX as usize / size_of::<RawItem>()
        || context.is_null()
        || unsafe { (*context).app } != app
    {
        return None;
    }
    let s = &c.prepared.symbols;
    let h = s.header_divider;
    let mut native_headers = Vec::new();
    let mut fallback_icon = None;
    for row in 0..items.len {
        // SAFETY: inspect initialized fields by variant, never the whole foreign enum payload.
        let item = unsafe { items.ptr.add(row).cast::<u8>() };
        let tag = unsafe { item.cast::<u32>().read_unaligned() };
        if tag == h.header_tag || tag == h.alternate_header_tag {
            let Some(label) = (unsafe { text(item.add(h.label_offset)) }) else {
                continue;
            };
            native_headers.push((row, label));
        } else if tag == s.ordinary_row.tag {
            let vtable = unsafe {
                item.add(s.ordinary_row.callback_vtable_offset)
                    .cast::<usize>()
                    .read_unaligned()
            };
            if vtable == s.callback_vtable {
                fallback_icon = Some(unsafe {
                    item.add(s.ordinary_row.icon_offset)
                        .cast::<u16>()
                        .read_unaligned()
                });
            }
        }
        // Selected tag4 wrappers are intentionally opaque. Comparison suppression above prevents
        // their construction for a virtual route; native selections and every native row remain.
    }
    let at = header_insertion(&headers, &native_headers, sidebar::position(), items.len)?;
    let [Some(main), Some(plugins), Some(themes), Some(updater), Some(cloud), Some(backup)] = c
        .prepared
        .icons
        .unwrap_or_default()
        .map(|glyph| glyph.or(fallback_icon))
    else {
        return None;
    };
    let icons = [main, plugins, themes, updater, cloud, backup];
    // Build every callback/Item before mutation; Factory owns rollback for any refusal.
    // SAFETY: live scoped Context, same App/image, validated icon and native host allocator.
    let section = unsafe {
        c.prepared.factory.section(selected, icons, |tab| {
            settings_official_runtime::callback_from_context(&*context, tab)
        })
    }?;
    // SAFETY: constructor exclusively transfers this validated Vec, and Section owns all new rows.
    unsafe { section.insert(items, at) }.ok()
}

unsafe extern "C" fn construct(
    out: *mut c_void,
    native_self: *mut c_void,
    auxiliary: *mut c_void,
    first: *mut RawVec,
    items: *mut RawVec,
    window: *mut c_void,
    app: *mut c_void,
) -> *mut c_void {
    let c = CONFIG
        .get()
        .expect("sidebar constructor original published");
    if READY.load(Ordering::Acquire) && current(|s| s.service).unwrap_or(false) {
        // SAFETY: guarded RAX and locator establish the exact seven-argument Vec consumer ABI.
        let insertion = contained(|| unsafe { adapt(c, items, app) }).flatten();
        change(|scope| {
            scope.constructed = true;
            scope.insertion = insertion;
            scope.invalid |= insertion.is_none();
        });
    }
    // SAFETY: call the proven actual method, never the CFG dispatcher as a typed function.
    unsafe { (c.construct)(out, native_self, auxiliary, first, items, window, app) }
}

unsafe fn rebase(
    selection: *const u8,
    insertion: Insertion,
    selected: Option<Tab>,
    native_page: u8,
    mode: u8,
) -> Option<[MaybeUninit<u8>; 24]> {
    if selection.is_null() {
        return None;
    }
    // SAFETY: Option's tag is initialized even when its inactive payload is not.
    let present = unsafe { selection.cast::<usize>().read_unaligned() };
    let native_index = match present {
        0 => None,
        1 => Some(unsafe { selection.add(8).cast::<usize>().read_unaligned() }),
        _ => return None,
    };
    let index = insertion.selected_row(native_index, selected);
    if present == 1 && selected.is_none() && index.is_none() {
        return None;
    }
    let mut output = [MaybeUninit::<u8>::uninit(); 24];
    // SAFETY: bytewise opaque copy preserves native padding without asserting it is initialized.
    unsafe {
        ptr::copy_nonoverlapping(selection.cast::<MaybeUninit<u8>>(), output.as_mut_ptr(), 24)
    };
    if let Some(index) = index {
        let p = output.as_mut_ptr().cast::<u8>();
        // SAFETY: initialize fields that become active. A native Some preserves its page/mode.
        unsafe {
            p.cast::<usize>().write_unaligned(1);
            p.add(8).cast::<usize>().write_unaligned(index);
            if selected.is_some() {
                p.add(16).write(native_page);
                p.add(17).write(mode);
            }
        }
    }
    Some(output)
}

unsafe extern "C" fn frame(
    out: *mut c_void,
    a2: *mut c_void,
    a3: *mut c_void,
    a4: usize,
    a5: usize,
    a6: *mut c_void,
    height: f32,
    selection: *const u8,
    window: *mut c_void,
    app: *mut c_void,
) -> *mut c_void {
    let c = CONFIG.get().expect("sidebar frame original published");
    let rebased = if READY.load(Ordering::Acquire) {
        contained(|| {
            let (insertion, selected, page, context) =
                current(|s| (s.insertion, s.selected, s.native_page, s.context))?;
            if context.is_null() || unsafe { (*context).app } != app {
                return None;
            }
            // SAFETY: exact eighth borrowed selection argument; None payload remains unread.
            unsafe {
                rebase(
                    selection,
                    insertion?,
                    selected,
                    page,
                    c.prepared.symbols.native_comparison.virtual_selection_mode,
                )
            }
        })
        .flatten()
    } else {
        None
    };
    if current(|s| s.insertion.is_some()).unwrap_or(false) {
        change(|s| {
            s.framed = rebased.is_some();
            s.invalid |= rebased.is_none();
        });
    }
    let pointer = rebased
        .as_ref()
        .map_or(selection, |bytes| bytes.as_ptr().cast());
    // SAFETY: the actual proven method consumes the unchanged native args and a synchronous
    // borrowed selection record; its local opaque copy lives through the entire native call.
    unsafe { (c.frame)(out, a2, a3, a4, a5, a6, height, pointer, window, app) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_borrows_and_inactive_selection_payload_remain_local() {
        let scope = |selected| Scope {
            context: ptr::null_mut(),
            native_page: 24,
            selected,
            service: true,
            headers: Vec::new(),
            invalid: false,
            insertion: None,
            constructed: false,
            framed: false,
        };
        let outer = ScopeGuard::push(scope(Some(Tab::Plugins))).unwrap();
        {
            let _inner = ScopeGuard::push(scope(Some(Tab::Themes))).unwrap();
            assert_eq!(selected_in_render(), Some(Tab::Themes));
        }
        assert_eq!(selected_in_render(), Some(Tab::Plugins));
        drop(outer);
        assert_eq!(selected_in_render(), None);
        // Developer/PhoenixDev can retain loop group5, followed by the same localized footer.
        // Below Activity uses the loop group; Bottom must still use the final footer.
        let headers = [
            HeaderObservation {
                group: 3,
                text: "Activity".into(),
                footer: false,
            },
            HeaderObservation {
                group: 5,
                text: "Utility".into(),
                footer: false,
            },
            HeaderObservation {
                group: 5,
                text: "Utility".into(),
                footer: true,
            },
        ];
        let native_headers = [
            (2, "Activity".into()),
            (6, "Utility".into()),
            (8, "Other native header".into()),
            (10, "Utility".into()),
        ];
        assert_eq!(
            header_insertion(&headers, &native_headers, Position::BelowActivity, 12),
            Some(6)
        );
        assert_eq!(
            header_insertion(&headers, &native_headers, Position::Bottom, 12),
            Some(10)
        );
        assert_eq!(header_prefix(false), [0x41, 0xb8, 0, 0, 0, 0]);
        assert_eq!(header_prefix(true), [0x41, 0xb8, 1, 0, 0, 0]);
        let mut none = [MaybeUninit::<u8>::uninit(); 24];
        // SAFETY: initialize only None tag. The test deliberately leaves inactive payload unset.
        unsafe {
            none.as_mut_ptr().cast::<usize>().write_unaligned(0);
        }
        let insertion = Insertion::new(3, 10).unwrap();
        let virtual_selection =
            unsafe { rebase(none.as_ptr().cast(), insertion, Some(Tab::Themes), 24, 2) }.unwrap();
        let p = virtual_selection.as_ptr().cast::<u8>();
        // SAFETY: rebase initialized each of these active Some fields, without reading None data.
        unsafe {
            assert_eq!(p.cast::<usize>().read_unaligned(), 1);
            assert_eq!(p.add(8).cast::<usize>().read_unaligned(), 6);
            assert_eq!(p.add(16).read(), 24);
            assert_eq!(p.add(17).read(), 2);
        }
        let mut native = [0u8; 24];
        native[..8].copy_from_slice(&1usize.to_le_bytes());
        native[8..16].copy_from_slice(&7usize.to_le_bytes());
        native[16] = 24;
        native[17] = 1;
        let rebased = unsafe { rebase(native.as_ptr(), insertion, None, 24, 2) }.unwrap();
        let p = rebased.as_ptr().cast::<u8>();
        unsafe {
            assert_eq!(p.add(8).cast::<usize>().read_unaligned(), 15);
            assert_eq!(p.add(16).read(), 24);
            assert_eq!(p.add(17).read(), 1);
        }
        let prefix = dispatch_prefix(0x1234, 0x5678);
        assert_eq!(&prefix[10..15], &[0x4c, 0x39, 0xd8, 0x74, 14]);
        assert_eq!(&prefix[21..29], &0x5678usize.to_le_bytes());
    }
}

