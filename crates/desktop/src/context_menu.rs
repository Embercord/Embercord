//! Shared native message menu hook, adapted from Sunbird (MIT).
//! See THIRD_PARTY_NOTICES.md. Contributors retain owned action data only while the menu lives.
#[path = "context_menu_official.rs"]
pub(crate) mod official;
#[cfg(target_arch = "x86_64")]
pub(crate) mod checkmark;
#[cfg(target_arch = "x86_64")]
pub(crate) mod popup;

use crate::gpui::{self, RcFnVtbl, Scratch, SharedString};
use phoenix_hook::image::Image;
use phoenix_sigs::desktop::{self, MenuLayout, layout};
use std::{
    collections::HashSet,
    ffi::c_void,
    marker::PhantomData,
    ptr,
    sync::{Mutex, OnceLock, PoisonError},
};
#[repr(C)]
pub struct RawMenuVec {
    cap: usize,
    ptr: *mut c_void,
    len: usize,
}
type Item = Scratch<{ layout::SCRATCH_CAP }>;
type Build = unsafe extern "C" fn(
    *mut RawMenuVec,
    *const c_void,
    usize,
    usize,
    u64,
    u64,
    u64,
    u64,
) -> *mut RawMenuVec;
type Props = unsafe extern "C" fn(*mut u8, *const SharedString, u8, u8) -> *mut u8;
type Id = unsafe extern "C" fn(*mut Item, *mut Item, *const u8, usize) -> *mut Item;
type Push = unsafe extern "C" fn(*mut RawMenuVec, *mut Item);
struct Symbols {
    original: Build,
    message: usize,
    id: usize,
    props: Props,
    with_id: Id,
    push: Push,
    layout: MenuLayout,
}
// SAFETY: only static native function addresses and validated offsets.
unsafe impl Send for Symbols {}
unsafe impl Sync for Symbols {}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
/// The selected native Message is borrowed only during contribution construction, before the
/// original menu builder consumes it. This type exposes owned copies, never its native pointer.
pub struct MessageMenuContext<'a> {
    message: *const u8,
    retained: Option<&'a str>,
    id: u64,
    channel: Option<u64>,
    content_available: bool,
    _borrow: PhantomData<&'a c_void>,
}
impl MessageMenuContext<'_> {
    pub(crate) fn retained(&self) -> bool {
        self.retained.is_some()
    }
    pub fn message_id(&self) -> u64 {
        self.id
    }
    pub fn channel_id(&self) -> Option<u64> {
        self.channel
    }
    pub fn content(&self) -> Option<String> {
        if let Some(text) = self.retained {
            return Some(text.to_owned());
        }
        if !self.content_available {
            return None;
        }
        // SAFETY: only this hook constructs the scope, while the original selected Message lives.
        unsafe { crate::message::content(self.message, self.message_id()) }
    }
}
type Action = Box<dyn Fn(*mut c_void, *mut c_void)>;
/// One owned native menu action. The native menu owns the Rust closure and releases it on drop.
/// Callback Window/App pointers are live only for that synchronous UI callback; never retain them.
pub struct Contribution {
    id: &'static str,
    label: Label,
    action: Action,
    danger: bool,
    #[cfg(target_arch = "x86_64")]
    check: Option<(&'static checkmark::Prepared, bool)>,
}
enum Label {
    Static(&'static str),
    Owned(String),
}
impl Label {
    fn as_str(&self) -> &str {
        match self {
            Self::Static(s) => s,
            Self::Owned(s) => s,
        }
    }
}
impl Contribution {
    pub fn action(
        id: &'static str,
        label: impl Into<String>,
        action: impl Fn(*mut c_void, *mut c_void) + 'static,
    ) -> Self {
        Self {
            id,
            label: Label::Owned(label.into()),
            action: Box::new(action),
            danger: false,
            #[cfg(target_arch = "x86_64")]
            check: None,
        }
    }
    /// A process-lifetime literal can use the native static-string variant without allocation.
    pub fn action_static(
        id: &'static str,
        label: &'static str,
        action: impl Fn(*mut c_void, *mut c_void) + 'static,
    ) -> Self {
        Self {
            id,
            label: Label::Static(label),
            action: Box::new(action),
            danger: false,
            #[cfg(target_arch = "x86_64")]
            check: None,
        }
    }
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn checkbox(mut self, layout: &'static checkmark::Prepared, checked: bool) -> Self {
        self.check = Some((layout, checked));
        self
    }
    /// Presentation only. This never grants authorization to run an action.
    pub fn danger(mut self) -> Self {
        self.danger = true;
        self
    }
}
pub type Contributor = for<'a> fn(&MessageMenuContext<'a>) -> Vec<Contribution>;
#[derive(Clone, Copy)]
struct Registration {
    id: &'static str,
    contribute: Contributor,
    retained: bool,
}
static CONTRIBUTORS: Mutex<Vec<Registration>> = Mutex::new(Vec::new());
/// Register once by stable plugin/service ID. Re-registering the same function is idempotent;
/// another function under the same ID is rejected rather than installing a competing hook.
pub fn register(id: &'static str, contribute: Contributor) -> bool {
    register_for(id, contribute, false)
}

/// Only local operations that remain meaningful after deletion may opt in.
pub(crate) fn register_including_retained(id: &'static str, contribute: Contributor) -> bool {
    register_for(id, contribute, true)
}

fn register_for(id: &'static str, contribute: Contributor, retained: bool) -> bool {
    if id.is_empty() {
        return false;
    }
    let mut entries = CONTRIBUTORS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(existing) = entries.iter().find(|r| r.id == id) {
        return existing.retained == retained
            && std::ptr::fn_addr_eq(existing.contribute, contribute);
    }
    entries.push(Registration {
        id,
        contribute,
        retained,
    });
    true
}
struct Callback {
    action: Action,
}
static CLICK: RcFnVtbl = RcFnVtbl {
    drop_in_place: drop_callback as *const c_void,
    size: size_of::<Callback>(),
    align: align_of::<Callback>(),
    call_once: clicked as *const c_void,
    call_mut: clicked as *const c_void,
    call: clicked as *const c_void,
    extra: ptr::null(),
};
unsafe extern "C" fn drop_callback(data: *mut Callback) {
    // SAFETY: native Rc invokes its payload destructor exactly once before freeing its host block.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
        ptr::drop_in_place(data)
    }));
}
fn collect_contributions(
    context: &MessageMenuContext<'_>,
    contributors: &[Registration],
) -> Vec<Contribution> {
    let mut ids = HashSet::new();
    contributors
        .iter()
        .filter(|entry| !context.retained() || entry.retained)
        .flat_map(|r| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (r.contribute)(context)))
                .unwrap_or_default()
        })
        .filter(|item| !item.id.is_empty() && ids.insert(item.id))
        .collect()
}
fn contributions(context: &MessageMenuContext<'_>) -> Vec<Contribution> {
    let contributors = CONTRIBUTORS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    collect_contributions(context, &contributors)
}

/// Run the registered ordinary menu contributors with no native message or
/// text access. Only the private child process registers and invokes actions.
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) fn test_message_menu(channel: u64, id: u64) -> Vec<Contribution> {
    contributions(&MessageMenuContext {
        message: ptr::null(),
        retained: None,
        id,
        channel: Some(channel),
        content_available: false,
        _borrow: PhantomData,
    })
}

#[cfg(all(test, target_arch = "x86_64"))]
impl Contribution {
    pub(crate) fn test_description(&self) -> (&str, &str, bool) {
        (self.id, self.label.as_str(), self.danger)
    }

    pub(crate) fn test_local_history_action(self) {
        assert!(matches!(
            self.id,
            "ml-history" | "ml-remove-history" | "vc-ml-clear-channel"
        ));
        (self.action)(ptr::null_mut(), ptr::null_mut());
    }
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn retained_actions(channel: u64, id: u64, text: &str) -> Vec<Contribution> {
    contributions(&MessageMenuContext {
        message: ptr::null(),
        retained: Some(text),
        id,
        channel: Some(channel),
        content_available: false,
        _borrow: PhantomData,
    })
}

#[cfg(feature = "native-development-hooks")]
impl Contribution {
    pub(crate) fn presentation(&self) -> (&'static str, &str, bool) {
        (self.id, self.label.as_str(), self.danger)
    }

    pub(crate) fn activate(self, window: *mut c_void, app: *mut c_void) {
        (self.action)(window, app);
    }
}
unsafe extern "C" fn clicked(
    data: *const Callback,
    _: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    if data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: this native Rc retains the owned Rust action for the complete callback.
        unsafe { ((*data).action)(window, app) };
    }));
}
pub struct Prepared {
    menu: desktop::MessageContextMenu,
    prologue: desktop::Prologue,
}
pub fn prepare(image: &Image<'_>) -> Result<Prepared, String> {
    Ok(Prepared {
        menu: desktop::message_context_menu(image)?,
        prologue: desktop::Prologues::of(phoenix_hook::x86::Abi::of(image)).row,
    })
}
pub fn install(image: &Image<'static>) -> Result<(), String> {
    attach_prepared(image, prepare(image)?)
}
/// Consume validated addresses only; do not scan a host image after other hooks were written.
pub fn attach_prepared(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    if SYMBOLS.get().is_some() || official::claimed() {
        return Err("a shared message menu adapter already owns this surface".into());
    }
    let Prepared {
        menu,
        prologue: pro,
    } = prepared;
    // SAFETY: called during startup before application execution, using validated native ABI.
    let trampoline = unsafe {
        image.hook_entry(
            menu.build_fn,
            pro.pattern,
            pro.len,
            render as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    // SAFETY: the locator validates each function signature and all item offsets.
    let symbols = unsafe {
        Symbols {
            original: std::mem::transmute::<usize, Build>(trampoline),
            message: menu.msg_ptr_offset,
            id: menu.msg_id_offset,
            props: std::mem::transmute::<usize, Props>(menu.props_new),
            with_id: std::mem::transmute::<usize, Id>(menu.with_id),
            push: std::mem::transmute::<usize, Push>(menu.vec_push),
            layout: menu.layout,
        }
    };
    let _ = SYMBOLS.set(symbols);
    Ok(())
}
#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn render(
    out: *mut RawMenuVec,
    input: *const c_void,
    a2: usize,
    a3: usize,
    s0: u64,
    s1: u64,
    s2: u64,
    s3: u64,
) -> *mut RawMenuVec {
    let Some(s) = SYMBOLS.get() else {
        return out;
    };
    // Read before original consumes/drops its input. No message text or ID is logged.
    let contributions = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if input.is_null() {
            return Vec::new();
        }
        // SAFETY: MessageContextMenu owns its live input and Message; offsets are locator-validated.
        unsafe {
            let input = input.cast::<u8>();
            let id = input.add(s.id).cast::<u64>().read_unaligned();
            let message = input.add(s.message).cast::<*const u8>().read_unaligned();
            if message.is_null() {
                return Vec::new();
            }
            let context = MessageMenuContext {
                message,
                retained: None,
                id,
                channel: None,
                content_available: true,
                _borrow: PhantomData,
            };
            contributions(&context)
        }
    }))
    .unwrap_or_default();
    // SAFETY: all native arguments are forwarded unchanged.
    let result = unsafe { (s.original)(out, input, a2, a3, s0, s1, s2, s3) };
    if out.is_null() {
        return result;
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for contribution in contributions {
            let Some(allocation) =
                gpui::alloc_bytes(align_of::<usize>(), 16 + size_of::<Callback>())
            else {
                continue;
            };
            let at = &s.layout;
            let mut item = Item::zeroed();
            // SAFETY: native Rc header and initialized Rust payload match CLICK's validated layout.
            unsafe {
                allocation.cast::<usize>().write(1);
                allocation.add(8).cast::<usize>().write(1);
                allocation.add(16).cast::<Callback>().write(Callback {
                    action: contribution.action,
                });
            }
            item.put(0, at.action_tag);
            item.put(at.on_click_tag, 0u64);
            item.put(at.on_click, allocation.cast::<gpui::RcInner>());
            item.put(at.on_click + 8, &raw const CLICK);
            let label = SharedString::from_str(contribution.label.as_str());
            // SAFETY: native constructors move initialized host MenuItems in host-owned Vec storage.
            unsafe {
                (s.props)(item.as_mut_ptr().add(at.props), &raw const label, 0, 0);
                let mut next = Item::zeroed();
                (s.with_id)(
                    &raw mut next,
                    &raw mut item,
                    contribution.id.as_ptr(),
                    contribution.id.len(),
                );
                (s.push)(out, &raw mut next);
            }
        }
    }));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, mem::ManuallyDrop, rc::Rc};
    fn first(context: &MessageMenuContext<'_>) -> Vec<Contribution> {
        let id = context.message_id();
        vec![Contribution::action("a", "First", move |window, _| {
            // SAFETY: this test invokes only a local Rust action with its own initialized vector.
            unsafe { (*window.cast::<Vec<u64>>()).push(id) };
        })]
    }
    fn broken(_: &MessageMenuContext<'_>) -> Vec<Contribution> {
        panic!("synthetic contributor failure")
    }
    fn second(context: &MessageMenuContext<'_>) -> Vec<Contribution> {
        let id = context.message_id() + 1;
        vec![
            Contribution::action("a", "Duplicate", |_, _| {}).danger(),
            Contribution::action("b", "Second", move |window, _| {
                // SAFETY: same local synthetic callback input as first; no native app is accessed.
                unsafe { (*window.cast::<Vec<u64>>()).push(id) };
            })
            .danger(),
        ]
    }
    #[test]
    fn contributors_keep_order_isolate_failure_and_reject_duplicate_items() {
        let context = MessageMenuContext {
            message: ptr::null(),
            retained: None,
            id: 7,
            channel: None,
            content_available: true,
            _borrow: PhantomData,
        };
        let registrations = [
            Registration {
                id: "one",
                contribute: first,
                retained: false,
            },
            Registration {
                id: "broken",
                contribute: broken,
                retained: false,
            },
            Registration {
                id: "two",
                contribute: second,
                retained: true,
            },
        ];
        let contributions = collect_contributions(&context, &registrations);
        assert!(!contributions[0].danger);
        assert!(contributions[1].danger);
        assert_eq!(
            contributions.iter().map(|c| c.id).collect::<Vec<_>>(),
            ["a", "b"]
        );
        let mut calls = Vec::<u64>::new();
        for item in contributions {
            (item.action)((&raw mut calls).cast(), ptr::null_mut())
        }
        assert_eq!(calls, [7, 8]);
        let retained = MessageMenuContext {
            retained: Some("exact local body"),
            channel: Some(3),
            content_available: false,
            ..context
        };
        assert_eq!(retained.content().as_deref(), Some("exact local body"));
        assert_eq!(retained.message_id(), 7);
        assert_eq!(retained.channel_id(), Some(3));
        let items = collect_contributions(&retained, &registrations);
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|item| item.danger));
    }
    #[test]
    fn native_payload_drop_releases_its_owned_closure_data() {
        struct Marker(Rc<Cell<usize>>);
        impl Drop for Marker {
            fn drop(&mut self) {
                self.0.set(self.0.get() + 1)
            }
        }
        let drops = Rc::new(Cell::new(0));
        let marker = Marker(drops.clone());
        let mut payload = ManuallyDrop::new(Callback {
            action: Box::new(move |_, _| {
                let _ = &marker;
            }),
        });
        assert_eq!(drops.get(), 0);
        // SAFETY: this directly tests the actual native Rc payload destructor on one initialized,
        // manually-owned payload. No fake menu/native app or host allocation is involved.
        unsafe { drop_callback(&raw mut *payload) };
        assert_eq!(drops.get(), 1);
    }
}
