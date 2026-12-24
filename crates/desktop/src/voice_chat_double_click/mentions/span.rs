//! Leyline still lends the original action metadata at the selected text range.

use serde::{Deserialize, Serialize};
use super::{
    CHAT_MSG_TYPE, INLINE_ACTION, INLINE_CHANNEL,
    click::{BACKEND_FILE, rip_slot},
    data_address, inline_channel, locate,
};
use crate::{
    input,
    native_layout_read::{pinned, pinned_call, word},
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use std::{
    cell::Cell,
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Phoenix 2.0.102170 keeps every length and offset; only relocated data
/// operands differ. Both renderers and the callback must match one profile.
struct Profile {
    renderers: [Renderer; 2],
    borrowed: &'static str,
}

const PROFILES: [Profile; 2] = [
    // 2.0.101989
    Profile {
        renderers: [
            Renderer {
                anchor: 0x18884,
                body: (
                    0x19f04,
                    "396e0259050b27fafdd983cd0fb2d358ff2aa17185ab3c45bc37a425157f6c22",
                ),
                constructor_call: 0x5acd,
                constructor: "ef26337f8c82fc910f5e5e35118dede95aa7bcdf29851ba3d99b521e63b17c2d",
            },
            Renderer {
                anchor: 0x422f,
                body: (
                    0x46c3,
                    "9115a70bb24bbcbe8c9d6bf9665c7415ad6f18521f089dc00de654db8bdba85f",
                ),
                constructor_call: 0x3436,
                constructor: "0daa134c61fd821020f649bd280b2980e0de57bfb59f7bdd078824d97d861547",
            },
        ],
        borrowed: "b8b5229877392758df377bdbd71a780756776956b0261f89788c6b15baf21232",
    },
    // 2.0.102170
    Profile {
        renderers: [
            Renderer {
                anchor: 0x18884,
                body: (
                    0x19f04,
                    "e7e4a7a19567f531dc7b8acb5c6e9ff24bb06aa48b3a20a5ff6e7484d569b3b9",
                ),
                constructor_call: 0x5acd,
                constructor: "680da7a5b80180c53f2ba5f125c65112e7e086275520f7aa1d28b5606bb76fe6",
            },
            Renderer {
                anchor: 0x422f,
                body: (
                    0x46c3,
                    "95bb74a08a3c793f9af24398c0ed0245f4db42ef9b3d6a657e0a073d90b5edab",
                ),
                constructor_call: 0x3436,
                constructor: "27d7f2b06f312fe0854002a4a899bb35d9ffedf543b170bf811856ea51e067c8",
            },
        ],
        borrowed: "83862ad9febcee43fa68d9c4214b11cf9665322bd83e0ad45365b538fed9fd10",
    },
];
const BORROWED: usize = 0x111;
const ACTION_CALL: usize = 0xe4;

struct Renderer {
    anchor: usize,
    body: (usize, &'static str),
    constructor_call: usize,
    constructor: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::voice_chat_double_click) struct SpanPrepared {
    renderers: [usize; 2],
    stock_action: usize,
    callback: usize,
    cfg_slot: usize,
}

pub(in crate::voice_chat_double_click) fn prepare_span(
    scan: &ReferenceScan<'_, '_>,
) -> Result<SpanPrepared, String> {
    let markup = locate(scan)?;
    let source = scan.source_code_refs(BACKEND_FILE, 0x4873, 0xb);
    let mut last = Err("Leyline text range action did not validate".into());
    for p in &PROFILES {
        last = prepare_profile(scan, p, &source, markup.action_vtable);
        if last.is_ok() {
            break;
        }
    }
    last
}

fn prepare_profile(
    scan: &ReferenceScan<'_, '_>,
    p: &Profile,
    source: &[phoenix_hook::x86::CodeRef],
    stock_action: usize,
) -> Result<SpanPrepared, String> {
    let mut renderers = [0; 2];
    for (entry, renderer) in renderers.iter_mut().zip(&p.renderers) {
        let mut candidates = source.iter().filter(|reference| {
            reference.line.addr.checked_sub(reference.function) == Some(renderer.anchor)
                && span_callback(scan, reference.function, renderer).is_some()
        });
        *entry = candidates
            .next()
            .ok_or("Leyline text range action did not validate")?
            .function;
        if candidates.next().is_some() {
            return Err("multiple validated Leyline text range actions".into());
        }
    }
    validate_profile(scan, p, renderers, stock_action)
        .ok_or_else(|| "Leyline text renderers do not share their action continuation".into())
}

fn span_callback(scan: &ReferenceScan<'_, '_>, start: usize, renderer: &Renderer) -> Option<usize> {
    pinned(scan, start, renderer.body.0, renderer.body.1)?;
    let constructor = pinned_call(
        scan,
        start,
        renderer.constructor_call,
        0x14e,
        renderer.constructor,
    )?;
    // Both constructors publish a borrowed Fn and FnMut in the InteractiveText.
    let vtable = data_address(scan, constructor.checked_add(0xda)?)?;
    let callback = scan.read_usize(vtable.checked_add(0x28)?)?;
    (scan.read_usize(vtable.checked_add(0x20)?)? == callback).then_some(callback)
}

fn validate(
    scan: &ReferenceScan<'_, '_>,
    renderers: [usize; 2],
    stock_action: usize,
) -> Option<SpanPrepared> {
    PROFILES
        .iter()
        .find_map(|p| validate_profile(scan, p, renderers, stock_action))
}

fn validate_profile(
    scan: &ReferenceScan<'_, '_>,
    p: &Profile,
    renderers: [usize; 2],
    stock_action: usize,
) -> Option<SpanPrepared> {
    let callback = span_callback(scan, renderers[0], &p.renderers[0])?;
    if span_callback(scan, renderers[1], &p.renderers[1])? != callback {
        return None;
    }
    pinned(scan, callback, BORROWED, p.borrowed)?;
    // The pinned call supplies the range action's erased Rc pair to RDX only
    // after both native text indices matched this span and its tag was 0xff.
    let cfg_slot = rip_slot(scan, callback.checked_add(ACTION_CALL)?, &[0xff, 0x15])?;
    Some(SpanPrepared {
        renderers,
        stock_action,
        callback,
        cfg_slot,
    })
}

impl SpanPrepared {
    pub(in crate::voice_chat_double_click) fn verify(
        &self,
        image: &Image<'static>,
    ) -> Result<(), String> {
        let scan = ReferenceScan::legacy(image);
        if validate(&scan, self.renderers, self.stock_action) != Some(*self) {
            return Err("native text range action changed after preparation".into());
        }
        Ok(())
    }

    /// Native startup excludes execution until the original CFG target is published.
    pub(in crate::voice_chat_double_click) fn attach(
        &self,
        image: &Image<'static>,
    ) -> Result<(), String> {
        self.verify(image)?;
        let dispatcher = image
            .read_usize(self.cfg_slot)
            .filter(|&address| crate::native_code::executable_pointer(address))
            .ok_or("native text range CFG dispatcher unavailable")?;
        STOCK_ACTION
            .set(self.stock_action)
            .map_err(|_| "native text range action already attached")?;
        ORIGINAL_CFG.store(dispatcher, Ordering::Release);
        // SAFETY: the four borrowed native arguments and RAX target are proved
        // by the pinned call. The assembly bridge retains the original CFG.
        let previous = unsafe {
            image.hook_indirect_call_checked(
                self.callback + ACTION_CALL,
                self.cfg_slot,
                dispatcher,
                &[],
                embercord_mention_span as *const () as usize,
            )
        }
        .map_err(|error| error.to_string())?;
        if previous != dispatcher {
            return Err("native text range CFG dispatcher changed".into());
        }
        Ok(())
    }
}

static STOCK_ACTION: OnceLock<usize> = OnceLock::new();
static ORIGINAL_CFG: AtomicUsize = AtomicUsize::new(0);

// The target in RAX varies with the mapped native row callback. Pass that
// target as a fifth Win64 argument. Stock replay restores it and tail-jumps
// through the same CFG dispatcher. Neither helper uses the native stack slots.
core::arch::global_asm!(
    r#"
    .text
    .globl embercord_mention_span
    .seh_proc embercord_mention_span
embercord_mention_span:
    sub rsp,0x28
    .seh_stackalloc 0x28
    .seh_endprologue
    mov [rsp+0x20],rax
    call {span_click}
    add rsp,0x28
    ret
    .seh_endproc

    .globl embercord_mention_span_stock
embercord_mention_span_stock:
    mov rax,[rsp+0x28]
    jmp qword ptr [rip+{original_cfg}]
"#,
    span_click = sym span_click,
    original_cfg = sym ORIGINAL_CFG,
);

unsafe extern "system" {
    fn embercord_mention_span();
    fn embercord_mention_span_stock(
        handler: *const c_void,
        action: *const c_void,
        window: *mut c_void,
        app: *mut c_void,
        target: usize,
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct InlineRelay {
    channel: u64,
    window: usize,
    app: usize,
}

thread_local! {
    static INLINE_RELAY: Cell<Option<InlineRelay>> = const { Cell::new(None) };
}

pub(super) fn take_inline_relay(channel: u64, window: *mut c_void, app: *mut c_void) -> bool {
    let current = InlineRelay {
        channel,
        window: window as usize,
        app: app as usize,
    };
    if INLINE_RELAY.get() != Some(current) {
        return false;
    }
    INLINE_RELAY.set(None);
    true
}

enum Action {
    Stock,
    Inline(u64),
    Alternate(u64),
    Unreadable,
}

enum Decision {
    Continue(Option<InlineRelay>),
    Suppress,
}

fn classify(action: *const c_void) -> Action {
    use super::super::fallback;
    let pair = action as usize;
    let Some(table) = word(pair, 8)
        .map(|table| table as usize)
        .filter(|&table| table != 0)
    else {
        return Action::Unreadable;
    };
    let alternate = fallback::marked(table);
    if !alternate && STOCK_ACTION.get().copied() != Some(table) {
        return Action::Stock;
    }
    let Some(payload) = word(pair, 0)
        .map(|rc| rc as usize)
        .filter(|&rc| rc != 0)
        .and_then(|rc| rc.checked_add(0x10))
    else {
        return if alternate {
            Action::Alternate(0)
        } else {
            Action::Unreadable
        };
    };
    let read = |offset| word(payload, offset);
    if alternate {
        return Action::Alternate(fallback::channel(table, read).unwrap_or(0));
    }
    match read(0) {
        Some(INLINE_ACTION) => match read(8) {
            Some(INLINE_CHANNEL) => {
                Action::Inline(inline_channel(CHAT_MSG_TYPE, read).unwrap_or(0))
            }
            None => Action::Unreadable,
            _ => Action::Stock,
        },
        None => Action::Unreadable,
        _ => Action::Stock,
    }
}

unsafe extern "system" fn span_click(
    handler: *const c_void,
    action: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
    target: usize,
) {
    let decision =
        std::panic::catch_unwind(|| decide(action, window, app)).unwrap_or(Decision::Suppress);
    let Decision::Continue(inline) = decision else {
        // SAFETY: the selected range's callback lends the App until its return.
        unsafe { input::stop_propagation(app) };
        return;
    };
    struct Restore(Option<InlineRelay>);
    impl Drop for Restore {
        fn drop(&mut self) {
            INLINE_RELAY.set(self.0);
        }
    }
    let _restore = Restore(INLINE_RELAY.replace(inline));
    // SAFETY: the bridge restores this exact checked native target and the
    // original borrowed arguments. The CFG dispatcher performs its usual check.
    unsafe { embercord_mention_span_stock(handler, action, window, app, target) };
}

fn decide(action: *const c_void, window: *mut c_void, app: *mut c_void) -> Decision {
    use super::super::native;
    let (channel, inline) = match classify(action) {
        Action::Stock => return Decision::Continue(None),
        Action::Inline(channel) => (channel, true),
        Action::Alternate(channel) => (channel, false),
        Action::Unreadable => {
            #[cfg(feature = "native-development-hooks")]
            if native::recording() {
                native::reject_ambiguous();
            }
            return Decision::Suppress;
        }
    };
    if channel == 0 {
        #[cfg(feature = "native-development-hooks")]
        if native::recording() {
            native::reject_ambiguous();
        }
        return Decision::Suppress;
    }
    // SAFETY: the selected text range lends its original synchronous Window/App.
    if !unsafe { native::body_mention(channel, window, app) } {
        return Decision::Suppress;
    }
    Decision::Continue(inline.then_some(InlineRelay {
        channel,
        window: window as usize,
        app: app as usize,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inline_relay_is_local_to_this_channel_and_context() {
        INLINE_RELAY.set(Some(InlineRelay {
            channel: 10,
            window: 16,
            app: 24,
        }));
        assert!(!take_inline_relay(11, 16 as *mut c_void, 24 as *mut c_void));
        assert!(!take_inline_relay(10, 32 as *mut c_void, 24 as *mut c_void));
        assert!(!take_inline_relay(10, 16 as *mut c_void, 32 as *mut c_void));
        assert!(take_inline_relay(10, 16 as *mut c_void, 24 as *mut c_void));
        assert!(!take_inline_relay(10, 16 as *mut c_void, 24 as *mut c_void));
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 2.0.101989 file"]
    fn signed_text_range_keeps_its_borrowed_action_and_stock_cfg() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::legacy(binary.image());
        let span = prepare_span(&scan).unwrap();
        let mut wrong = span.renderers;
        wrong[1] += 1;
        assert!(validate(&scan, wrong, span.stock_action).is_none());
    }
}
