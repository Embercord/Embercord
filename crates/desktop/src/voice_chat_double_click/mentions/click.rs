use serde::{Deserialize, Serialize};
use super::{
    CHAT_MSG_TYPE, INLINE_ACTION, INLINE_CHANNEL, MarkupAction, data_address, inline_channel,
    locate, validate,
};
use crate::{
    input,
    native_layout_read::{pinned, read, word},
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;
use std::{ffi::c_void, sync::OnceLock};

pub(super) const BACKEND_FILE: &[u8] = br"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/leyline/src\gpui_backend.rs";
const BACKEND: usize = 0x117f9;
const BORROWED: usize = 0x76;
const OWNED: usize = 0xa4;
const PRIMARY_DISPATCH: usize = 0x26d;

/// Phoenix 2.0.102170 keeps these lengths and offsets; only relocated data
/// operands differ. The backend selects the profile for the whole dispatch.
struct Profile {
    backend: &'static str,
    borrowed: &'static str,
    owned: &'static str,
    primary_dispatch: &'static str,
}

const PROFILES: [Profile; 2] = [
    // 2.0.101989
    Profile {
        backend: "7d581d943d597da3b386ec258d920c1382014ddf0c86653322d02c15a53f4e6c",
        borrowed: "0fb4bb7e7492209449e2ddd64a8e41f1d17f5b9088ccd08da88645e9bfd230b1",
        owned: "f05702c295d9f5d66c3de1a297eea92b5aa65b8aca2f4c30dcafab3244245f0a",
        primary_dispatch: "70cd09244d00f73786ae8657de9141dd833808323e32e4e0db167b737c29fb6d",
    },
    // 2.0.102170
    Profile {
        backend: "95179385fac306046184232bd1f911e7e3dbd3d5bcaf2e690ea1f042a221f6ff",
        borrowed: "bfc66245d81f6c30ba145813e97436b060455db2f3ef16c99c191be09e5d314f",
        owned: "32b7a8dc0561fc0e2336f3864c48842ad57fefa94646accccd7423ef648642ff",
        primary_dispatch: "7b4da6b43bc4a59ce54daf8f013f026ae30a0ee6b30ef9fed4babacdc4d6e714",
    },
];

fn profile(scan: &ReferenceScan<'_, '_>, backend: usize) -> Option<&'static Profile> {
    PROFILES
        .iter()
        .find(|p| pinned(scan, backend, BACKEND, p.backend).is_some())
}
const PRIMARY_ANCHOR: &[u8] = &[
    0x88, 0x45, 0xf8, 0x44, 0x88, 0x45, 0xfe, 0x44, 0x88, 0x4d, 0xff, 0x3c, 0x02,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::voice_chat_double_click) struct Prepared {
    markup: MarkupAction,
    backend: usize,
    dispatch: usize,
    continuation: usize,
    slot: usize,
}

pub(in crate::voice_chat_double_click) fn prepare(
    scan: &ReferenceScan<'_, '_>,
) -> Result<Prepared, String> {
    let markup = locate(scan)?;
    let mut backends = scan
        .source_code_refs(BACKEND_FILE, 0x4873, 0xb)
        .into_iter()
        .filter_map(|reference| {
            (reference.line.addr.checked_sub(reference.function) == Some(0x115aa))
                .then_some(reference.function)
        })
        .filter(|&entry| profile(scan, entry).is_some());
    let backend = backends
        .next()
        .ok_or("Leyline markup click backend did not validate")?;
    if backends.next().is_some() {
        return Err("multiple validated Leyline markup click backends".into());
    }

    let mut dispatchers = scan
        .find_bytes(PRIMARY_ANCHOR)
        .into_iter()
        .filter(|&at| scan.is_code(at))
        .filter_map(|at| at.checked_sub(0xf2))
        .filter_map(|dispatch| validate_dispatch(scan, markup, backend, dispatch));
    let prepared = dispatchers
        .next()
        .ok_or("primary markup click dispatch did not validate")?;
    if dispatchers.next().is_some() {
        return Err("multiple validated primary markup click dispatchers".into());
    }
    Ok(prepared)
}

impl Prepared {
    pub(in crate::voice_chat_double_click) fn verify(
        &self,
        image: &Image<'static>,
    ) -> Result<(), String> {
        let scan = ReferenceScan::legacy(image);
        if validate(&scan, self.markup.renderer) != Some(self.markup)
            || validate_dispatch(&scan, self.markup, self.backend, self.dispatch) != Some(*self)
        {
            return Err("native markup click bytes changed after preparation".into());
        }
        Ok(())
    }

    /// Attach while startup excludes host readers and execution of the call site.
    pub(in crate::voice_chat_double_click) fn attach(
        &self,
        image: &Image<'static>,
    ) -> Result<(), String> {
        self.verify(image)?;
        if !input::clicks_ready() || BINDINGS.get().is_some() {
            return Err(
                "shared completed-click layout unavailable or markup listener already attached"
                    .into(),
            );
        }
        let dispatcher = image
            .read_usize(self.slot)
            .filter(|&address| crate::native_code::executable_pointer(address))
            .ok_or("native primary click CFG dispatcher unavailable")?;
        // SAFETY: the pinned receiver is the four-argument borrowed Fn path.
        let continuation = unsafe { std::mem::transmute::<usize, Click>(self.continuation) };
        BINDINGS
            .set(Binding {
                action_table: self.markup.action_vtable,
                continuation,
            })
            .map_err(|_| "native markup click publication raced")?;

        // Match only the stock borrowed markup continuation in RAX. Other click
        // listeners tail-forward through their original CFG dispatcher. The
        // approved ABI does not use incoming R11 or flags.
        let mut prefix = vec![0x49, 0xbb];
        prefix.extend(self.continuation.to_le_bytes());
        prefix.extend([0x4c, 0x39, 0xd8, 0x74, 14, 0xff, 0x25, 0, 0, 0, 0]);
        prefix.extend(dispatcher.to_le_bytes());
        // SAFETY: startup excludes execution and the original dispatcher and
        // borrowed callback have been verified against the live image.
        let replaced = unsafe {
            image.hook_indirect_call_checked(
                self.dispatch + 0x146,
                self.slot,
                dispatcher,
                &prefix,
                click as *const () as usize,
            )
        }
        .map_err(|error| error.to_string())?;
        if replaced != dispatcher {
            return Err("native primary click CFG dispatcher changed".into());
        }
        Ok(())
    }
}

fn validate_dispatch(
    scan: &ReferenceScan<'_, '_>,
    markup: MarkupAction,
    backend: usize,
    dispatch: usize,
) -> Option<Prepared> {
    let p = profile(scan, backend)?;
    pinned(scan, dispatch, PRIMARY_DISPATCH, p.primary_dispatch)?;
    // This backend branch moves the +0x138/+0x140 direct action from the same
    // render element into a GPUI listener. The +0x28 receiver is the borrowed Fn.
    let table = data_address(scan, backend.checked_add(0xfef8)?)?;
    let owned = scan.read_usize(table.checked_add(0x18)?)?;
    let continuation = scan.read_usize(table.checked_add(0x28)?)?;
    if scan.read_usize(table.checked_add(8)?) != Some(8)
        || scan.read_usize(table.checked_add(0x10)?) != Some(8)
        || scan.read_usize(table.checked_add(0x20)?) != Some(continuation)
        || !scan
            .read_usize(table)
            .is_some_and(|target| scan.is_code(target))
    {
        return None;
    }
    pinned(scan, owned, OWNED, p.owned)?;
    pinned(scan, continuation, BORROWED, p.borrowed)?;
    let slot = rip_slot(scan, dispatch.checked_add(0x146)?, &[0xff, 0x15])?;
    // The pinned receiver's typed continuation tail uses the same opaque CFG
    // slot as the completed primary click and its sibling auxiliary click.
    if rip_slot(scan, continuation.checked_add(0x70)?, &[0xff, 0x25])? != slot
        || rip_slot(scan, dispatch.checked_add(0x1a6)?, &[0xff, 0x15])? != slot
    {
        return None;
    }
    Some(Prepared {
        markup,
        backend,
        dispatch,
        continuation,
        slot,
    })
}

pub(super) fn rip_slot(scan: &ReferenceScan<'_, '_>, at: usize, opcode: &[u8; 2]) -> Option<usize> {
    let bytes = scan.read(at, 6)?;
    if bytes.get(..2)? != opcode {
        return None;
    }
    let displacement = i32::from_le_bytes(bytes[2..].try_into().ok()?) as isize;
    at.checked_add(6)?
        .checked_add_signed(displacement)
        .filter(|&slot| !scan.is_code(slot) && scan.read(slot, 8).is_some())
}

type Click = unsafe extern "system" fn(
    closure: *const c_void,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
);

struct Binding {
    action_table: usize,
    continuation: Click,
}
static BINDINGS: OnceLock<Binding> = OnceLock::new();

unsafe extern "system" fn click(
    closure: *const c_void,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
) {
    let binding = BINDINGS
        .get()
        .expect("markup click installed after binding");
    let allowed = std::panic::catch_unwind(|| {
        let mut action = None;
        action_allows(binding, closure, event, window, app, &mut action).then_some(action)
    })
    .ok()
    .flatten();
    if let Some(action) = allowed {
        super::super::native::during_element(action, window, app, || {
            // SAFETY: replay the same stock callback on its own stack.
            unsafe { (binding.continuation)(closure, event, window, app) };
        });
    } else {
        // SAFETY: the pinned callback lends the App and clears this same propagation flag.
        unsafe { input::stop_propagation(app) };
    }
}

fn action_allows(
    binding: &Binding,
    closure: *const c_void,
    event: *const c_void,
    window: *mut c_void,
    app: *mut c_void,
    action: &mut Option<(u64, i32)>,
) -> bool {
    use super::super::{fallback, native};
    // Preserve the stock refusal of explicit keyboard ClickEvents.
    if read::<1>(event as usize, 0x2e) == Some([2]) {
        return true;
    }
    let Some(owner) = pointer(closure as usize, 0) else {
        return allow_unverified();
    };
    let Some([kind]) = read::<1>(owner, 0x10) else {
        return allow_unverified();
    };
    if kind != 0xff {
        return true;
    }
    let Some(table) = pointer(owner, 0x20) else {
        return allow_unverified();
    };
    let Some(payload) = pointer(owner, 0x18).and_then(|rc| rc.checked_add(0x10)) else {
        return allow_unverified();
    };
    let read_word = |offset| word(payload, offset);

    let channel = if fallback::marked(table) {
        fallback::channel(table, read_word).unwrap_or(0)
    } else if table == binding.action_table {
        let Some(outer) = read_word(0) else {
            return allow_unverified();
        };
        if outer == 0x8000_0000_0000_0024 {
            // A stock unmarked navigation action can also come from a mention.
            return allow_unverified();
        }
        if outer != INLINE_ACTION {
            return true;
        }
        let Some(inner) = read_word(8) else {
            return allow_unverified();
        };
        if inner != INLINE_CHANNEL {
            return true;
        }
        inline_channel(CHAT_MSG_TYPE, |offset| match offset {
            0 => Some(outer),
            8 => Some(inner),
            _ => read_word(offset),
        })
        .unwrap_or(0)
    } else {
        return true;
    };
    if channel == 0 {
        #[cfg(feature = "native-development-hooks")]
        if native::recording() {
            native::reject_ambiguous();
        }
        return false;
    }
    // SAFETY: this is the independently verified primary path, with its live
    // ClickEvent and the unchanged Window and App passed by native GPUI.
    unsafe {
        let detail = input::completed_click(event)
            .map_or(0, |event| i32::try_from(event.count).unwrap_or(i32::MAX));
        *action = Some((channel, detail));
        native::mention(channel, detail, window, app)
    }
}

fn allow_unverified() -> bool {
    #[cfg(feature = "native-development-hooks")]
    if super::super::native::recording() {
        super::super::native::reject_ambiguous();
        return false;
    }
    true
}

fn pointer(owner: usize, offset: usize) -> Option<usize> {
    word(owner, offset)
        .map(|value| value as usize)
        .filter(|&address| address != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 2.0.101989 file"]
    fn signed_markup_primary_click_dispatch_keeps_the_stock_continuation() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let binary = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::legacy(binary.image());
        let prepared = prepare(&scan).unwrap();
        assert!(
            validate_dispatch(
                &scan,
                prepared.markup,
                prepared.backend,
                prepared.dispatch + 1
            )
            .is_none()
        );
    }
}
