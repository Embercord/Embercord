//! Observe the owned State replacement during Phoenix's native logout poll.
use serde::{Deserialize, Serialize};
use crate::{
    message_logger_background, message_policy_official::AccountReader,
    reference_scan::ReferenceScan,
};
use phoenix_hook::{image::Image, x86};
use std::{cell::Cell, ffi::c_void, sync::OnceLock};

const LOGOUT_PATH: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-auth/src\\nav\\log_out.rs";
const END_PATH: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/crates/client/src\\ops\\session_end.rs";

type Poll = unsafe extern "C" fn(*mut c_void, *mut u8, *mut c_void) -> *mut c_void;
type Swap = unsafe extern "C" fn(*mut c_void, usize, *const u8, *const c_void) -> *mut c_void;

#[derive(Clone, Copy, Serialize, Deserialize)]
enum Layout {
    Outer,
    Nested,
}

impl Layout {
    fn owner_offset(self) -> usize {
        match self {
            Self::Outer => 0xb1e0,
            Self::Nested => 0xc430,
        }
    }

    /// # Safety
    /// The two verified UI callers lend the same initialized future representation.
    unsafe fn owner(self, future: *mut u8) -> usize {
        if future.is_null() {
            return 0;
        }
        match self {
            Self::Outer => unsafe {
                match future.add(0x90).read() {
                    0 => future.cast::<usize>().read_unaligned(),
                    3 => future.add(0x60).cast::<usize>().read_unaligned(),
                    _ => 0,
                }
            },
            // Here the caller has already entered the logout branch and
            // initialized the owner in the enclosing frame, including on resume.
            Self::Nested => unsafe { future.sub(0x18).cast::<usize>().read_unaligned() },
        }
    }
}

struct Native {
    layout: Layout,
    poll: Poll,
    swap: Swap,
    accounts: AccountReader,
    updater_only: bool,
}

static NATIVE: OnceLock<Native> = OnceLock::new();
thread_local! {
    static LOGOUT_CLIENT: Cell<usize> = const { Cell::new(0) };
}

struct PollScope(usize);

impl Drop for PollScope {
    fn drop(&mut self) {
        LOGOUT_CLIENT.set(self.0);
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    layout: Layout,
    polls: [usize; 2],
    poll: usize,
    swap_site: usize,
    swap: usize,
    accounts: AccountReader,
}

fn exact_owner(s: &ReferenceScan<'_, '_>, start: usize, len: usize) -> bool {
    s.function_bounds(start) == Some((start, start + len)) && s.is_code(start)
}

fn callers(s: &ReferenceScan<'_, '_>, callee: usize) -> Vec<x86::CodeRef> {
    s.code_refs(callee..callee + 1)
        .into_iter()
        .filter(|reference| reference.line.len == 5 && reference.line.text.starts_with("call "))
        .collect()
}

pub(crate) fn prepare(
    s: &ReferenceScan<'_, '_>,
    accounts: AccountReader,
) -> Result<Prepared, String> {
    locate(s, accounts).ok_or_else(|| "MessageLogger native logout transition changed".to_owned())
}

fn locate(s: &ReferenceScan<'_, '_>, accounts: AccountReader) -> Option<Prepared> {
    if accounts.state_layout() == (0x3870, 0x3898, 2) {
        return current(s, accounts);
    }
    if accounts.state_layout() != (0x3740, 0x3768, 2) {
        return None;
    }

    // Both the named logout route and Manage Accounts poll the same native logout future.
    let logout = s.source_code_refs(LOGOUT_PATH, 75, 13);
    let [first, second] = logout.as_slice() else {
        return None;
    };
    let wrapper = first.function;
    if second.function != wrapper || !exact_owner(s, wrapper, 0xa4) {
        return None;
    }
    let poll_site = wrapper + 0x50;
    let poll = direct_target(s, poll_site)?;
    let refs = callers(s, poll);
    let other = refs
        .iter()
        .find(|reference| reference.function != wrapper)?;
    let manage_arguments = b"\x48\x89\x95\xB8\x02\x00\x00\x4D\x89\xF0";
    if refs.len() != 2
        || !refs
            .iter()
            .any(|reference| reference.line.addr == poll_site)
        || !exact_owner(s, other.function, 0x64b)
        || s.read(
            other.line.addr.checked_sub(manage_arguments.len())?,
            manage_arguments.len(),
        ) != Some(manage_arguments)
        || !exact_owner(s, poll, 0x216)
    {
        return None;
    }
    // The pinned future reads its client from the input or the stored resume field.
    let poll_entry = b"\x55\x41\x56\x56\x57\x53\x48\x81\xEC\xF0\x00\x00\x00\x48\x8D\xAC\x24\x80\x00\x00\x00\x48\xC7\x45\x68\xFE\xFF\xFF\xFF\x4C\x89\xC7\x49\x89\xD0\x48\x89\xCE\x0F\xB6\x82\x90\x00\x00\x00";
    let poll_resume = b"\x4C\x89\x75\x60\x48\x89\x5D\x40\x4C\x8B\x45\x58\x49\x89\x40\x78\x49\x89\x90\x80\x00\x00\x00";
    if s.read(poll, poll_entry.len()) != Some(poll_entry)
        || s.read(poll + 0xdd, poll_resume.len()) != Some(poll_resume)
    {
        return None;
    }

    // The only replacement call at this source location moves the old State out.
    let end = s.source_code_refs(END_PATH, 921, 35);
    let [reference] = end.as_slice() else {
        return None;
    };
    let swap_site = reference.line.addr + 0x17;
    let swap = direct_target(s, swap_site)?;
    let refs = callers(s, swap);
    let [only] = refs.as_slice() else { return None };
    let swap_arguments = b"\x48\x8D\x9D\xA0\xB1\x00\x00\x48\x89\xD9\x48\x89\xFA\x49\x89\xF0";
    let old_state = b"\x4C\x8D\x75\xB0\x41\xB8\x40\x37\x00\x00\x4C\x89\xF1\x48\x89\xDA";
    let swap_entry = b"\x4C\x89\xCF\x4C\x89\xC0\x48\x89\xD3\x48\x89\xCE\x48\x8D\x8D\x40\x15\x02\x00\x41\xB8\xF0\xB1\x00\x00\x48\x89\xC2";
    let return_state = b"\x48\x8D\x95\x80\xB1\x00\x00\x41\xB8\xE0\xB1\x00\x00\x48\x89\xF1";
    let return_owner = b"\x48\x89\x86\xF0\xB1\x00\x00\x48\x89\xF0\x48\x81\xC4\x90\xC8\x02\x00\x5B\x5F\x5E\x41\x5E\x5D\xC3";
    if only.line.addr != swap_site
        || !exact_owner(s, reference.function, 0x800)
        || !exact_owner(s, swap, 0x4ba)
        || s.read(swap_site - 16, swap_arguments.len()) != Some(swap_arguments)
        || s.read(swap_site + 5, old_state.len()) != Some(old_state)
        || s.read(swap + 0x26, swap_entry.len()) != Some(swap_entry)
        || s.read(swap + 0x427, return_state.len()) != Some(return_state)
        || s.read(swap + 0x451, return_owner.len()) != Some(return_owner)
    {
        return None;
    }
    Some(Prepared {
        layout: Layout::Outer,
        polls: [poll_site, other.line.addr],
        poll,
        swap_site,
        swap,
        accounts,
    })
}

/// Exact bodies per Phoenix build for the nested logout layout. 2.0.102170
/// keeps both UI owners at their 2.0.101989 RVAs and every size, call and
/// operand offset. Only relocated displacements change these digests and
/// the poll's indirect-dispatch displacement.
struct Current {
    wrapper: &'static str,
    outer: &'static str,
    manage: &'static str,
    start: &'static str,
    finish: &'static str,
    replace: &'static str,
    swap: &'static str,
    poll_slot: &'static [u8; 4],
}

const CURRENT: [Current; 2] = [
    // 2.0.101989
    Current {
        wrapper: "31948b47aa4246f170f486790e79b89fd114eb38518318675a0b7f69566fca86",
        outer: "62eb2ea99ce3ffd9e423908f430f36dbbf0609a2faddb8aca91671ab32f9097c",
        manage: "7b7b419639274f40cb8204f7bd17639c51a3bf1c7da551b407e63cde0ad35f30",
        start: "db1ba762f33321ec9a908aaebbbd563852c4f75db1db3507de9bbcff81fc352a",
        finish: "2e715ebfc1b0d03dea8798aee388bb8d73ec3ddd57ee7cf4e7eb78d641c2690c",
        replace: "41ed3284a2f960721c44fcea8424882d50270fdfe59b3a6d69b0c9e4adb1d2f5",
        swap: "0a9f4b2639b67d6a703255a10f60b96700ec941c9654ca5a6e1e770d0caaea41",
        poll_slot: b"\x7b\x2f\x3b\x14",
    },
    // 2.0.102170
    Current {
        wrapper: "9b644e7eb524626c46431297c6aaa645201e7febd110afc631b9af676bb4d5e5",
        outer: "14d7140ae81d9d34d6345c1b0987712c86bdd3c1fbf66e4293dd6865542894d7",
        manage: "ec1bb619efdec4a4e6ae6bbfe4e738a5ec7e9f89b8ca4b1ff16cff8704b3d9c1",
        start: "de90cdf8cb8802cf6362d6a0d28b1151025f931edfbbd82d8303b04d0f1bb750",
        finish: "7e0dd8f2687b728c1b0855079fced00c2d367687c8733a40d2ded652e51326ab",
        replace: "5da6921a2fbb396747b8d248b8697e5b5f20533c261be5adeeba7bc895661214",
        swap: "5e4ccda301d13a6dd06cc944ed2ce2cba278173b5ecd5d373fad08cc2954906b",
        poll_slot: b"\xbb\x80\x3b\x14",
    },
];

// Manage Accounts now inlines the outer future. Match both UI callers
// at their common inner poll instead. This scopes local history cleanup
// to the same owner across the native call. No connection event qualifies.
fn current(s: &ReferenceScan<'_, '_>, accounts: AccountReader) -> Option<Prepared> {
    use crate::native_layout_read::{call, pinned};
    let base = s.pdata?.0;
    let settings = s.source_code_refs(LOGOUT_PATH, 75, 13);
    let [first, second] = settings.as_slice() else {
        return None;
    };
    let wrapper = first.function;
    if wrapper != second.function || wrapper != base + 0x43a61a0 {
        return None;
    }
    // The Settings wrapper body selects the build for every later check.
    let profile = CURRENT
        .iter()
        .find(|profile| pinned(s, wrapper, 0xba, profile.wrapper).is_some())?;
    let outer = call(s, wrapper, 0x4c)?;
    pinned(
        s,
        outer,
        0x219,
        profile.outer,
    )?;
    let manage = base + 0x4335130;
    pinned(
        s,
        manage,
        0xa99,
        profile.manage,
    )?;
    let start = call(s, outer, 0xd7)?;
    let finish = call(s, outer, 0x191)?;
    pinned(
        s,
        start,
        0x9b,
        profile.start,
    )?;
    pinned(
        s,
        finish,
        0x203,
        profile.finish,
    )?;
    let poll = call(s, outer, 0x10d)?;
    // The Settings frame stores its owner at +60h and lends +78h.
    // The inlined account-menu branch stores +1a18h and lends +1a30h.
    if call(s,manage,0x325)?!=start || call(s,manage,0x484)?!=finish
        || call(s,manage,0x36d)?!=poll
        || s.read(outer+0xa4,4)?!=b"\x49\x89\x48\x60"
        || s.read(outer+0xfe,4)?!=b"\x49\x8d\x50\x78"
        || s.read(manage+0x2bd,7)?!=b"\x49\x89\x8e\x18\x1a\x00\x00"
        || s.read(manage+0x355,7)?!=b"\x49\x8d\x96\x30\x1a\x00\x00"
        || s.read(poll,17)?!=b"\x4c\x8b\x0a\x48\x8b\x42\x08\x48\x8b\x40\x18\x4c\x89\xca\x48\xff\x25"
        || s.read(poll+17,4)?!=profile.poll_slot
    {return None}
    let end = s.source_code_refs(END_PATH, 1178, 35);
    let [edge] = end.as_slice() else { return None };
    let replace = edge.function;
    pinned(
        s,
        replace,
        0x773,
        profile.replace,
    )?;
    let swap_site = replace + 0xed;
    let swap = call(s, replace, 0xed)?;
    pinned(
        s,
        swap,
        0x4ca,
        profile.swap,
    )?;
    let sites = callers(s, swap);
    let [only] = sites.as_slice() else {
        return None;
    };
    // A normal return transfers the prior State into the caller's out
    // storage. The existing observer makes its decision only after return.
    if only.line.addr != swap_site
        || edge.line.addr + 0x17 != swap_site
        || s.read(replace + 0xe4, 9)? != b"\x48\x89\xd9\x48\x89\xfa\x49\x89\xf0"
        || s.read(replace + 0xf6, 6)? != b"\x41\xb8\x70\x38\x00\x00"
        || s.read(swap + 0x43e, 6)? != b"\x41\xb8\x30\xc4\x00\x00"
        || s.read(swap + 0x468, 3)? != b"\x48\x89\xf0"
    {
        return None;
    }
    Some(Prepared {
        layout: Layout::Nested,
        polls: [outer + 0x10d, manage + 0x36d],
        poll,
        swap_site,
        swap,
        accounts,
    })
}

fn direct_target(image: &Image<'_>, site: usize) -> Option<usize> {
    let code = image.read(site, 5)?;
    if code[0] != 0xe8 {
        return None;
    }
    x86::call_target(image, code, site).map(|(_, target)| target)
}

pub(crate) fn attach(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    attach_observer(image, prepared, false)
}

/// Reuse the same verified transition when no plugin owns it. This mode publishes only
/// updater account lifecycle events and installs no other account or gateway observers.
pub(crate) fn attach_for_updater(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    attach_observer(image, prepared, true)
}

fn attach_observer(
    image: &Image<'static>,
    prepared: Prepared,
    updater_only: bool,
) -> Result<(), String> {
    let error = "MessageLogger native logout attachment refused";
    let sites = [
        (prepared.polls[0], prepared.poll, poll as *const () as usize),
        (prepared.polls[1], prepared.poll, poll as *const () as usize),
        (
            prepared.swap_site,
            prepared.swap,
            swap as *const () as usize,
        ),
    ];
    if sites.iter().any(|&(site, original, _)| {
        !crate::native_code::executable_pointer(original)
            || direct_target(image, site) != Some(original)
    }) {
        return Err(error.into());
    }
    // SAFETY: prepare joined each exact callsite to these ABI witnesses. The native
    // originals and pinned thunks have process lifetime.
    NATIVE
        .set(unsafe {
            Native {
                layout: prepared.layout,
                poll: std::mem::transmute::<usize, Poll>(prepared.poll),
                swap: std::mem::transmute::<usize, Swap>(prepared.swap),
                accounts: prepared.accounts,
                updater_only,
            }
        })
        .map_err(|_| error)?;
    for (site, original, thunk) in sites {
        // SAFETY: startup attachment takes place while the native host is suspended.
        if unsafe { image.hook_call(site, &[], thunk) }.map_err(|_| error)? != original {
            return Err(error.into());
        }
    }
    Ok(())
}

unsafe extern "C" fn poll(out: *mut c_void, future: *mut u8, context: *mut c_void) -> *mut c_void {
    let native = NATIVE
        .get()
        .expect("Logout poll attached before publication");
    // SAFETY: the two validated native callers lend an initialized pinned future.
    let client = unsafe { native.layout.owner(future) };
    let _scope = PollScope(LOGOUT_CLIENT.replace(client));
    unsafe { (native.poll)(out, future, context) }
}

unsafe extern "C" fn swap(
    out: *mut c_void,
    client: usize,
    replacement: *const u8,
    location: *const c_void,
) -> *mut c_void {
    let native = NATIVE
        .get()
        .expect("Logout State swap attached before publication");
    // SAFETY: the validated caller supplies the initialized replacement State and its client.
    let logout = client != 0
        && LOGOUT_CLIENT.get() == client
        && !replacement.is_null()
        && unsafe {
            replacement
                .add(native.layout.owner_offset())
                .cast::<usize>()
                .read_unaligned()
        } == client
        && unsafe { native.accounts.is_signed_out(replacement.cast()) };
    forward_observed_swap(
        logout,
        !native.updater_only,
        out,
        || unsafe { (native.swap)(out, client, replacement, location) },
        // SAFETY: a normal return publishes the previous complete State after unlocking.
        || unsafe { native.accounts.read(out) },
    )
}

#[cfg(test)]
pub(super) fn forward_swap<T: PartialEq>(
    logout: bool,
    out: T,
    original: impl FnOnce() -> T,
    previous_account: impl FnOnce() -> Option<std::num::NonZeroU64>,
) -> T {
    forward_observed_swap(logout, true, out, original, previous_account)
}

fn forward_observed_swap<T: PartialEq>(
    logout: bool,
    plugins: bool,
    out: T,
    original: impl FnOnce() -> T,
    previous_account: impl FnOnce() -> Option<std::num::NonZeroU64>,
) -> T {
    let prior = (logout && plugins).then(message_logger_background::logout_session);
    let updater = logout.then(crate::update_account::before_logout).flatten();
    let returned = original();
    if (prior.is_some() || updater.is_some()) && returned == out {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(account) = previous_account() {
                if let Some(prior) = updater {
                    crate::update_account::signed_out(prior, account);
                }
                if let Some(prior) = prior {
                    crate::relationship_notifier::native::signed_out(account);
                    message_logger_background::signed_out(account, prior);
                }
            }
        }));
    }
    returned
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_proven_layout_lends_its_local_cache_owner() {
        let mut frame = [0usize; 24];
        frame[0] = 4;
        frame[12] = 11;
        let outer = frame.as_mut_ptr().cast::<u8>();
        // SAFETY: synthetic complete frame with initialized tag, owner and nested poll slots.
        unsafe {
            assert_eq!(Layout::Outer.owner(outer), 4);
            outer.add(0x90).write(3);
            assert_eq!(Layout::Outer.owner(outer), 11);
            outer.add(0x90).write(2);
            assert_eq!(Layout::Outer.owner(outer), 0);
            assert_eq!(Layout::Nested.owner(outer.add(0x78)), 11);
            assert_eq!(Layout::Nested.owner(std::ptr::null_mut()), 0);
        }
        assert_eq!(Layout::Nested.owner_offset(), 0xc430);
        assert_eq!(Layout::Outer.owner_offset(), 0xb1e0);
    }
}

