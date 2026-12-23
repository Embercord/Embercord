//! A channel mention can carry a generic navigation action. Links and
//! other markup share its discriminant, so identifying it by tag alone
//! would also prevent unrelated navigation. Mark only the renderer's
//! verified channel branch, on its own newly built action.
//!
//! The private copy of the Any metadata contains identical native drop,
//! size, alignment and type methods. Rc clones carry this identity with
//! them. No registry of addresses, content or native owners is retained.
use serde::{Deserialize, Serialize};
use super::mentions;
use crate::{native_layout_read::call, reference_scan::ReferenceScan};
use phoenix_hook::{image::Image, x86};
use std::sync::OnceLock;

const NAVIGATION: u64 = 0x8000_0000_0000_0024;
const SLOT: usize = 0x98;
const TABLE: usize = 0x140;
type Install = unsafe extern "C" fn(*mut u8, *mut u8, *mut u8) -> *mut u8;
struct Binding {
    original: Install,
    stock: usize,
    channel: [usize; 4],
}
static BINDING: OnceLock<Binding> = OnceLock::new();

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    site: usize,
    bytes: [u8; 5],
    target: usize,
    stock: usize,
    metadata: [usize; 4],
}

fn branch(scan: &ReferenceScan<'_, '_>, at: usize, target: usize) -> bool {
    let Some(bytes) = scan.read(at, 6) else {
        return false;
    };
    bytes[..2] == [0x0f, 0x84]
        && (at + 6).checked_add_signed(i32::from_le_bytes(bytes[2..].try_into().unwrap()) as isize)
            == Some(target)
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    let action = mentions::locate(scan)?;
    locate(scan, action).ok_or_else(|| "channel mention alternate action did not validate".into())
}

fn locate(scan: &ReferenceScan<'_, '_>, action: mentions::MarkupAction) -> Option<Prepared> {
    // The pinned tag-8 case uses the alternate route for absent element
    // identity or disabled inline actions. Both use the same installer.
    let start = action.channel_case;
    let fallback = start.checked_add(0x75e)?;
    let site = fallback.checked_add(0x56)?;
    if !branch(scan, start + 0x6c, fallback)
        || !branch(scan, start + 0x80, fallback)
        || scan.read(fallback + 0x15, 5)? != [0x49, 0x8b, 0x44, 0x24, 0x18]
        || scan.read_usize(fallback + 0x33)? != NAVIGATION as usize
        || call(scan, fallback, 0x56)? != action.install_action
    {
        return None;
    }
    // The constructor returns its first argument. It stores the newly
    // allocated action in the node's interaction object before returning.
    if scan.read(action.install_action + 0x1e2, 14)?
        != [
            0x4c, 0x89, 0xb7, 0x38, 1, 0, 0, 0x48, 0x89, 0xb7, 0x40, 1, 0, 0,
        ]
    {
        return None;
    }
    let stock = action.action_vtable;
    let metadata = [
        scan.read_usize(stock)?,
        scan.read_usize(stock + 8)?,
        scan.read_usize(stock + 16)?,
        scan.read_usize(stock + 24)?,
    ];
    Some(Prepared {
        site,
        bytes: scan.read(site, 5)?.try_into().ok()?,
        target: action.install_action,
        stock,
        metadata,
    })
}

impl Prepared {
    pub(super) fn verify(&self, image: &Image<'_>) -> Result<(), String> {
        if image.read(self.site, 5) != Some(self.bytes.as_slice())
            || x86::call_target(image, &self.bytes, self.site) != Some((5, self.target))
            || self
                .metadata
                .iter()
                .enumerate()
                .any(|(i, &word)| image.read_usize(self.stock + i * 8) != Some(word))
        {
            return Err("channel mention action changed before installation".into());
        }
        Ok(())
    }

    pub(super) fn attach(&self, image: &Image<'static>) -> Result<(), String> {
        self.verify(image)?;
        // SAFETY: this renderer and its exact constructor have both
        // passed the signed layout checks before native startup.
        BINDING
            .set(Binding {
                original: unsafe { std::mem::transmute::<usize, Install>(self.target) },
                stock: self.stock,
                channel: self.metadata,
            })
            .map_err(|_| "alternate channel action was already installed")?;
        let previous = unsafe { image.hook_call(self.site, &[], install as *const () as usize) }
            .map_err(|e| e.to_string())?;
        if previous != self.target {
            return Err("alternate channel constructor changed".into());
        }
        Ok(())
    }
}

unsafe extern "C" fn install(out: *mut u8, element: *mut u8, message: *mut u8) -> *mut u8 {
    // Only reachable after BINDING publication. The original constructor
    // consumes both arguments exactly once and owns all allocation.
    let Some(binding) = BINDING.get() else {
        std::process::abort()
    };
    let result = unsafe { (binding.original)(out, element, message) };
    if !result.is_null() && result == out {
        // SAFETY: the freshly returned element is still owned exclusively
        // by the renderer. Its action has not yet been dispatched or cloned.
        let interaction = unsafe { result.add(SLOT).cast::<*mut u8>().read_unaligned() };
        if !interaction.is_null() {
            let slot = unsafe { interaction.add(TABLE).cast::<usize>() };
            if unsafe { slot.read_unaligned() } == binding.stock {
                unsafe { slot.write_unaligned(binding.channel.as_ptr() as usize) };
                #[cfg(feature = "native-development-hooks")]
                if super::native::recording() {
                    super::recorder::alternate_rendered();
                }
            }
        }
    }
    result
}

pub(super) fn marked(table: usize) -> bool {
    BINDING
        .get()
        .is_some_and(|binding| table == binding.channel.as_ptr() as usize)
}

pub(super) fn channel(table: usize, read_word: impl FnMut(usize) -> Option<u64>) -> Option<u64> {
    from_action(marked(table), read_word)
}

fn from_action(known: bool, mut read: impl FnMut(usize) -> Option<u64>) -> Option<u64> {
    if !known {
        return None;
    }
    // Missing or malformed data on a proven channel action may never be
    // reinterpreted as permission to invoke its original continuation.
    if read(0) != Some(NAVIGATION) || read(8) != Some(0) || read(0x18) != Some(0) {
        return Some(0);
    }
    Some(read(0x28).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unrelated_links_are_never_read_and_marked_channels_fail_closed() {
        assert_eq!(from_action(false, |_| panic!("unrelated link")), None);
        for (tag, extra, id, expected) in [
            (NAVIGATION, 0, 42, 42),
            (NAVIGATION, 1, 42, 0),
            (NAVIGATION, 0, 0, 0),
            (8, 0, 42, 0),
        ] {
            let read = |offset| match offset {
                0 => Some(tag),
                8 | 0x18 => Some(extra),
                0x28 => Some(id),
                _ => panic!("read outside initialized discriminants"),
            };
            assert_eq!(from_action(true, read), Some(expected));
        }
    }
    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn only_the_alternate_channel_constructor_matches() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::legacy(file.image());
        let mut action = mentions::locate(&scan).unwrap();
        locate(&scan, action).unwrap().verify(file.image()).unwrap();
        action.channel_case += 1;
        assert!(locate(&scan, action).is_none());
    }
}
