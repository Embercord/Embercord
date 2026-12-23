//! Opaque complete current Div ownership. No publication, native constructor or UI hook.
use serde::{Deserialize, Serialize};
use crate::{
    gpui::RawDiv,
    native_div_owner_locators::{self as locators, Metadata},
    reference_scan::ReferenceScan,
};
use phoenix_sigs::desktop::{DivLayout, Gpui};
use std::{marker::PhantomData, rc::Rc};

type DropDiv = unsafe extern "C" fn(*mut u8);
crate::fn_ptr_addr!(DropDiv, drop_div_addr);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prepared {
    metadata: Metadata,
    #[serde(with = "drop_div_addr")]
    drop: DropDiv,
}
pub fn prepare_scanned(
    scan: &ReferenceScan<'_, '_>,
    gpui: &Gpui,
    div: &DivLayout,
) -> Result<Prepared, String> {
    let metadata = locators::locate_scanned(scan, gpui, div)?;
    if metadata.div_size > size_of::<RawDiv>() || align_of::<RawDiv>() < 8 {
        return Err(
            "complete native Div exceeds/alignment disagrees with opaque Scratch storage".into(),
        );
    }
    // SAFETY: locator joins normal/EH/Drawable complete-Div disposal with the exact current ABI.
    let drop = unsafe { std::mem::transmute::<usize, DropDiv>(metadata.div_drop) };
    Ok(Prepared { metadata, drop })
}
impl Prepared {
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }
    /// Arm only AFTER a validated constructor/mover has returned normally with one complete Div.
    /// # Safety
    /// UI thread only. raw owns exactly one complete initialized native Div of this profile.
    /// Untouched Scratch::zeroed(), moved-from storage and partial outputs never satisfy this.
    /// Native code must remain loaded; a foreign unwind crossing Rust remains unsupported.
    pub unsafe fn from_constructed(&self, raw: RawDiv) -> OwnedDiv<'_> {
        OwnedDiv {
            raw: Some(raw),
            prepared: self,
            _ui: PhantomData,
        }
    }
}
pub struct OwnedDiv<'a> {
    raw: Option<RawDiv>,
    prepared: &'a Prepared,
    _ui: PhantomData<Rc<()>>,
}
impl OwnedDiv<'_> {
    /// Borrow the complete owned storage for in-place native builders.
    /// # Safety
    /// Preserve one complete native Div on return/refusal; do not move/replace it with partial or
    /// unconstructed Scratch. A consuming mover must use into_raw at its accepted transfer point.
    pub unsafe fn as_mut(&mut self) -> &mut RawDiv {
        self.raw.as_mut().expect("armed native Div")
    }
    /// Transfer the one complete Div into a native mover/converter. All fallible adapter lookups
    /// must finish first. The receiver owns disposal; this guard is disarmed before it is dropped.
    pub fn into_raw(mut self) -> RawDiv {
        self.raw.take().expect("armed native Div")
    }
}
impl Drop for OwnedDiv<'_> {
    fn drop(&mut self) {
        if let Some(raw) = &mut self.raw {
            // SAFETY: guard owns one complete initialized Div. Native cleanup destroys its fields
            // in place, never frees the Rust stack/Scratch allocation containing this storage.
            unsafe { (self.prepared.drop)(raw.as_mut_ptr()) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    thread_local! { static DROPS: Cell<u32> = const { Cell::new(0) }; }
    unsafe extern "C" fn drop_fixture(raw: *mut u8) {
        assert_eq!(
            unsafe { raw.cast::<u64>().read_unaligned() },
            0x1122334455667788
        );
        DROPS.set(DROPS.get() + 1);
    }
    fn construct_fixture() -> RawDiv {
        let mut raw = RawDiv::zeroed();
        raw.put(0, 0x1122334455667788u64);
        raw
    }
    fn late_binding_refuses(prepared: &Prepared) -> Option<()> {
        let mut owned = unsafe { prepared.from_constructed(construct_fixture()) };
        let _still_owned = unsafe { owned.as_mut() };
        None
    }
    #[test]
    fn only_armed_complete_storage_drops_and_transfer_disarms_without_freeing_outer_scratch() {
        let prepared = Prepared {
            metadata: unsafe { std::mem::zeroed() },
            drop: drop_fixture,
        };
        DROPS.set(0);
        {
            let mut owned = unsafe { prepared.from_constructed(construct_fixture()) };
            assert_eq!(
                unsafe { owned.as_mut().as_mut_ptr().cast::<u64>().read_unaligned() },
                0x1122334455667788
            );
        }
        assert_eq!(DROPS.get(), 1);
        assert!(late_binding_refuses(&prepared).is_none());
        assert_eq!(
            DROPS.get(),
            2,
            "late refusal retains the armed complete Div until cleanup"
        );
        let mut transferred = unsafe { prepared.from_constructed(construct_fixture()) }.into_raw();
        assert_eq!(DROPS.get(), 2);
        // The synthetic receiver, rather than the disarmed guard, owns the sole remaining drop.
        unsafe { drop_fixture(transferred.as_mut_ptr()) };
        assert_eq!(DROPS.get(), 3);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _owned = unsafe { prepared.from_constructed(construct_fixture()) };
            panic!("synthetic Rust refusal after construction");
        }));
        assert_eq!(DROPS.get(), 4);
    }
}

