//! Bind the stock Activity Privacy switch's read and action to the host Store.

use serde::{Deserialize, Serialize};
use crate::{
    message_actions::official_store::{BorrowedArcRef, Lease, Metadata},
    reference_scan::ReferenceScan,
};
use std::ffi::c_void;

mod locate;
mod write;

type SettingValue = unsafe extern "C" fn(*const c_void, u8) -> u8;
crate::fn_ptr_addr!(SettingValue, setting_value_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    #[serde(with = "setting_value_addr")]
    value: SettingValue,
    write: Option<write::Prepared>,
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>, store: &Metadata) -> Result<Prepared, String> {
    let value = locate::setting_value(scan, store)
        .ok_or("GameActivityToggle stock Activity Privacy read unavailable")?;
    // SAFETY: the locator ties this Win64 call to the original switch builder,
    // the same native Store State and the complete read path for this setting.
    Ok(Prepared {
        value: unsafe { std::mem::transmute::<usize, SettingValue>(value) },
        write: Some(write::prepare(scan).ok_or("Activity Privacy stock update unavailable")?),
    })
}

impl Prepared {
    /// The caller can keep the live control unavailable when its stock update
    /// fails validation. Guarded builds can use a disconnected action provider.
    pub(super) fn write_available(&self) -> bool {
        self.write.is_some() && !cfg!(feature = "native-development-hooks")
    }

    /// # Safety
    /// This lease must come from the same prepared Store used to validate this
    /// reader and belong to the currently verified account on its UI loop.
    /// No native reference survives the call.
    pub(super) unsafe fn read(&self, lease: &Lease<'_>) -> Option<bool> {
        let state = unsafe { lease.source_state() };
        unsafe { self.read_state(state) }
    }

    // State is the data portion of the live guard, not the guard's first word.
    unsafe fn read_state(&self, state: *const c_void) -> Option<bool> {
        let settings = unsafe { state.cast::<u8>().add(locate::STATE_SETTINGS) };
        match unsafe { (self.value)(settings.cast(), locate::ACTIVITY_PRIVACY) } {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    /// Dispatch the stock update after a completed user activation. A `true`
    /// result means native success. State changes still arrive through the host.
    ///
    /// # Safety
    /// `arc` is the current verified account's retained Store in this activation
    /// on the host UI loop. The caller has read the current value from this Store,
    /// released its read lease, and verified the owner and activation are current.
    pub(super) unsafe fn set(&self, arc: &BorrowedArcRef<'_>, value: bool) -> bool {
        self.write
            .as_ref()
            .is_some_and(|write| unsafe { write.dispatch(arc, value) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn game_activity_reader_uses_the_same_field_as_the_stock_switch() {
        unsafe extern "C" fn read(settings: *const c_void, setting: u8) -> u8 {
            if setting != 0x16 {
                return 2;
            }
            unsafe { settings.cast::<u8>().read() }
        }
        let reader = Prepared {
            value: read,
            write: None,
        };
        let mut guard = vec![0u8; 0x6820];
        for expected in [false, true, false] {
            // The neighboring byte is deliberately the opposite. Adding the
            // 16-byte header twice used to leave the button reporting "on".
            guard[0x6808] = u8::from(expected);
            guard[0x6818] = u8::from(!expected);
            let state = guard[0x10..].as_ptr().cast();
            assert_eq!(unsafe { reader.read_state(state) }, Some(expected));
        }
    }
}
