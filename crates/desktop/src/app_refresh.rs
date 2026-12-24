//! Moving controls or list rows affects separately cached views.
//! Use the same GPUI refresh effect as Phoenix's own preference changes.
use serde::{Deserialize, Serialize};
use crate::{
    native_layout_read::{pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use std::ffi::c_void;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Refresh(usize);

impl Refresh {
    pub(super) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Self> {
        let mut found = None;
        for anchor in scan.find_bytes_iter(b"mana-gpui: app-wide redraw") {
            for reference in scan.code_refs(anchor..anchor.checked_add(1)?) {
                let wrapper = reference.function;
                // 2.0.102170 keeps the 101989 wrapper size and call offset.
                // Only relocated call and data displacements change its body.
                if [
                    "62f315d3cf72ddcbf0242e36a2d8bd67a0c432bedc0956deab1f833c4ceb5bf5",
                    "773d4a39e439ca78cc5e9fed3b0c69e8f644e67d3d03230d73ceced522473fab",
                ]
                .into_iter()
                .all(|digest| pinned(scan, wrapper, 0x19b, digest).is_none())
                {
                    continue;
                }
                let refresh = pinned_call(
                    scan,
                    wrapper,
                    0x6e,
                    0x9d,
                    "13a18381ce4f00fbae6983018d93375fb7c5d00ea178b8bc13c28288b6462684",
                )?;
                if found.replace(refresh).is_some_and(|prior| prior != refresh) {
                    return None;
                }
            }
        }
        found.map(Self)
    }

    /// # Safety
    /// The caller holds the current App exclusively in a UI callback, outside
    /// any Store borrow. This queues an effect and never renders synchronously.
    pub(super) unsafe fn enqueue(&self, app: *mut c_void) {
        // SAFETY: prepare verified the Mana wrapper and its App-only callee.
        // This queues the stock refresh effect without retaining a host pointer.
        let refresh: unsafe extern "C" fn(*mut c_void) = unsafe { std::mem::transmute(self.0) };
        unsafe { refresh(app) };
    }
}

