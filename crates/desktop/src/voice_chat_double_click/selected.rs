//! Read the selected voice channel using the same Store projection as the stock voice UI.
use serde::{Deserialize, Serialize};
use crate::{
    message_actions::official_store::BorrowedArcRef,
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use phoenix_hook::x86::Abi;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    getter: usize,
}

pub(super) fn prepare(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    locate(scan)
        .map(|getter| Prepared { getter })
        .ok_or_else(|| "selected voice channel Store projection could not be verified".into())
}

fn locate(scan: &ReferenceScan<'_, '_>) -> Option<usize> {
    if Abi::of(scan) != Abi::Win64 || scan.pointer_width != 8 {
        return None;
    }

    // The channel-list renderer compares the row channel ID to the snapshot's
    // second optional pair (+0x10 tag, +0x18 ID). Neither its first pair nor the
    // workspace text route participates in this comparison.
    let source = super::rows::locate_source(scan).ok()?;
    let row = source.render;
    let snapshot = source.selected_voice_snapshot;

    // The voice panel reads the two-register optional scalar from this getter.
    // It uses the same retained Arc slot for the ordinary Store read immediately
    // afterward. Verify the retained Arc projection in both consumers.
    let panel = anchored_body(
        scan,
        b"rtc-soundboard-new-sounds",
        0x4bb,
        0x136c,
        "040ab5c5116af263f2cb848227099438dcbd318bcfc5ba40437b87d7a2248e5e",
    )?;
    let arc_slot = call(scan, panel, 0xe1)?;
    if call(scan, row, 0x33a2)? != arc_slot
        || scan.read(arc_slot, 5)? != [0x48, 0x8d, 0x41, 0x20, 0xc3]
    {
        return None;
    }
    let read_wrapper = call(scan, panel, 0x605)?;
    if scan.read(read_wrapper, 14)?
        != [
            0x48, 0x8b, 0x02, 0x48, 0x8b, 0x90, 0xe8, 0x07, 0, 0, 0x48, 0x83, 0xc2, 0x10,
        ]
    {
        return None;
    }

    let getter = pinned_call(
        scan,
        panel,
        0x5d6,
        0x6a,
        "a98db331d64f9c8ccf2fd60b0fd85dd4b53bd053c14db7732551391265a25b73",
    )?;

    // Both getters read the same +0x23f0/+0x23f8 pair under the same byte mutex.
    // The scalar getter acquires and releases it in stock code. Its only calls
    // are the native parking and waiter handoff paths.
    let lock_slow = pinned_call(
        scan,
        getter,
        0x4a,
        0x533,
        "43dd8eced5f7297fd66ffc26ea0bc376424c447f7165411a3994c67e444eeab8",
    )?;
    let unlock_slow = pinned_call(
        scan,
        getter,
        0x60,
        0x2af,
        "7b9ddd55d65e481a2605c63e79966ae329063365d604569f7935c4fb66ba5600",
    )?;
    if call(scan, snapshot, 0x68)? != lock_slow || call(scan, snapshot, 0x143)? != unlock_slow {
        return None;
    }
    Some(getter)
}

fn anchored_body(
    scan: &ReferenceScan<'_, '_>,
    anchor: &[u8],
    reference_offset: usize,
    bytes: usize,
    digest: &str,
) -> Option<usize> {
    let mut candidates = scan
        .find_bytes(anchor)
        .into_iter()
        .flat_map(|at| scan.code_refs(at..at + 1))
        .filter_map(|reference| {
            let start = reference.function;
            if start.checked_add(reference_offset)? != reference.line.addr {
                return None;
            }
            pinned(scan, start, bytes, digest)?;
            Some(start)
        });
    let candidate = candidates.next()?;
    candidates.next().is_none().then_some(candidate)
}

impl Prepared {
    /// Copies the current voice selection. An outer None means the result failed validation.
    ///
    /// # Safety
    /// The Arc comes from the current callback's validated Store on the UI thread.
    /// Hold no Store State guard or Embercord lock across this call. The native
    /// getter takes and releases its own selection mutex and may park on contention.
    pub(super) unsafe fn read(&self, arc: &BorrowedArcRef<'_>) -> Option<Option<u64>> {
        let tag: u64;
        let channel: u64;
        // SAFETY: the retained Arc slot lives through the stock getter, which takes it in
        // RCX and returns the Rust pair in RAX/RDX. Reserve the Win64 callee shadow space.
        unsafe {
            std::arch::asm!(
                "sub rsp, 32",
                "call r11",
                "add rsp, 32",
                in("r11") self.getter,
                in("rcx") arc.as_ptr(),
                lateout("rax") tag,
                lateout("rdx") channel,
                clobber_abi("C"),
            );
        }
        selection(tag, channel)
    }
}

fn selection(tag: u64, channel: u64) -> Option<Option<u64>> {
    match tag {
        0 => Some(None),
        1 if channel != 0 => Some(Some(channel)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_valid_active_voice_selection_can_bypass_the_pair() {
        assert_eq!(selection(0, u64::MAX), Some(None));
        assert_eq!(selection(1, 21), Some(Some(21)));
        assert_eq!(selection(1, 0), None);
        assert_eq!(selection(2, 21), None);
        assert_eq!(selection(0x101, 21), None);
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed official file"]
    fn official_selected_voice_projection() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official file");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        prepare(&ReferenceScan::new(file.image())).unwrap();
    }
}
