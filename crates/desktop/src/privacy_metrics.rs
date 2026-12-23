//! Explicit development opt-in for one native metrics batch discard route.
//! Preparation is immutable; attachment is permitted only before host entry while suspended.
use serde::{Deserialize, Serialize};
use crate::{
    privacy_metrics_locators::{self, MetricsDiscard},
    reference_scan::ReferenceScan,
};
use phoenix_hook::image::Image;

pub(crate) fn requested() -> bool {
    crate::privacy_startup::trial_gate("EMBERCORD_METRICS_DISCARD")
        && crate::privacy_startup::reporting_choice(|r| r.disable_metrics)
}

/// Owned values only: no image borrow, reference index, native allocation or function pointer.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    found: MetricsDiscard,
    bounds: (usize, usize),
    cleanup_prefix: [u8; 26],
    patch: [u8; 6],
}

pub(crate) fn prepare_scanned(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    if !requested() {
        return Err("metrics discard: development opt-in is absent".into());
    }
    let found = privacy_metrics_locators::locate_scanned(scan)?;
    let bounds = checked_bounds(scan, found)?;
    let cleanup_prefix = scan
        .read(found.native_cleanup_target, 26)
        .ok_or("metrics discard: missing native cleanup instructions")?
        .try_into()
        .map_err(|_| "metrics discard: cleanup instruction width")?;
    let patch = branch_patch(found)?;
    Ok(Prepared {
        found,
        bounds,
        cleanup_prefix,
        patch,
    })
}

fn checked_bounds(image: &Image<'_>, found: MetricsDiscard) -> Result<(usize, usize), String> {
    if image.pointer_width != 8
        || !image.is_code(found.branch_site)
        || !image.is_code(found.native_cleanup_target)
    {
        return Err("metrics discard: invalid executable branch/cleanup image".into());
    }
    let bounds = image
        .function_bounds(found.branch_site)
        .ok_or("metrics discard: missing flusher unwind bounds")?;
    if bounds.0 >= bounds.1
        || bounds.1 - bounds.0 > 0x5000
        || found
            .branch_site
            .checked_add(6)
            .is_none_or(|end| end > bounds.1)
        || found
            .native_cleanup_target
            .checked_add(26)
            .is_none_or(|end| end > bounds.1)
        || found.native_cleanup_target < bounds.0
        || image.function_bounds(found.native_cleanup_target) != Some(bounds)
    {
        return Err(
            "metrics discard: branch and cleanup do not share proved flusher bounds".into(),
        );
    }
    Ok(bounds)
}

fn relative(next: usize, to: usize) -> Result<i32, String> {
    let next =
        i64::try_from(next).map_err(|_| "metrics discard: branch address exceeds signed range")?;
    let to =
        i64::try_from(to).map_err(|_| "metrics discard: cleanup address exceeds signed range")?;
    i32::try_from(to - next).map_err(|_| "metrics discard: cleanup exceeds rel32 reach".into())
}

fn branch_patch(found: MetricsDiscard) -> Result<[u8; 6], String> {
    if found.expected_bytes[..2] != [0x0f, 0x84] {
        return Err("metrics discard: expected original near JE is absent".into());
    }
    let original_next = found
        .branch_site
        .checked_add(6)
        .ok_or("metrics discard: JE address overflow")?;
    let original_rel = i32::from_le_bytes(
        found.expected_bytes[2..]
            .try_into()
            .map_err(|_| "metrics discard: original displacement width")?,
    );
    if original_next.checked_add_signed(original_rel as isize) != Some(found.native_cleanup_target)
    {
        return Err("metrics discard: original JE does not target native cleanup".into());
    }
    let jump_next = found
        .branch_site
        .checked_add(5)
        .ok_or("metrics discard: JMP address overflow")?;
    let rel = relative(jump_next, found.native_cleanup_target)?;
    if jump_next.checked_add_signed(rel as isize) != Some(found.native_cleanup_target) {
        return Err("metrics discard: encoded JMP does not target native cleanup".into());
    }
    let mut patch = [0xe9, 0, 0, 0, 0, 0x90];
    patch[1..5].copy_from_slice(&rel.to_le_bytes());
    Ok(patch)
}

/// Redirect the proved post-unlock branch to its existing owned-vector cleanup.
///
/// # Safety
/// The caller must be the existing suspended, pre-host-entry startup path. `image` must describe
/// the same live mapped module used to prepare these values and remain mapped. All immutable
/// reference scans must already have been dropped, and no thread may execute/read the affected
/// code or mutate this module until this operation completes. This is not a live toggle: the
/// original host entry must not have run, so this route has no already-running host flusher.
/// No claim is made about any other startup component or metrics route.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) unsafe fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<(), String> {
    if !requested() {
        return Err("metrics discard: development opt-in is absent".into());
    }
    let Prepared {
        found,
        bounds,
        cleanup_prefix,
        patch,
    } = prepared;
    if checked_bounds(image, found)? != bounds || branch_patch(found)? != patch {
        return Err("metrics discard: prepared branch/bounds changed".into());
    }
    if image.read(found.native_cleanup_target, cleanup_prefix.len())
        != Some(cleanup_prefix.as_slice())
    {
        return Err("metrics discard: native cleanup instructions changed".into());
    }
    // The final read is deliberately immediately before the shared writer. Also reject an
    // offline file image whose preferred VAs do not refer to its actual backing slice.
    let current = image
        .read(found.branch_site, found.expected_bytes.len())
        .ok_or("metrics discard: original branch is unmapped")?;
    if current != found.expected_bytes || current.as_ptr() as usize != found.branch_site {
        return Err("metrics discard: original mapped branch bytes changed".into());
    }
    // SAFETY: only the caller's suspended pre-entry contract permits this multiword write.
    // The six-byte JMP+NOP preserves the original branch span and targets the same native cleanup.
    unsafe { image.write_code(found.branch_site, &patch) }.map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_byte_je_becomes_five_byte_jmp_plus_nop_to_same_cleanup() {
        for (site, target) in [(0x1000usize, 0x2000usize), (0x2000, 0x1000)] {
            let mut original = [0x0f, 0x84, 0, 0, 0, 0];
            original[2..].copy_from_slice(&relative(site + 6, target).unwrap().to_le_bytes());
            let found = MetricsDiscard {
                branch_site: site,
                expected_bytes: original,
                native_cleanup_target: target,
            };
            let patch = branch_patch(found).unwrap();
            assert_eq!((patch[0], patch[5]), (0xe9, 0x90));
            let rel = i32::from_le_bytes(patch[1..5].try_into().unwrap());
            assert_eq!((site + 5).checked_add_signed(rel as isize), Some(target));
            assert!(
                branch_patch(MetricsDiscard {
                    native_cleanup_target: target + 1,
                    ..found
                })
                .is_err()
            );
        }
        assert!(relative(0x1000, 0x1_0000_0000).is_err());
    }
}
