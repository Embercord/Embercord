//! Offline compatibility evidence for the stock USER_VOLUME slider's units.
//! This observes file bytes only. The shared range constructor is checked separately.
use crate::reference_scan::ReferenceScan;
use embercord_core::install::sha256;
use phoenix_hook::x86;

const USER_LABELS: &[u8] = b"User VolumeUSER_VOLUMEuser-volume";
const USER_TASK: &[u8] =
    b"discord_desktop_voice::voice::user_volume::slider_for::{{closure}}::{{closure}}";

#[derive(Debug, PartialEq)]
pub(crate) struct UserSliderVolumeUnits {
    pub display_read_ceiling: f64,
    pub local_write_ceiling: f32,
}

/// The verified stock user branch carries its own entity, target and context operands.
/// A live menu caller and the independent mute entry require separate evidence.
pub(crate) fn inspect(scan: &ReferenceScan<'_, '_>) -> Option<UserSliderVolumeUnits> {
    if scan.pointer_width != 8 {
        return None;
    }
    // Phoenix includes the English label twice. Only the exact menu
    // branch can identify the user callback. Reject ambiguous owners.
    let mut menus = scan
        .find_bytes_iter(USER_LABELS)
        .flat_map(|label| scan.code_refs(label..label + 1))
        .filter_map(|reference| {
            let menu = reference.function;
            if reference.line.addr != menu.checked_add(0x26d)? {
                return None;
            }
            pinned(
                scan,
                menu,
                0x437,
                "fe3b251da31b3da2e79c5c782bf88bac07f004bfbe62b55df8967b75303907a9",
            )
        });
    let menu = menus.next().expect("signed user menu and label reference");
    if menus.next().is_some() {
        return None;
    }
    let to_display = pinned(
        scan,
        call(scan, menu + 0x105)?,
        0x71,
        "1b8164151c3dfdc419ea9b833f8d9317c2f0e078a51455352bacd62bf5350f86",
    )?;
    let subscribe = pinned(
        scan,
        call(scan, menu + 0x156)?,
        0xbd,
        "25078cf07592ff7fa9a3db05478ed072a216198895e2ae4dd0c8c5d65d9e4bf0",
    )?;
    let subscriber_table = target(scan, subscribe + 0x81, 7)?;
    let changed = table_entry(scan, subscriber_table, 0x48, 0x20)?;
    let changed = pinned(
        scan,
        changed,
        0x1d8,
        "efdbec3e7f0a5de3f0397ff4079426acc7a8a2af02b35342c55412750a8cf6b1",
    )?;
    let to_local = pinned(
        scan,
        call(scan, changed + 0xd0)?,
        0x71,
        "efbd0b0b2712a773f80e24f00edcf46d306ac47730c8956667b141842d4b1879",
    )?;

    // The subscriber takes the non-stream branch, resolves the captured owner,
    // and boxes the exact u64 target, owner, local f32 and context byte.
    let task = pinned(
        scan,
        call(scan, changed + 0x173)?,
        0x152,
        "d093fd5db8c312b2d0ad457677a438cb8cb99a494dee3d53daab59ff5097a506",
    )?;
    let boxed = pinned(
        scan,
        call(scan, task + 0x85)?,
        0x92,
        "4d99c232d90bc6da4aee34a21caeeb35af78d5d8874b40b4b2576d71777c6a2c",
    )?;
    let name = target(scan, boxed + 0x62, 7)?;
    if scan.read(name, USER_TASK.len())? != USER_TASK {
        return None;
    }
    let task_table = target(scan, boxed + 0x53, 7)?;
    let run = table_entry(scan, task_table, 0x18, 0x18)?;
    let run = pinned(
        scan,
        run,
        0x84,
        "fc3d19d78a039d9bba08acb94cc8200df40bd9e3b839074100b81e27c12437eb",
    )?;
    let set = pinned(
        scan,
        call(scan, run + 0x39)?,
        0x7c1,
        "2499e01b3acbbcc13a2ba9f59b58d739ca9a07239335e52900c899a61387128e",
    )?;

    // Display f32 widens to f64. For x = display / 100, the low branch is
    // x^2.8 and the high branch is 10^((x - 1) * 6 / 20). Both multiply by 100
    // before narrowing. Nonpositive input returns +0. The setter then clamps
    // the local f32 separately, and normalizes its decoded 100% neighborhood.
    let operands = [
        (0x13, 100.0),
        (0x1b, 1.0),
        (0x29, 2.8),
        (0x37, -1.0),
        (0x3f, 6.0),
        (0x47, 20.0),
        (0x4f, 10.0),
        (0x60, 100.0),
    ];
    for (offset, expected) in operands {
        if double_operand(scan, to_local + offset)? != expected {
            return None;
        }
    }
    // The inverse widens the local f32, takes the 1/2.8 power below unity,
    // and uses 1 + log10(x) * 20 / 6 above it. Its ceiling is applied in f64.
    let operands = [
        (0x16, 100.0),
        (0x1e, 1.0),
        (0x2c, 1.0 / 2.8),
        (0x40, 20.0),
        (0x48, 6.0),
        (0x50, 1.0),
        (0x58, 100.0),
    ];
    for (offset, expected) in operands {
        if double_operand(scan, to_display + offset)? != expected {
            return None;
        }
    }
    let display_read_ceiling = double_operand(scan, to_display + 0x60)?;
    let local_ceiling = target(scan, set + 0x15a, 8)?;
    let local_write_ceiling = f32::from_bits(scan.read_u32(local_ceiling)?);
    let unity_level = target(scan, set + 0x1e1, 8)?;
    (display_read_ceiling == 200.0
        && local_write_ceiling == 200.0
        && double_operand(scan, set + 0x1d3)? == 1.0
        && f32::from_bits(scan.read_u32(unity_level)?) == 100.0)
        .then_some(UserSliderVolumeUnits {
            display_read_ceiling,
            local_write_ceiling,
        })
}

fn pinned(scan: &ReferenceScan<'_, '_>, start: usize, len: usize, digest: &str) -> Option<usize> {
    (scan.is_code(start)
        && scan.function_bounds(start) == Some((start, start.checked_add(len)?))
        && sha256(scan.read(start, len)?) == digest)
        .then_some(start)
}

fn target(scan: &ReferenceScan<'_, '_>, at: usize, len: usize) -> Option<usize> {
    let line = x86::disasm(scan.read(at, len)?, at, 1).pop()?;
    line.target.filter(|_| line.len == len)
}

fn call(scan: &ReferenceScan<'_, '_>, at: usize) -> Option<usize> {
    (scan.read(at, 1)? == [0xe8]).then_some(())?;
    target(scan, at, 5).filter(|&address| scan.is_code(address))
}

fn table_entry(
    scan: &ReferenceScan<'_, '_>,
    table: usize,
    size: usize,
    slot: usize,
) -> Option<usize> {
    (!scan.is_code(table)
        && scan.read_usize(table + 8)? == size
        && scan.read_usize(table + 0x10)? == 8)
        .then_some(())?;
    scan.read_usize(table + slot)
}

fn double_operand(scan: &ReferenceScan<'_, '_>, instruction: usize) -> Option<f64> {
    let address = target(scan, instruction, 8)?;
    Some(f64::from_le_bytes(scan.read(address, 8)?.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed 2.0.101989 file"]
    fn signed_user_volume_converts_display_units_before_the_stock_local_clamp() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let data = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &data).unwrap();
        let scan = ReferenceScan::new(file.image());
        let units = inspect(&scan).expect("stock USER_VOLUME callback and conversion");
        assert_eq!(units.display_read_ceiling, 200.0);
        assert_eq!(units.local_write_ceiling, 200.0);
    }
}
