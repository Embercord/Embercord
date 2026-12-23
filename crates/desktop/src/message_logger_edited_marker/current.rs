//! Current ordinary edited caption. The shared formatter also serves other surfaces.
//! Accept only the native text branch inside the current normalized message row.
use serde::{Deserialize, Serialize};
use super::{Arguments, MARKER_NAMES, ReferenceScan, owner, pinned, word};
use crate::native_layout_read::call;

#[rustfmt::skip]
const BODIES:&[(usize,usize,&str)] = &[
    (0x7f7c7cd, 0x4154, "589a9bc4e841195f2514faf083d28d3f6a44e5078a128980ac61415e7adeff0f"),
    (0x8174eea, 0x23c, "b3b3a788537260415f4a535109ea254113951548f0cf0c76e4129470ee7dea16"),
    (0xbaa0540, 0x16a, "d6722addb9da2e671ce0ebde8bda310169d5f136a8ea3d51c6637945a876d856"),
    (0x12c6842, 0x12f, "eaaa1936880ec8f6e2b27d7b342268bedad1c50fda0d890b5a98d334f48451b8"),
    (0xabd5f50, 0x18d, "5008b7eead7527d4ddddde15e427cda2a6df88e3e1cdfc7e2dba795a66566774"),
    (0xafbaa30, 0xbb, "2b7a2cb905cd4eb6ac2211ed67982636592659c3d1a60ca4a6dde539a1f8d557"),
    (0xab519d0, 0x28d, "3554eca0b445159505c6e3ccfcff0fe3d9bd42a108b49847db02314479bd5b16"),
    (0xab55680, 0x67, "a267b85a595ae06f15ff37b4b6cb3fa4ff576bd1d620cc0e97e5e5caa08e6d45"),
    (0x7ddb84a, 0x84, "a74b7f9c48564c08cb1182c618808d36cd3fde657f9597a62cb6987229527ec5"),
    (0x7f88a96, 0x79, "6dcfa706c43fb80b7fa98181ce8b286f778282a736cfc3da3dd0807c8113b87f"),
    (0x64bf280, 0x3a, "ff4c54cdad8eab3574626370a6ab8d31c49f70cd26442d026a3b4d510c9aaa75"),
    (0xa0fa918, 0x4e, "c079de2c49e24ec83dee6acd423cbf0bfa36802511f6f891b3b432360b362db5"),
    (0xdf31426, 0xed99, "cb0dd539a323a3be3aa12254370e03d51b813b73b4cf4d8725d67fa0bc17fb7a"),
    (0xdf1484a, 0x105, "2a42695d52db7efe6e99e8137be445c35460a0c0f1f8792d51a812c52b26541f"),
    (0xdf1dfc6, 0xed, "f3e14c317bb30b9a28f401fccf078ba1676b864a73eefb679c9ae1c09494d487"),
    (0xdf4bc70, 0xd9, "d8563e47b1855175114b8f149cdafdd2cda9751aeefc0c84038a9bac3b94a14b"),
    (0x7f30b96, 0x29df, "07bd2efa4aa9d8fa712ca2af5339ce9aa68041f7188109a4f00bf3685b6b3246"),
    (0x11437c30, 0x4c, "61417b5d2185abef9d84a15af620b0365d0040ed594262d401ea9dd16fe8246d"),
    (0x11437c80, 0x3c, "c3ebd2f38b1a59c249c6d85ed78169f15413b21427cfc0d319f1d745fad995c6"),
    (0x7f35c0d, 0x60, "2156501225fd6d77ef608f51e08852a2b604ec98b9ded47624c1250109e42b7a"),
    (0x6448475, 0x164e, "b5f8bbbd9401f021ea0536740bbedb49c111d17abc183ee814b2badb2249c5d8"),
];

const BODY: usize = 0x7f7c7cd;
const FORMATTER: usize = 0x8174eea;
const ROW: usize = 0x7f30b96;
const SERVICE_TABLE: usize = 0x198d3c80;

// Starting at the formatter's return slot, each step accounts for one complete
// native frame, its saved nonvolatiles and its return address. Never advance
// on a return to another service or another caller of the same formatter.
const RETURNS: [(usize, usize); 10] = [
    (0, BODY + 0x1442),
    (0xbc0, 0x7ddb84a + 0x6d),
    (0xc30, 0x7f88a96 + 0x69),
    (0xca0, 0x64bf280 + 0x34),
    (0xcf0, 0xa0fa918 + 0x47),
    (0xd40, 0xdf31426 + 0xd780),
    (0x5630, 0xdf1484a + 0xe1),
    (0x5840, 0xdf1dfc6 + 0xa4),
    (0x5aa0, 0xdf4bc70 + 0xc1),
    (0x5cd0, ROW + 0x176c),
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Current {
    base: usize,
    inspect: bool,
}

pub(super) fn locate(
    scan: &ReferenceScan<'_, '_>,
    inspect: bool,
) -> Option<(usize, usize, Current)> {
    let base = scan.pdata?.0;
    let at = |rva: usize| base + rva;
    let names = scan.find_bytes(MARKER_NAMES);
    if names.as_slice() != [at(0x17156e9f)] {
        return None;
    }
    for &(entry, len, hash) in BODIES {
        pinned(scan, at(entry), len, hash)?;
    }
    // Both names use the very same message key. The short form is installed
    // on the caption itself. Verify its setter and the Rc tooltip producer,
    // the two ordinary body adapters and the chain back to the row renderer.
    for (from, offset, to) in [
        (0x7f7c7cd, 0x143d, 0x8174eea),
        (0x7f7c7cd, 0x1477, 0xbaa0540),
        (0x7f7c7cd, 0x14d6, 0xbaa0540),
        (0x7f7c7cd, 0x1502, 0x12c6842),
        (0x8174eea, 0x1d5, 0xabd5f50),
        (0xabd5f50, 0x133, 0xafbaa30),
        (0x8174eea, 0x212, 0xab519d0),
        (0x8174eea, 0x226, 0xab55680),
        (0x7ddb84a, 0x68, 0x7f7c7cd),
        (0x7f88a96, 0x64, 0x7ddb84a),
        (0x64bf280, 0x2f, 0x7f88a96),
        (0xdf31426, 0xd77b, 0xa0fa918),
        (0xdf1484a, 0xdc, 0xdf31426),
        (0xdf1dfc6, 0x9f, 0xdf1484a),
        (0xdf4bc70, 0xbc, 0xdf1dfc6),
        (0x11437c30, 0x3e, 0x7f30b96),
        (0x11437c80, 0x2e, 0x7f35c0d),
        (0x7f35c0d, 0x52, 0x7f30b96),
    ] {
        if call(scan, at(from), offset)? != at(to) {
            return None;
        }
    }
    let refers = |ip: usize, target: usize| {
        let start = at(ip);
        let b = scan.read(start, 7)?;
        let d = i32::from_le_bytes(b[3..].try_into().ok()?);
        (start + 7)
            .checked_add_signed(d as isize)
            .filter(|v| *v == at(target))
    };
    refers(BODY + 0x1469, 0x17156e9f)?;
    refers(BODY + 0x14c8, 0x17156e9f + 18)?;
    refers(0x11437c55, SERVICE_TABLE)?;
    refers(0x11437c9d, SERVICE_TABLE)?;
    refers(0x6448766, 0x14967800)?;
    if scan.read_usize(at(0x14967800 + 0x20))? != at(0x64bf280)
        || scan.read_usize(at(SERVICE_TABLE + 8))? != at(0xdf4bc70)
        || scan.read(at(ROW + 0x1766), 2)? != b"\xff\x15"
        || scan.read(at(0xa0fa918 + 0x41), 2)? != b"\xff\x15"
    {
        return None;
    }
    Some((
        at(FORMATTER + 0x226),
        at(0xab55680),
        Current { base, inspect },
    ))
}

fn row_frame(base: usize, mut read: impl FnMut(usize) -> Option<usize>) -> Option<usize> {
    for (offset, caller) in RETURNS {
        if read(offset)? != base.checked_add(caller)? {
            return None;
        }
    }
    // The row renderer uses RBP=RSP+80h. Check the same service table it
    // used for this call before borrowing the normalized row props.
    let frame = RETURNS.last()?.0 + 8 + 0x80;
    (read(frame + 0x16e8)? == base.checked_add(SERVICE_TABLE)?).then_some(frame)
}

impl Current {
    #[cfg(feature = "native-development-hooks")]
    pub(super) fn inspecting(&self) -> bool {
        self.inspect
    }

    pub(super) fn observe(&self, args: &Arguments) {
        if !self.inspect {
            return;
        }
        // Four saved registers, 98h local bytes and the original return.
        let Some(origin) = args.rsp.checked_add(0xc0) else {
            return;
        };
        let Some(offset) = row_frame(self.base, |n| word(origin, n).map(|p| p as usize)) else {
            return;
        };
        let Some(frame) = origin.checked_add(offset) else {
            return;
        };
        // The native formatter preserves R15, which points at the very
        // scalar used for both edited names in this branch.
        let Some(message) = word(origin, 8 + 0x80 + 0xa48).map(|p| p as usize) else {
            return;
        };
        if message == 0 || message.checked_add(0x1f8) != Some(args.r15) {
            return;
        }
        // SAFETY: all enclosing returns match the complete verified body,
        // service and row. Both inputs are still live until the append returns.
        unsafe { owner::observe_row(args, frame, message) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_complete_caption_row_can_lend_its_props() {
        let base = 0x100000;
        let slot = 0x5cd0 + 8 + 0x80;
        let mut words = std::collections::BTreeMap::from(RETURNS.map(|(o, r)| (o, base + r)));
        words.insert(slot + 0x16e8, base + SERVICE_TABLE);
        assert_eq!(row_frame(base, |o| words.get(&o).copied()), Some(slot));
        for &bad in words.keys() {
            let mut last = 0;
            assert_eq!(
                row_frame(base, |o| {
                    last = o;
                    words.get(&o).map(|&v| v + usize::from(o == bad))
                }),
                None
            );
            assert_eq!(last, bad);
        }
    }
}
