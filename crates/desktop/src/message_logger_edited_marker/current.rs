//! Current ordinary edited caption. The shared formatter also serves other surfaces.
//! Accept only the native text branch inside the current normalized message row.
use serde::{Deserialize, Serialize};
use super::{Arguments, MARKER_NAMES, ReferenceScan, owner, pinned, word};
use crate::native_layout_read::call;

// Body lengths, in route order: caption body, formatter, Rc tooltip producer,
// name setter, two formatter helpers, caption append, three body adapters,
// the guarded dispatch thunk, the row service and its two adapters, the
// service entry, the row renderer, two service adapters, the row adapter and
// the owner of the body adapter's vtable.
const LENS: [usize; 21] = [
    0x4154, 0x23c, 0x16a, 0x12f, 0x18d, 0xbb, 0x28d, 0x67, 0x84, 0x79, 0x3a, 0x4e, 0xed99,
    0x105, 0xed, 0xd9, 0x29df, 0x4c, 0x3c, 0x60, 0x164e,
];

// 2.0.102170 moved part of this route without changing any length, call
// offset or frame size. Bodies holding relocated references differ. The
// caption body selects one build's set, which is used for the whole route.
#[rustfmt::skip]
const BUILDS: [[&str; 21]; 2] = [
    // Official Phoenix 2.0.101989.
    [
        "589a9bc4e841195f2514faf083d28d3f6a44e5078a128980ac61415e7adeff0f",
        "b3b3a788537260415f4a535109ea254113951548f0cf0c76e4129470ee7dea16",
        "d6722addb9da2e671ce0ebde8bda310169d5f136a8ea3d51c6637945a876d856",
        "eaaa1936880ec8f6e2b27d7b342268bedad1c50fda0d890b5a98d334f48451b8",
        "5008b7eead7527d4ddddde15e427cda2a6df88e3e1cdfc7e2dba795a66566774",
        "2b7a2cb905cd4eb6ac2211ed67982636592659c3d1a60ca4a6dde539a1f8d557",
        "3554eca0b445159505c6e3ccfcff0fe3d9bd42a108b49847db02314479bd5b16",
        "a267b85a595ae06f15ff37b4b6cb3fa4ff576bd1d620cc0e97e5e5caa08e6d45",
        "a74b7f9c48564c08cb1182c618808d36cd3fde657f9597a62cb6987229527ec5",
        "6dcfa706c43fb80b7fa98181ce8b286f778282a736cfc3da3dd0807c8113b87f",
        "ff4c54cdad8eab3574626370a6ab8d31c49f70cd26442d026a3b4d510c9aaa75",
        "c079de2c49e24ec83dee6acd423cbf0bfa36802511f6f891b3b432360b362db5",
        "cb0dd539a323a3be3aa12254370e03d51b813b73b4cf4d8725d67fa0bc17fb7a",
        "2a42695d52db7efe6e99e8137be445c35460a0c0f1f8792d51a812c52b26541f",
        "f3e14c317bb30b9a28f401fccf078ba1676b864a73eefb679c9ae1c09494d487",
        "d8563e47b1855175114b8f149cdafdd2cda9751aeefc0c84038a9bac3b94a14b",
        "07bd2efa4aa9d8fa712ca2af5339ce9aa68041f7188109a4f00bf3685b6b3246",
        "61417b5d2185abef9d84a15af620b0365d0040ed594262d401ea9dd16fe8246d",
        "c3ebd2f38b1a59c249c6d85ed78169f15413b21427cfc0d319f1d745fad995c6",
        "2156501225fd6d77ef608f51e08852a2b604ec98b9ded47624c1250109e42b7a",
        "b5f8bbbd9401f021ea0536740bbedb49c111d17abc183ee814b2badb2249c5d8",
    ],
    // Official Phoenix 2.0.102170.
    [
        "b9f165000037a936f0f3d771fa0f40e202305d96ee3e10b1ffd514d119f6be3c",
        "5f5803729b797e63dc25b51a973c3e787bd789e1980334c2defab2b98e1d8c61",
        "cd8fab0f931864b568ca16ff6d85cc202544c98090fdd1df81422a72854b59ae",
        "0f97de40d5a6b76b062a7aab7e7f10687492f804219bc935b98cd3f73fb7b8f1",
        "0ca27842854da0f7c264b2dcb1082d4e0173a7a5e5b7a9e12497dab757fef623",
        "71049f0ef4bc666dd689017383934d55d6340a71198c2cb0f83b7b274cf719be",
        "351c66c0e2541103d9dd8a9d784f9603980726e80c0f169cf0302082809f389d",
        "a267b85a595ae06f15ff37b4b6cb3fa4ff576bd1d620cc0e97e5e5caa08e6d45",
        "78f8d884c00650805f69ba6268232ac1b8afb7635ea48b4cd9a72c609c643d51",
        "6dcfa706c43fb80b7fa98181ce8b286f778282a736cfc3da3dd0807c8113b87f",
        "95f089a7669c4202ccbb6ee5a896a8599fc19d2afb131f297b719c98d7138589",
        "9f9f7e0e61f0f650102993f348eb9041a56aed14e449957e6a4c5a831f010072",
        "0cf417c6d416e73e82969ddadaa3c26b87d9cc736326072a3531ed858d336a2f",
        "c51bd646611d76d28b16ec2d803899ebce97fc0eb6c79f28c41b1efd62549451",
        "2a5d8cef166571a8d0b784530bca802b0b6fa02eb2c58e2f2f1505cd214bf5ca",
        "3c95023c110025e261778ccdcb2ef10e88c7844b390340a338ccd6bd97d5f1cc",
        "4bbd0765a05a784113c6734a2351ce9aa26f8861d474db5f5b750bb9a408d91f",
        "2a72400545527505904e96701dce1c68a95166834425f1e3e7c004a7d9a2150e",
        "31cdd660eeced0a502c0ee9f433798d2a5d45ad9c4aae0c928db81a0d1b44e9f",
        "2156501225fd6d77ef608f51e08852a2b604ec98b9ded47624c1250109e42b7a",
        "6c867af0a60784768107731e1c0037f2da68481793e50937541f747b7c559ca5",
    ],
];

// Starting at the formatter's return slot, each step accounts for one complete
// native frame, its saved nonvolatiles and its return address. Never advance
// on a return to another service or another caller of the same formatter.
// Return offsets, in the order of `Current::returns`.
const FRAMES: [(usize, usize); 10] = [
    (0, 0x1442),
    (0xbc0, 0x6d),
    (0xc30, 0x69),
    (0xca0, 0x34),
    (0xcf0, 0x47),
    (0xd40, 0xd780),
    (0x5630, 0xe1),
    (0x5840, 0xa4),
    (0x5aa0, 0xc1),
    (0x5cd0, 0x176c),
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Current {
    returns: [usize; 10],
    service_table: usize,
    inspect: bool,
}

fn unique<T>(mut found: impl Iterator<Item = T>) -> Option<T> {
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// The one direct reference into `target` at `offset` within its function.
fn caller(s: &ReferenceScan<'_, '_>, target: usize, offset: usize) -> Option<usize> {
    unique(
        s.code_refs(target..target.checked_add(1)?)
            .into_iter()
            .filter(|r| r.function.checked_add(offset) == Some(r.line.addr))
            .map(|r| r.function),
    )
}

/// The RIP-relative operand of the seven-byte instruction at `ip`.
fn refers(s: &ReferenceScan<'_, '_>, ip: usize, target: usize) -> Option<()> {
    let b = s.read(ip, 7)?;
    let d = i32::from_le_bytes(b[3..].try_into().ok()?);
    (ip.checked_add(7)?.checked_add_signed(d as isize)? == target).then_some(())
}

/// Every unwind-described function with exactly `len` bytes.
fn functions_of_len(s: &ReferenceScan<'_, '_>, len: usize) -> Vec<usize> {
    let Some((base, table, size)) = s.pdata else {
        return Vec::new();
    };
    (0..size / 12)
        .filter_map(|i| {
            let entry = table.checked_add(i * 12)?;
            let start = s.read_u32(entry)? as usize;
            let end = s.read_u32(entry + 4)? as usize;
            (end.checked_sub(start)? == len).then_some(base.checked_add(start)?)
        })
        .collect()
}

pub(super) fn locate(
    scan: &ReferenceScan<'_, '_>,
    inspect: bool,
) -> Option<(usize, usize, Current)> {
    let s = scan;
    let names = unique(s.find_bytes(MARKER_NAMES).into_iter())?;
    // Both names use the very same message key. The short form is installed
    // on the caption itself. Verify its setter and the Rc tooltip producer,
    // the two ordinary body adapters and the chain back to the row renderer.
    let body = caller(s, names, 0x1469)?;
    refers(s, body + 0x1469, names)?;
    refers(s, body + 0x14c8, names + 18)?;
    let digests = BUILDS
        .iter()
        .find(|d| pinned(s, body, LENS[0], d[0]).is_some())?;
    let formatter = call(s, body, 0x143d)?;
    let tooltip = call(s, body, 0x1477)?;
    if call(s, body, 0x14d6)? != tooltip {
        return None;
    }
    let setter = call(s, body, 0x1502)?;
    let helper = call(s, formatter, 0x1d5)?;
    let leaf = call(s, helper, 0x133)?;
    let second = call(s, formatter, 0x212)?;
    let append = call(s, formatter, 0x226)?;
    let r1 = caller(s, body, 0x68)?;
    let r2 = caller(s, r1, 0x64)?;
    let r3 = caller(s, r2, 0x2f)?;

    // The guarded thunk reaches the body adapter through an indirect call.
    // Only the row service calls it at this site.
    let (thunk, service) = unique(functions_of_len(s, LENS[11]).into_iter().filter_map(|f| {
        (s.read(f + 0x41, 2)? == b"\xff\x15").then_some(())?;
        Some((f, caller(s, f, 0xd77b)?))
    }))?;
    let p1 = caller(s, service, 0xdc)?;
    let p2 = caller(s, p1, 0x9f)?;
    let entry = caller(s, p2, 0xbc)?;

    // The row renderer calls the entry from a service table that two
    // adapters load, one directly and one through the row adapter.
    let (table, t1, t2, row, adapter) =
        unique(s.find_bytes(&entry.to_le_bytes()).into_iter().filter_map(|slot| {
            let table = slot.checked_sub(8)?;
            let t1 = caller(s, table, 0x25)?;
            let t2 = caller(s, table, 0x1d)?;
            refers(s, t1 + 0x25, table)?;
            refers(s, t2 + 0x1d, table)?;
            let row = call(s, t1, 0x3e)?;
            let adapter = call(s, t2, 0x2e)?;
            (call(s, adapter, 0x52)? == row).then_some((table, t1, t2, row, adapter))
        }))?;
    // The body adapter's vtable slot is published by its one owner.
    let owner = unique(s.find_bytes(&r3.to_le_bytes()).into_iter().filter_map(|slot| {
        let vtable = slot.checked_sub(0x20)?;
        let owner = caller(s, vtable, 0x2f1)?;
        refers(s, owner + 0x2f1, vtable)?;
        Some(owner)
    }))?;

    let route = [
        body, formatter, tooltip, setter, helper, leaf, second, append, r1, r2, r3, thunk,
        service, p1, p2, entry, row, t1, t2, adapter, owner,
    ];
    for ((&at, &len), digest) in route.iter().zip(&LENS).zip(digests) {
        pinned(s, at, len, digest)?;
    }
    if s.read(row + 0x1766, 2)? != b"\xff\x15" {
        return None;
    }
    let chain = [body, r1, r2, r3, thunk, service, p1, p2, entry, row];
    let mut returns = [0; 10];
    for ((slot, function), (_, offset)) in returns.iter_mut().zip(chain).zip(FRAMES) {
        *slot = function.checked_add(offset)?;
    }
    Some((
        formatter + 0x226,
        append,
        Current {
            returns,
            service_table: table,
            inspect,
        },
    ))
}

fn row_frame(
    returns: &[usize; 10],
    table: usize,
    mut read: impl FnMut(usize) -> Option<usize>,
) -> Option<usize> {
    for ((offset, _), &caller) in FRAMES.iter().zip(returns) {
        if read(*offset)? != caller {
            return None;
        }
    }
    // The row renderer uses RBP=RSP+80h. Check the same service table it
    // used for this call before borrowing the normalized row props.
    let frame = FRAMES.last()?.0 + 8 + 0x80;
    (read(frame + 0x16e8)? == table).then_some(frame)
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
        let Some(offset) = row_frame(&self.returns, self.service_table, |n| {
            word(origin, n).map(|p| p as usize)
        }) else {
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
        let returns: [usize; 10] = std::array::from_fn(|i| 0x100000 + i * 0x1000 + FRAMES[i].1);
        let table = 0x900000;
        let slot = 0x5cd0 + 8 + 0x80;
        let mut words =
            std::collections::BTreeMap::from(std::array::from_fn::<_, 10, _>(|i| {
                (FRAMES[i].0, returns[i])
            }));
        words.insert(slot + 0x16e8, table);
        assert_eq!(row_frame(&returns, table, |o| words.get(&o).copied()), Some(slot));
        for &bad in words.keys() {
            let mut last = 0;
            assert_eq!(
                row_frame(&returns, table, |o| {
                    last = o;
                    words.get(&o).map(|&v| v + usize::from(o == bad))
                }),
                None
            );
            assert_eq!(last, bad);
        }
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
    fn signed_current_edited_caption_route_and_row_frames() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        let (site, target, current) = locate(&scan, true).expect("current edited caption route");
        assert_eq!(call(&scan, site, 0), Some(target));
        // Each return follows a direct call, or the guarded indirect call
        // into the next frame, at the verified offset.
        for (i, &ret) in current.returns.iter().enumerate() {
            let code = scan.read(ret - 6, 6).unwrap();
            assert!(
                code[1] == 0xe8 || code[..2] == *b"\xff\x15",
                "return {i} does not follow a call"
            );
        }
        // The wrapped caption of older builds is absent.
        assert!(super::super::body_and_name_helper(&scan).is_none());
        assert!(super::super::locate(&scan, true).is_some());
    }
}
