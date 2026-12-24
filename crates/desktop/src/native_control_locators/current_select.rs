//! Immutable Select ABI evidence for Phoenix 2.0.101989 and 2.0.102170.
use super::*;
use crate::native_layout_read::{call, pinned};
use embercord_core::install::sha256;

const TYPE: &[u8] = b"leyline::hosted::select::Select";
const ID: &[u8] = b"playground-pseudo";

// Whole bodies retain the reviewed branches, argument registers and moves.
// Leaf fingerprints cover complete direct targets without unwind entries.
// Lengths and the unwind flag, in the order of `Route::bodies`.
#[rustfmt::skip]
const SHAPES: [(usize, bool); 30] = [
    // Select construction, borrowed source records and the owned SharedString pair.
    (0x59f, true), // host
    (0x28d, true), // constructor
    (0xee, true), // options
    (0x35, true), // choice reserve
    (0xc2, true), // choice constructor
    (0x97, true), // value
    (0x71, true), // shared string
    (0x113, true), // inline string
    (0x1e, false), // option drop
    (0x25, true), // string last drop
    (0x2d, false), // string free

    // Typed Rc callback setup, call, and release.
    (0xda, true), // callback builder
    (0x123, true), // callback fn
    (0x49, true), // callback once
    (0x5, false), // callback drop
    (0x92, true), // callback rc drop

    // Owned AnyElement conversion through both arena routes and its paired destruction.
    (0x8e, true), // into any
    (0x1d2, true), // arena convert
    (0x196, true), // arena slow allocate
    (0xef, true), // arena move
    (0x1c, true), // arena once
    (0x1bf, true), // arena shared
    (0x31, true), // element drop
    (0x8e, true), // widget frame drop
    (0x57b, true), // widget drop
    (0x246, true), // choice drop
    (0x2fe, true), // direct widget drop
    (0x2a, true), // choice vec drop
    (0x5d, true), // choice slice drop
    (0x10, false), // choice vec free
];

// 2.0.102170 moved part of this code without changing any length, call
// offset or table layout. Bodies holding relocated references differ. The
// host body selects one build's set, which is used for every witness.
#[rustfmt::skip]
const BUILDS: [[&str; 30]; 2] = [
    // Official Phoenix 2.0.101989.
    [
        "e798d23b7e62317b61b1139bfe030e9ca23fc3f29b5944001c05592862e0a49f",
        "121836266a43531f36673e98f02e590604878cdea6f209f06ba4decc3f35283a",
        "4a0ebc88ae010f41e378061fb6c56eb3539f89862a91ac4b60037820ea29d4b9",
        "7446578e8d7c0e5ad7599c002b80aea38307415a4b469b4ea41944e7f4edb2e9",
        "2c7df80f7f193bc9ce25d1aacf2dc2092cc708836d9c9233e319fe88e0bf38b5",
        "7f9da53f2b7add6cb1c33af826f5f0051d7e5427f3ad5c7fd7f12df8b53c0714",
        "d197221597115919e010ef4521b9eb1b96284ed915b64f15f4e55b453e7d9ac7",
        "8d18be17a191912716d1864029cf8b23a86f66656c96a217e060d55c8cc83487",
        "6937f7ddfa21ef705399c3987565f086c4cf27091d89b9a945d92b52ea635755",
        "66045217a6966e1a9cfb55e526828970c052b07eee7242dcf053cafd21cde3ef",
        "1ddc200f3c1ffab9b1bb44d559eca480969c483c4dfcff2cf66ef44670ab145f",
        "62c7ab3904b8ff5405ff653d36af952c361e1e19c21a8a74a46b15ed7064b6bb",
        "85a2e73a4722ad4b5b71f2569ccb9ed64d7c444bfedcd662558535db8a46ccc2",
        "f8cedd5bcfb37a70ac57a572f047981b817afd83f72d16fb1e79684a2847048d",
        "808fb37df7945249f773cfab6876631735dfc45bade7e2dc719df947fd77d98d",
        "328dcf7d02ef0f11080ca7d7dd7e41a97971ca0d5a9edcfe66b4b8809c1b367e",
        "c63e47aa3eccb1f2c2b73187a02e9e2bc2d26b784973c67afed5073e94ad106f",
        "9bb34c9b5ea2ccfd359f27ea52a1db53ae096756dcb664c320efc3327081e41b",
        "7f2f1250a9b01cfa25ea27ed60dd229e03d2ecd80281ccc61231d749ed1fd291",
        "2a895d03476b3e5af2a3ed356e58c785f3b0209dc6ce7b0ed8851130d9cb2906",
        "3b1eb596a5d36456d429a63df42a41eb0937a31738c1165719fc6b031994c92f",
        "5c951a5d797c2ca6ee21752542c767ff96a3a5be58d444e8415bb148c4b999b9",
        "2c42d504fdb77772b06729c38b2afa262b91db422c410f2249e68cdf46e97008",
        "7098bbad7a6ecfb1743068d34e8512f84aeca638cb2712c58ec6c6184bb57779",
        "38551c1764ca3b7fb7a37bd3c43d292f2ba81305ac4906248fa4370a49999653",
        "b12435606d290ad630bac9638a55a1ec11678aaeb67c1a5824c953eff7b5a0c8",
        "2cb0d741bd1e1e19d4c52094bd270dff048f5412890025186b67b4d3d1e4e27c",
        "1d6f41bafbbffc18fc9439fba6751bc1c9a9bec3772ae7668805a8192d1696d5",
        "16f228ebf6cf7ada312fe30797f634269034b6011a70d19fa59c831a8d41b1da",
        "92e4abb6bc4fa4d0ea4f90f573d5b4c982aa5c3aadbad64dfff12b00acae4031",
    ],
    // Official Phoenix 2.0.102170.
    [
        "da5cefb2a1b631dbf1f58b8e52d1ee4b736af479d9def7279d531b84f8a6f84c",
        "26301a8ec9cf12be538a2d3559f4433e9a3be662267ba805f62b276bce42461e",
        "9f85a6aeafff54ff85478749f892ad8f67dfe5972ad8d892655e135bb2159b0a",
        "931a6b7602de1a402451a70a36819199bc9d5b99f20f976a088e41b4a5b06b8f",
        "2c7df80f7f193bc9ce25d1aacf2dc2092cc708836d9c9233e319fe88e0bf38b5",
        "b11055f3789c81980204b59890ffa3aea595ba2d47325391d2f95ab7da86a26f",
        "12a4c8034e67c267e5e0974dfa075a92da2ecec736ed8d5cdf0e39d6f792dcec",
        "c4fa3149f008f52f259211370cfe747876b3679da3d398af6f23b51a7be666a8",
        "9fd3d5c1b23a28563ee0696684461838d7927d5d493df6d4ffcb9b59de982c5e",
        "9a0389fb0224f3dcafc4cc7b8a56e55490c9a5b9608241a71a8a4434896473fd",
        "1ddc200f3c1ffab9b1bb44d559eca480969c483c4dfcff2cf66ef44670ab145f",
        "f20eb7179d0941f15caac9ded838bccd1264a5bff46af93ab23e7e152a071e78",
        "e4281fbaf9461d13866901143bedc1a4f6873a8f1de0e9d2fc6cf2504e94123d",
        "62cc574f620a887d1de70fb1f9428f2dda22bc6d07420b711c94615007dbfb2a",
        "808fb37df7945249f773cfab6876631735dfc45bade7e2dc719df947fd77d98d",
        "4ce9c6db0448791e779bdb0187cfb53deb2d425c6dabbbd06352eb296e6e857f",
        "0799422588bbba3666a0e73c0c9560d71d8f6e5904ce78fc5175dd66ce85a465",
        "b5c41f853ff3784cb7dbc6daf5f3e7227e0094037e8688bb2559e2c6135ab701",
        "e67758a50d349c859561cd3a05e0bfbec70dd0e371957a603cd6ee17c79f4348",
        "3312afa5ffe1ba471403f9dfe42420bacb6b5a476431c23a017689869635ddaa",
        "3b1eb596a5d36456d429a63df42a41eb0937a31738c1165719fc6b031994c92f",
        "dc7e68952221dfe3e01b09a41e38f74c2ff7d202ee7cd03917828f829b228f5f",
        "2c42d504fdb77772b06729c38b2afa262b91db422c410f2249e68cdf46e97008",
        "7098bbad7a6ecfb1743068d34e8512f84aeca638cb2712c58ec6c6184bb57779",
        "3c453545e84076da66272011235a292cb2342e492f7477dbc965b689de3af5dd",
        "1d51b3d7ec08ad4a7db66da98b29e32ba7af50aa06e1eebcb167a1bb926aac44",
        "0daf2ee24cd0456fafeeac02fc88e37df4a3a3102cb32d6b008ae12fce5d85eb",
        "1d6f41bafbbffc18fc9439fba6751bc1c9a9bec3772ae7668805a8192d1696d5",
        "16f228ebf6cf7ada312fe30797f634269034b6011a70d19fa59c831a8d41b1da",
        "92e4abb6bc4fa4d0ea4f90f573d5b4c982aa5c3aadbad64dfff12b00acae4031",
    ],
];

fn unique<T>(mut found: impl Iterator<Item = T>) -> Option<T> {
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// The seven-byte RIP-relative operand at `site`.
fn operand(s: &ReferenceScan<'_, '_>, site: usize) -> Option<usize> {
    let line = x86::disasm(s.read(site, 7)?, site, 1).pop()?;
    (line.len == 7).then_some(line.target?)
}

/// The direct call or jump target at `site`.
fn branch(s: &ReferenceScan<'_, '_>, site: usize) -> Option<usize> {
    let line = x86::disasm(s.read(site, 5)?, site, 1).pop()?;
    (line.len == 5 && (line.text.starts_with("call ") || line.text.starts_with("jmp ")))
        .then_some(line.target?)
}

struct Route {
    bodies: [usize; 30],
    host_id: usize,
    type_name: usize,
}

/// Resolve every witness from the host that loads the reference ID. No
/// address comes from a constant; every edge is checked against the code.
fn route(s: &ReferenceScan<'_, '_>) -> Option<Route> {
    let host_id = unique(s.find_bytes(ID).into_iter())?;
    let host = unique(
        s.code_refs(host_id..host_id + 1)
            .into_iter()
            .filter(|r| r.function.checked_add(0xdf) == Some(r.line.addr))
            .map(|r| r.function),
    )?;
    let c = |f: usize, o: usize| call(s, f, o);
    let new = c(host, 0xf3)?;
    let extend = c(host, 0x207)?;
    let value = c(host, 0x2d1)?;
    let callback = c(host, 0x2f0)?;
    let into_any = c(host, 0x30f)?;
    let reserve = c(extend, 0x44)?;
    let choice = c(extend, 0x9a)?;
    let string = c(choice, 0x23)?;
    if c(choice, 0x33)? != string || c(value, 0x29)? != string {
        return None;
    }
    let inline = c(string, 0x1c)?;
    let option_drop = c(value, 0x56)?;
    let rc_drop = c(callback, 0x8c)?;
    let callbacks = operand(s, callback + 0xa1)?;
    let callback_drop = s.read_usize(callbacks)?;
    let once = s.read_usize(callbacks + 0x18)?;
    let callback_fn = s.read_usize(callbacks + 0x20)?;
    if c(once, 0x33)? != callback_fn {
        return None;
    }
    let last_drop = c(callback_fn, 0xe5)?;
    let string_free = branch(s, last_drop + 0x1a)?;
    let type_name = operand(s, into_any + 0x5a)?;
    let convert = c(into_any, 0x7d)?;
    let moved = c(convert, 0x92)?;
    let slow = c(convert, 0x15d)?;
    let arenas = operand(s, convert + 0x84)?;
    let arena_once = s.read_usize(arenas + 0x18)?;
    let shared = s.read_usize(arenas + 0x20)?;
    let elements = operand(s, convert + 0x112)?;
    let element_drop = s.read_usize(elements)?;
    if operand(s, slow + 0x147)? != elements
        || operand(s, shared + 0x10b)? != element_drop
        || operand(s, slow + 0x107)? != element_drop
    {
        return None;
    }
    let frame_drop = c(element_drop, 0x16)?;
    let widget_drop = c(frame_drop, 0x24)?;
    let choice_drop = c(widget_drop, 0x77)?;
    if c(choice_drop, 0x32)? != last_drop || c(choice_drop, 0x58)? != last_drop {
        return None;
    }
    // The direct widget destructor releases the same optional strings as
    // the value builder, and the choice vector through its own drop. Other
    // widgets share that shape, so only a signed body identifies this one.
    let direct_drop = unique(
        s.code_refs(option_drop..option_drop + 1)
            .into_iter()
            .filter(|r| r.function.checked_add(0x53) == Some(r.line.addr))
            .map(|r| r.function)
            .filter(|&f| {
                c(f, 0x75) == Some(option_drop)
                    && BUILDS
                        .iter()
                        .any(|d| pinned(s, f, SHAPES[26].0, d[26]).is_some())
            }),
    )?;
    let vec_drop = c(direct_drop, 0x31)?;
    let slice_drop = c(vec_drop, 0x16)?;
    let vec_free = branch(s, vec_drop + 0x25)?;
    // The callback table is a typed Rc callback; the element table carries
    // the 0x850-byte AnyElement frame. Check their remaining words.
    if s.read_usize(callbacks + 8)? != 0x20
        || s.read_usize(callbacks + 0x10)? != 8
        || s.read_usize(callbacks + 0x28)? != callback_fn
        || s.read_usize(arenas)? != 0
        || s.read_usize(arenas + 8)? != 0x10
        || s.read_usize(arenas + 0x10)? != 8
        || s.read_usize(elements + 8)? != 0x850
        || s.read_usize(elements + 0x10)? != 8
        || s.read(type_name, TYPE.len())? != TYPE
    {
        return None;
    }
    Some(Route {
        bodies: [
            host, new, extend, reserve, choice, value, string, inline, option_drop, last_drop,
            string_free, callback, callback_fn, once, callback_drop, rc_drop, into_any, convert,
            slow, moved, arena_once, shared, element_drop, frame_drop, widget_drop, choice_drop,
            direct_drop, vec_drop, slice_drop, vec_free,
        ],
        host_id,
        type_name,
    })
}

pub(super) fn recognizes(s: &ReferenceScan<'_, '_>) -> bool {
    s.pdata.is_some() && route(s).is_some()
}

pub(super) fn locate(s: &ReferenceScan<'_, '_>) -> Result<Select, String> {
    if x86::Abi::of(s) != x86::Abi::Win64 || s.pointer_width != 8 {
        return Err("current Select host or ABI changed".into());
    }
    let route = route(s).ok_or("current Select host or ABI changed")?;
    let host = route.bodies[0];
    let digests = BUILDS
        .iter()
        .find(|d| pinned(s, host, SHAPES[0].0, d[0]).is_some())
        .ok_or("current Select body changed: host")?;
    for (index, ((&start, &(bytes, unwind)), digest)) in
        route.bodies.iter().zip(&SHAPES).zip(digests).enumerate()
    {
        let matches = s.is_code(start)
            && if unwind {
                pinned(s, start, bytes, digest).is_some()
            } else {
                s.read(start, bytes)
                    .is_some_and(|body| sha256(body) == *digest)
            };
        if !matches {
            return Err(format!("current Select body changed: witness {index}"));
        }
    }
    let [_, new, extend, _, _, value, string, _, option_drop, ..] = route.bodies;
    let into_any = route.bodies[16];
    // The host loads its reference ID and the converter its type name.
    if operand(s, host + 0xdf) != Some(route.host_id)
        || operand(s, into_any + 0x5a) != Some(route.type_name)
    {
        return Err("current Select source or arena bindings changed".into());
    }
    Ok(Select {
        choice_string: Some(string),
        new,
        into_any,
        options: extend,
        options_offset: Some(0x200),
        value,
        callback_offset: 0x3a0,
        string_drop: option_drop,
        size: 0x478,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to the signed current file"]
    fn signed_current_select_witnesses() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let scan = ReferenceScan::new(file.image());
        assert!(recognizes(&scan));
        let select = locate(&scan).expect("current Select ABI changed");
        assert_eq!(select.choice_string, Some(call(&scan, select.value, 0x29).unwrap()));
    }
}
