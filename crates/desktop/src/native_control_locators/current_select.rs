//! Immutable Select ABI evidence for Phoenix 2.0.101989.
use super::*;
use crate::native_layout_read::{call, pinned};
use embercord_core::install::sha256;

const HOST: usize = 0xe9ef6a0;
const HOST_ID: usize = 0x18972848;
const TYPE_NAME: usize = 0x175812e6;
const TYPE: &[u8] = b"leyline::hosted::select::Select";
const ID: &[u8] = b"playground-pseudo";
const NEW: usize = 0xf5133f2;
const EXTEND: usize = 0x1cb165;
const CHOICE: usize = 0xe08ddf7;
const VALUE: usize = 0xf514171;
const CALLBACK: usize = 0xf514615;
const INTO_ANY: usize = 0xb0bd7c0;
const STRING: usize = 0xdce5663;
const OPTION_DROP: usize = 0x9706bc0;
const STRING_LAST_DROP: usize = 0xd002f5d;

// Whole bodies retain the reviewed branches, argument registers and moves.
// Leaf fingerprints cover complete direct targets without unwind entries.
#[rustfmt::skip]
const WITNESSES: &[(usize, usize, bool, &str)] = &[
    // Select construction, borrowed source records and the owned SharedString pair.
    (0xe9ef6a0, 0x59f, true, "e798d23b7e62317b61b1139bfe030e9ca23fc3f29b5944001c05592862e0a49f"), // host
    (0xf5133f2, 0x28d, true, "121836266a43531f36673e98f02e590604878cdea6f209f06ba4decc3f35283a"), // constructor
    (0x1cb165, 0xee, true, "4a0ebc88ae010f41e378061fb6c56eb3539f89862a91ac4b60037820ea29d4b9"), // options
    (0xaeb1ed0, 0x35, true, "7446578e8d7c0e5ad7599c002b80aea38307415a4b469b4ea41944e7f4edb2e9"), // choice reserve
    (0xe08ddf7, 0xc2, true, "2c7df80f7f193bc9ce25d1aacf2dc2092cc708836d9c9233e319fe88e0bf38b5"), // choice constructor
    (0xf514171, 0x97, true, "7f9da53f2b7add6cb1c33af826f5f0051d7e5427f3ad5c7fd7f12df8b53c0714"), // value
    (0xdce5663, 0x71, true, "d197221597115919e010ef4521b9eb1b96284ed915b64f15f4e55b453e7d9ac7"), // shared string
    (0xdce5550, 0x113, true, "8d18be17a191912716d1864029cf8b23a86f66656c96a217e060d55c8cc83487"), // inline string
    (0x9706bc0, 0x1e, false, "6937f7ddfa21ef705399c3987565f086c4cf27091d89b9a945d92b52ea635755"), // option drop
    (0xd002f5d, 0x25, true, "66045217a6966e1a9cfb55e526828970c052b07eee7242dcf053cafd21cde3ef"), // string last drop
    (0xb4b5ce0, 0x2d, false, "1ddc200f3c1ffab9b1bb44d559eca480969c483c4dfcff2cf66ef44670ab145f"), // string free

    // Typed Rc callback setup, call, and release.
    (0xf514615, 0xda, true, "62c7ab3904b8ff5405ff653d36af952c361e1e19c21a8a74a46b15ed7064b6bb"), // callback builder
    (0xf5590c0, 0x123, true, "85a2e73a4722ad4b5b71f2569ccb9ed64d7c444bfedcd662558535db8a46ccc2"), // callback fn
    (0xf563e40, 0x49, true, "f8cedd5bcfb37a70ac57a572f047981b817afd83f72d16fb1e79684a2847048d"), // callback once
    (0x752e0, 0x5, false, "808fb37df7945249f773cfab6876631735dfc45bade7e2dc719df947fd77d98d"), // callback drop
    (0xa7226e0, 0x92, true, "328dcf7d02ef0f11080ca7d7dd7e41a97971ca0d5a9edcfe66b4b8809c1b367e"), // callback rc drop

    // Owned AnyElement conversion through both arena routes and its paired destruction.
    (0xb0bd7c0, 0x8e, true, "c63e47aa3eccb1f2c2b73187a02e9e2bc2d26b784973c67afed5073e94ad106f"), // into any
    (0xa48a6f0, 0x1d2, true, "9bb34c9b5ea2ccfd359f27ea52a1db53ae096756dcb664c320efc3327081e41b"), // arena convert
    (0x13e15b20, 0x196, true, "7f2f1250a9b01cfa25ea27ed60dd229e03d2ecd80281ccc61231d749ed1fd291"), // arena slow allocate
    (0xb98a6c0, 0xef, true, "2a895d03476b3e5af2a3ed356e58c785f3b0209dc6ce7b0ed8851130d9cb2906"), // arena move
    (0xa677ce0, 0x1c, true, "3b1eb596a5d36456d429a63df42a41eb0937a31738c1165719fc6b031994c92f"), // arena once
    (0xa5e88c0, 0x1bf, true, "5c951a5d797c2ca6ee21752542c767ff96a3a5be58d444e8415bb148c4b999b9"), // arena shared
    (0xa4d68a0, 0x31, true, "2c42d504fdb77772b06729c38b2afa262b91db422c410f2249e68cdf46e97008"), // element drop
    (0xa4cf240, 0x8e, true, "7098bbad7a6ecfb1743068d34e8512f84aeca638cb2712c58ec6c6184bb57779"), // widget frame drop
    (0xa5159b0, 0x57b, true, "38551c1764ca3b7fb7a37bd3c43d292f2ba81305ac4906248fa4370a49999653"), // widget drop
    (0xac83f70, 0x246, true, "b12435606d290ad630bac9638a55a1ec11678aaeb67c1a5824c953eff7b5a0c8"), // choice drop
    (0xf531201, 0x2fe, true, "2cb0d741bd1e1e19d4c52094bd270dff048f5412890025186b67b4d3d1e4e27c"), // direct widget drop
    (0x73a88, 0x2a, true, "1d6f41bafbbffc18fc9439fba6751bc1c9a9bec3772ae7668805a8192d1696d5"), // choice vec drop
    (0xb0c25c0, 0x5d, true, "16f228ebf6cf7ada312fe30797f634269034b6011a70d19fa59c831a8d41b1da"), // choice slice drop
    (0xaa9ea20, 0x10, false, "92e4abb6bc4fa4d0ea4f90f573d5b4c982aa5c3aadbad64dfff12b00acae4031"), // choice vec free
];

pub(super) fn recognizes(s: &ReferenceScan<'_, '_>) -> bool {
    let Some((base, _, _)) = s.pdata else {
        return false;
    };
    base.checked_add(HOST_ID)
        .is_some_and(|id| s.read(id, ID.len()) == Some(ID))
        && base
            .checked_add(TYPE_NAME)
            .is_some_and(|name| s.read(name, TYPE.len()) == Some(TYPE))
}

pub(super) fn locate(s: &ReferenceScan<'_, '_>) -> Result<Select, String> {
    let (base, _, _) = s.pdata.ok_or("current Select requires PE64")?;
    base.checked_add(0x1933e630)
        .ok_or("current Select address overflow")?;
    if x86::Abi::of(s) != x86::Abi::Win64 || s.pointer_width != 8 || !recognizes(s) {
        return Err("current Select host or ABI changed".into());
    }
    let at = |rva| base + rva;
    for &(rva, bytes, unwind, digest) in WITNESSES {
        let start = at(rva);
        let matches = s.is_code(start)
            && if unwind {
                pinned(s, start, bytes, digest).is_some()
            } else {
                s.read(start, bytes)
                    .is_some_and(|body| sha256(body) == digest)
            };
        if !matches {
            return Err(format!("current Select body changed at RVA {rva:#x}"));
        }
    }

    // The host extends the initialized Vec at widget +0x200 in place. The
    // extender reads a 0x28-byte SourceChoice and moves the 0x138-byte result
    // only after constructing both owned strings.
    let native_calls = [
        (HOST, 0xe9ef793, NEW),
        (HOST, 0xe9ef8a7, EXTEND),
        (HOST, 0xe9ef971, VALUE),
        (HOST, 0xe9ef990, CALLBACK),
        (HOST, 0xe9ef9af, INTO_ANY),
        (EXTEND, 0x1cb1ff, CHOICE),
        (CHOICE, 0xe08de1a, STRING),
        (CHOICE, 0xe08de2a, STRING),
        (VALUE, 0xf51419a, STRING),
        (VALUE, 0xf5141c7, OPTION_DROP),
        (INTO_ANY, 0xb0bd83d, 0xa48a6f0),
        (0xa48a6f0, 0xa48a782, 0xb98a6c0),
        (0xa48a6f0, 0xa48a84d, 0x13e15b20),
        (0xa4d68a0, 0xa4d68b6, 0xa4cf240),
        (0xa4cf240, 0xa4cf264, 0xa5159b0),
        (0xa5159b0, 0xa515a27, 0xac83f70),
        (0xac83f70, 0xac83fa2, STRING_LAST_DROP),
        (0xac83f70, 0xac83fc8, STRING_LAST_DROP),
        (0xf563e40, 0xf563e73, 0xf5590c0),
        (0xf5590c0, 0xf5591a5, STRING_LAST_DROP),
    ];
    if native_calls
        .iter()
        .any(|&(caller, site, target)| call(s, at(caller), site - caller) != Some(at(target)))
    {
        return Err("current Select construction or ownership edges changed".into());
    }

    // The signed RIP-relative loads bind the converter and callback to these
    // exact tables. Both element allocation branches install the same drop.
    let bindings = [
        (0xe9ef77f, HOST_ID),
        (0xb0bd81a, TYPE_NAME),
        (0xf5146b6, 0x1933e600),
        (0xa48a774, 0x1752fe08),
        (0xa48a802, 0x1753a4c0),
        (0x13e15c67, 0x1753a4c0),
        (0xa5e89cb, 0xa4d68a0),
        (0x13e15c27, 0xa4d68a0),
    ];
    if !bindings.into_iter().all(|(instruction, target)| {
        let site = at(instruction);
        s.read(site, 7).is_some_and(|bytes| {
            x86::disasm(bytes, site, 1)
                .first()
                .is_some_and(|line| line.len == 7 && line.target == Some(at(target)))
        })
    }) {
        return Err("current Select source or arena bindings changed".into());
    }

    let tables: [(usize, &[usize]); 3] = [
        (
            0x1933e600,
            &[
                at(0x752e0),
                0x20,
                8,
                at(0xf563e40),
                at(0xf5590c0),
                at(0xf5590c0),
            ],
        ),
        (0x1752fe08, &[0, 0x10, 8, at(0xa677ce0), at(0xa5e88c0)]),
        (0x1753a4c0, &[at(0xa4d68a0), 0x850, 8]),
    ];
    if !tables.into_iter().all(|(table, expected)| {
        expected
            .iter()
            .enumerate()
            .all(|(index, &value)| s.read_usize(at(table) + index * 8) == Some(value))
    }) {
        return Err("current Select callback or AnyElement table changed".into());
    }

    Ok(Select {
        choice_string: Some(at(STRING)),
        new: at(NEW),
        into_any: at(INTO_ANY),
        options: at(EXTEND),
        options_offset: Some(0x200),
        value: at(VALUE),
        callback_offset: 0x3a0,
        string_drop: at(OPTION_DROP),
        size: 0x478,
    })
}
