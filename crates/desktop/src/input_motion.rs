//! Official GPUI move-listener contract shared by native hover consumers.
//! Resolve the actual vector drain, then validate both tagged and untagged
//! dispatch wrappers. No event fields need to be decoded by a hover listener.
use crate::{
    native_layout_read::{pinned, pinned_call},
    reference_scan::ReferenceScan,
};

pub(crate) const MOTION: usize = 0x1c8;

/// Paint, registration, wrapper constructor and the plain and tagged
/// wrappers. 2.0.102170 keeps every offset and length; only bodies holding
/// relocated references differ. One build's set is used for the whole route.
const BUILDS: [[&str; 5]; 2] = [
    // Official Phoenix 2.0.101989.
    [
        "70ef3145b06ba3ba429308ac373a948fc6b5786dd19672e8ceffbecf2bda013d",
        "bd7d0a4f6d5db79dc966fc169af1664694c1495737a223bf9e9d9c6b20dbd8f6",
        "e63513ae6847b4878e7bdc7c30195a0cd07083955cad2bd15c27f33cf64c5430",
        "5170b30eb7bf971d5886893b62ac18e5c7978f40e25f3c47bc5c305a0efd1d9a",
        "aaf755300c417fb42185bb0b9b3b89a46bbefceaee8d32697c131e22ff2ddf6b",
    ],
    // Official Phoenix 2.0.102170.
    [
        "e6344bdf1edfcddce1dd341dba4e53539f588a77b1915ca2e4cd780760fe4348",
        "397e01f414e3df358dbea395ed0ac16de59c514994cee47c77094b9cf9cc1dcc",
        "26d6f50deb17ff8f4a59b532b92f2fb1c454cb3e71e1afd474f0f605736afdc7",
        "b098daebb78c812133bee5d47d0e3f1c37904b3b908d5997902dcf28f5e77b66",
        "52eb0d5e8be7fb98c2c6a81bb765a2edd19d49fdce3d07ec93ed50ffb41e65e7",
    ],
];

fn relative(s: &ReferenceScan<'_, '_>, at: usize, op: &[u8]) -> Option<usize> {
    let len = op.len() + 4;
    let delta = s.read(at, len)?.strip_prefix(op)?;
    at.checked_add(len)?
        .checked_add_signed(i32::from_le_bytes(delta.try_into().ok()?) as isize)
}

pub(crate) fn prepare(s: &ReferenceScan<'_, '_>) -> Result<usize, String> {
    const DRAIN: &[u8] = b"\x4c\x8d\xb3\xc8\x01\x00\x00\x4c\x8b\xbb\xd8\x01\x00\x00";
    let mut paints = s.find_bytes_iter(DRAIN).filter_map(|addr| {
        let start = s.function_containing(addr)?;
        (addr == start.checked_add(0x31b)?).then_some(())?;
        let build = BUILDS
            .iter()
            .find(|build| pinned(s, start, 0x2037, build[0]).is_some())?;
        Some((start, build))
    });
    let (paint, build) = paints
        .next()
        .filter(|_| paints.next().is_none())
        .ok_or("GPUI move event paint changed")?;
    let register = pinned_call(
        s,
        paint,
        0x3d9,
        0xf4,
        build[1],
    )
    .ok_or("GPUI move registration changed")?;
    let builder = pinned_call(
        s,
        register,
        0x96,
        0x1ec,
        build[2],
    )
    .ok_or("GPUI move wrapper constructor changed")?;
    let event = |offset, size, len, digest: &str, compare| {
        let table = relative(s, builder + offset, b"\x48\x8d\x15")?;
        if s.read_usize(table + 8)? != size || s.read_usize(table + 16)? != 8 {
            return None;
        }
        let wrapper = s.read_usize(table + 0x20)?;
        pinned(s, wrapper, len, digest)?;
        relative(s, wrapper + compare, b"\x66\x0f\x74\x05")
    };
    let plain = event(
        0x61,
        0x40,
        0xdb,
        build[3],
        0x29,
    );
    let tagged = event(
        0x19c,
        0x48,
        0x25c,
        build[4],
        0x3b,
    );
    if plain.is_none() || plain != tagged {
        return Err("GPUI move wrappers disagree on the event type".into());
    }
    Ok(paint)
}
