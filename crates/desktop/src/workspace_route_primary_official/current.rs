//! The current Workspace history computes the primary Navigation directly with App.
use serde::{Deserialize, Serialize};
use super::*;
use phoenix_hook::x86::Abi;

const HISTORY: &[u8] = b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\x48\x81\xec\x78\x07\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00\x48\xc7\x85\xf0\x06\x00\x00\xfe\xff\xff\xff";
const DESCRIBE: &[u8] = b"\x55\x41\x57\x41\x56\x41\x55\x41\x54\x56\x57\x53\x48\x81\xec\x78\x01\x00\x00\x48\x8d\xac\x24\x80\x00\x00\x00\x48\xc7\x85\xf0\x00\x00\x00\xfe\xff\xff\xff";
const SOURCE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-workspace/src\\nav\\history.rs";

type Read = unsafe extern "C" fn(*mut Navigation, *const u8, *mut c_void) -> *mut Navigation;
type DropSharedString = unsafe extern "C" fn(*mut u8);
crate::fn_ptr_addr!(Read, read_addr);
crate::fn_ptr_addr!(DropSharedString, drop_shared_string_addr);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Primary {
    #[serde(with = "read_addr")]
    read: Read,
    #[serde(with = "drop_shared_string_addr")]
    drop_string: DropSharedString,
}

fn line(body: &[Line], offset: usize) -> Option<&Line> {
    let at = body.first()?.addr.checked_add(offset)?;
    body.binary_search_by_key(&at, |line| line.addr)
        .ok()
        .map(|index| &body[index])
}

fn call(body: &[Line], offset: usize) -> Option<usize> {
    let line = line(body, offset)?;
    line.target
        .filter(|_| line.len == 5 && line.text.starts_with("call "))
}

fn whole(image: &Image<'_>, prefix: &[u8], digest: &str, max: usize) -> Option<Vec<Line>> {
    unique(
        image
            .find_bytes(prefix)
            .into_iter()
            .filter_map(|start| checked_body(image, start, digest, max)),
    )
}

fn code(image: &Image<'_>, at: usize, len: usize, digest: &str) -> Option<Vec<Line>> {
    let bytes = image.read(at, len)?;
    (image.is_code(at) && embercord_core::install::sha256(bytes) == digest)
        .then(|| x86::disasm(bytes, at, usize::MAX))
}

fn labels(image: &Image<'_>, at: usize, d: &Digests) -> Option<()> {
    let label = code(
        image,
        at,
        0x8c,
        d.labels,
    )?;
    let switches = line(&label, 0x15)?.target?;
    for (index, arm, load, text) in [
        (0, 0x25, 0x25, b"friends".as_slice()),
        (1, 0x5b, 0x67, b"dm_message".as_slice()),
        (3, 0x47, 0x4e, b"channel".as_slice()),
    ] {
        let target = switches
            .checked_add_signed(image.read_u32(switches + index * 4)?.cast_signed() as isize)?;
        if target != at + arm || image.read(line(&label, load)?.target?, text.len()) != Some(text) {
            return None;
        }
    }
    Some(())
}

/// Body digests of the current primary route. 2.0.102170 moved this code
/// without changing any length or offset; only bodies holding relocated
/// references differ. One build's set is used for the whole route.
struct Digests {
    history: &'static str,
    channel_route: &'static str,
    query: &'static str,
    guild: &'static str,
    channel: &'static str,
    child: &'static str,
    description: &'static str,
    labels: &'static str,
    drop_string: &'static str,
}

const BUILDS: [Digests; 2] = [
    // Official Phoenix 2.0.101989.
    Digests {
        history: "e52982b6d0196cb4deddeef0299254fc5fb289bc05f5d886e0fd419bc3f85c2a",
        channel_route: "8ada9abfc3799dbbf5aa8b00029c13d4268fa98e5a367820ae36491960183d15",
        query: "952ed729714bb72e8a8d9086eaa75f3c0600da7223a333475945f31dd171d57b",
        guild: "eda5687b6e33ae7980b9701138e0511a0147bcc654a5ac13ae3e1ce6faeb310a",
        channel: "9e62bc83fa737b5b99a9a321758cfb90393d15dd620399610564a1ec2901556c",
        child: "aa95096189d699cb070c366faefe426d04e0d68fc78dd55f9930527a5eeaa3b4",
        description: "0b2ae89e8f1b676837602beee4d0102d7e0263fbc2535c3eb7b4a83a7ca63f4f",
        labels: "27979805fa470406a8deef55d159b5d306e76712d59ea33cc98ccd576cafd7c4",
        drop_string: "8f9c7d12d364744cfb6b6955b3b890ebbb0ade6f96db3c3eca8811e4174dba02",
    },
    // Official Phoenix 2.0.102170.
    Digests {
        history: "b322e7a0ad485145a13c9018810d8f5e539e079507c95361f59f511f9a4ae9a1",
        channel_route: "1e4f1c029fcf38920cb100930dc8efcb7b85aaf9b100d55b480d51ba09785dec",
        query: "cd09c0d30faec323fa1ce1b915ce2a456ca54b7acfb1e41084549ff60d6fdc48",
        guild: "81728d1b096c1a8bce9e2f25702bf841162af07942fa6fba294ef8a14d7f132b",
        channel: "06b1e7ca497d7348c8d2b24d9bfeb9fd31f4f80709fb63a626313b1f6a09b48a",
        child: "aa95096189d699cb070c366faefe426d04e0d68fc78dd55f9930527a5eeaa3b4",
        description: "7cc6a84340327eded79fa74345b2f866b4211fa37102f1c7c86018d05b674507",
        labels: "bca70c6f3ae746e697087dd1556bdf8c9886f3c5fcd4af84e2c7b4d25c33ea0a",
        drop_string: "8f9c7d12d364744cfb6b6955b3b890ebbb0ade6f96db3c3eca8811e4174dba02",
    },
];

pub(super) fn discover(image: &Image<'_>) -> Option<Primary> {
    if Abi::of(image) != Abi::Win64 {
        return None;
    }
    unique(BUILDS.iter().filter_map(|d| discover_build(image, d)))
}

fn discover_build(image: &Image<'_>, d: &Digests) -> Option<Primary> {
    let history = whole(
        image,
        HISTORY,
        d.history,
        0x841,
    )?;
    let location = line(&history, 0x35e)?.target?;
    if image.read_usize(location + 8)? != SOURCE.len()
        || image.read(image.read_usize(location)?, SOURCE.len())? != SOURCE
        || image.read_u32(location + 16)? != 466
        || image.read_u32(location + 20)? != 36
    {
        return None;
    }
    let channel_route = checked_body(
        image,
        call(&history, 0x314)?,
        d.channel_route,
        0x114,
    )?;
    // The pinned history caller loads App from Context and supplies it to the
    // channel-route helper, which forwards App and Workspace to this reader.
    let read = call(&channel_route, 0x38)?;
    let query = checked_body(image, read, d.query, 0x190)?;
    let guild = checked_body(
        image,
        call(&query, 0xbd)?,
        d.guild,
        0x94,
    )?;
    let channel = checked_body(
        image,
        call(&query, 0xce)?,
        d.channel,
        0x91,
    )?;
    // Both scalar getters look up the same type-checked Workspace child
    // with its live App. Their returned payloads are separated by the query.
    let child_type = line(&guild, 0x40)?.target?;
    if calls(&guild).next()? != calls(&channel).next()?
        || line(&channel, 0x40)?.target != Some(child_type)
        || image.read(child_type, 16)?
            != b"\xb4\x34\x5c\x32\xaf\x2b\xe7\xc2\xc6\x79\xd4\x30\x32\x39\xe2\x8d"
        || call(&query, 0x3c)? != call(&channel_route, 0xb4)?
    {
        return None;
    }
    code(
        image,
        call(&channel_route, 0x95)?,
        0x41,
        d.child,
    )?;

    // A separate native caller describes the result and releases the same
    // owned SharedString field when the top-level discriminant is 0 or 1.
    let description = whole(
        image,
        DESCRIBE,
        d.description,
        0x19d,
    )?;
    let drop_string = call(&channel_route, 0x10d)?;
    if call(&description, 0x36)? != read || call(&description, 0x16f)? != drop_string {
        return None;
    }
    labels(image, call(&description, 0x3e)?, d)?;
    code(
        image,
        drop_string,
        0x1e,
        d.drop_string,
    )?;
    // SAFETY: both entries are proven by complete native caller bodies with
    // the same owned 0x118-byte result and the same conditional string drop.
    Some(unsafe {
        Primary {
            read: std::mem::transmute::<usize, Read>(read),
            drop_string: std::mem::transmute::<usize, DropSharedString>(drop_string),
        }
    })
}

/// The current primary scalar projection supported by native history.
unsafe fn project(navigation: &Navigation, tag: u32) -> Result<Selected, String> {
    let raw = navigation.0.as_ptr().cast::<u8>();
    let (channel, guild) = match tag {
        2 => {
            return Ok(Selected {
                channel: None,
                guild: None,
            });
        }
        3 => (
            unsafe { raw.add(0x18).cast::<u64>().read_unaligned() },
            None,
        ),
        5 => {
            let guild = unsafe { raw.add(0x18).cast::<u64>().read_unaligned() };
            if guild == 0 {
                return Err("Official Workspace guild is unavailable".into());
            }
            (
                unsafe { raw.add(0x20).cast::<u64>().read_unaligned() },
                Some(guild),
            )
        }
        _ => return Err("This official Workspace route has no verified channel projection".into()),
    };
    if channel == 0 {
        return Err("Official Workspace channel is unavailable".into());
    }
    Ok(Selected {
        channel: Some(channel),
        guild,
    })
}

impl Primary {
    pub(super) unsafe fn selected(
        &self,
        workspace: *const u8,
        app: *mut c_void,
    ) -> Result<Selected, String> {
        if app.is_null() || workspace.is_null() {
            return Err("Official Workspace app context is unavailable".into());
        }
        let mut output = Navigation([MaybeUninit::uninit(); 0x118]);
        if !std::ptr::eq(
            unsafe { (self.read)(&raw mut output, workspace, app) },
            &raw mut output,
        ) {
            return Err("Official Workspace navigation return changed".into());
        }
        let raw = output.0.as_mut_ptr().cast::<u8>();
        let tag = unsafe { raw.cast::<u32>().read_unaligned() };
        let selected = unsafe { project(&output, tag) };
        if tag <= 1 {
            unsafe { (self.drop_string)(raw.add(0xf8)) };
        }
        selected
    }
}
