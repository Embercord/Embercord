//! File-only layout proof for the ordinary text composer in Phoenix 2.0.101989 and 2.0.102170.
use serde::{Deserialize, Serialize};
use crate::{
    command_runtime::official_locators::{Build, Digest, Metadata},
    commands::NativeString,
    native_layout_read::{call, pinned, pinned_call},
    reference_scan::ReferenceScan,
};
use std::ffi::c_void;

pub(crate) const CAPTURE_BYTES: usize = 0x178;
pub(crate) const CONTENT_OFFSET: usize = 0x60;
pub(crate) const CHANNEL_OFFSET: usize = 0x88;

/// Native `chat_send_text` capture, consumed synchronously by the continuation.
#[repr(C, align(8))]
pub(crate) struct Capture([std::mem::MaybeUninit<u8>; CAPTURE_BYTES]);

pub(crate) type Continue =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut Capture, *const c_void) -> *mut c_void;

/// # Safety
/// `capture` points to the live, exclusive capture at the validated call site.
pub(crate) unsafe fn content(capture: *mut Capture) -> *mut NativeString {
    unsafe { capture.cast::<u8>().add(CONTENT_OFFSET).cast() }
}

/// # Safety
/// `capture` points to the live, initialized capture at the validated call site.
pub(crate) unsafe fn channel(capture: *const Capture) -> u64 {
    unsafe {
        capture
            .cast::<u8>()
            .add(CHANNEL_OFFSET)
            .cast::<u64>()
            .read()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    pub(crate) call: usize,
    pub(crate) target: usize,
    pub(crate) clone_string: usize,
    pub(crate) drop_string: usize,
}

const COMPOSER: Digest = [
    "ca50cff3f0ac3cfe1eadec6237f673ecd2f0d6e3d17595dbf9d53036c24554c5",
    "9937e84a0eac37204595c2912361bc1cb7fee28c406a06ef168daf27357419a6",
];
const SOURCE: &[u8] = b"discord-desktop-chat/src\\chat\\pane_submit.rs";
const CLOSURE: &[u8] = b"<discord_desktop_chat::chat::pane::ChatPaneView as discord_desktop_chat::chat::pane_submit::PaneSubmit>::chat_send_text::{{closure}}";

pub(crate) fn locate(s: &ReferenceScan<'_, '_>, commands: &Metadata) -> Result<Prepared, String> {
    let composer = &commands.composer;
    // The composer body selects the signed build; every later proof uses only its digests.
    let build = Build::ALL
        .into_iter()
        .find(|&build| pin(s, build, composer.entry, 0xac5, COMPOSER).is_some())
        .ok_or("ordinary text composer source changed")?;
    prove_parsed_text(s, build, composer.entry)
        .ok_or("ordinary text normalization source changed")?;
    let (call, target, drop_string) = prove_capture(s, build, composer.entry)
        .ok_or("ordinary text owner or continuation changed")?;
    Ok(Prepared {
        call,
        target,
        clone_string: composer.clone_string,
        drop_string,
    })
}

fn pin(s: &ReferenceScan<'_, '_>, build: Build, at: usize, len: usize, d: Digest) -> Option<()> {
    pinned(s, at, len, d[build as usize])
}

fn pin_call(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    caller: usize,
    offset: usize,
    len: usize,
    d: Digest,
) -> Option<usize> {
    pinned_call(s, caller, offset, len, d[build as usize])
}

fn prove_parsed_text(s: &ReferenceScan<'_, '_>, build: Build, composer: usize) -> Option<()> {
    // The composer classifier takes the existing editor snapshot and ordinary channel. It
    // has distinct command, upload and refusal arms. In case 12, the selector moves the
    // normalizer's first three words from its result into payload+8. The next three words
    // and trailing mode are moved separately. The length check reads the normalized result.
    let wrapper = pin_call(
        s,
        build,
        composer,
        0x31c,
        0x71,
        [
            "558a7d966c9b3bab7d3b61afb1b30612c64bceeb036be645b3f9285f6f3de538",
            "ad3eaf751b3e2f8137199b42e321553891ab3df9a2b217dff2f8c11a062e476b",
        ],
    )?;
    let classify = pin_call(
        s,
        build,
        wrapper,
        0x5b,
        0x4c1,
        [
            "c25f6381c8be8fd01f8aaa72bfd28718ae90975f2d38e751aae3877cda755a02",
            "1440d41164d51f925377feb2319d0593073f3136ab3ec2fad37f5ee5c9188f3c",
        ],
    )?;
    let select = pin_call(
        s,
        build,
        classify,
        0x31c,
        0x88f,
        [
            "9c64934c53eb169c29f683ced824e3caa4ba4944df5f53256b0338b8d4bc9860",
            "fc563c5c7c741d06c323f82d828d57cbf09a112c98462187e5b77a88c71aa13b",
        ],
    )?;
    let admitted = pin_call(
        s,
        build,
        select,
        0x4d3,
        0x115,
        [
            "99aead9fd082dc6a61804288a663127a381ca8ddd9d419bb89c0fdcfc1b5e487",
            "f7a8453321ffbf0ed4d613d71443df91603164e5b6d14058c89f6f0c3d6568ff",
        ],
    )?;
    pin_call(
        s,
        build,
        admitted,
        0x66,
        0x70,
        [
            "1072d1525a1b3c0ffd2de1950143e55670ccf4b38d5c99f8a0b290cd284e7ffc",
            "8a9173bed90d6758ca43b9bc1537eba59009fc1b7cc23e735662b7ada7bb4701",
        ],
    )?;
    let normalized = pin_call(
        s,
        build,
        admitted,
        0x33,
        0x137,
        [
            "9b73e09f2e07570ce2585211b91307f2b48d8798448d3e240f1bcf0b35317561",
            "b8faa72aefe32223566aa6b421523471e7aa8c06f9ac162330119885f8bf6e73",
        ],
    )?;
    let adapter = pin_call(
        s,
        build,
        normalized,
        0x94,
        0x98,
        [
            "92aa34683acfe395b534aa99cbad3539b0f7811e046a40f18d48d06e06d095ea",
            "80f9060e44e38ba5f804f6cf586048ca256021d5cc9eb8ec107da109f3b9702f",
        ],
    )?;
    pin_call(
        s,
        build,
        adapter,
        0x49,
        0xf68,
        [
            "df061cf222b920a2ac09694cb0c8a695d9483f28a57d19a2ad6a3f9511a1247a",
            "a6b73bfa8e63367e08d7c7a01536029d1707e629adb95e22150ad2ecec33e6f9",
        ],
    )?;
    Some(())
}

fn prove_capture(
    s: &ReferenceScan<'_, '_>,
    build: Build,
    composer: usize,
) -> Option<(usize, usize, usize)> {
    let route = pin_call(
        s,
        build,
        composer,
        0x8dd,
        0x115,
        [
            "2f6a13e14f265a32e09963c5cdab9aa5c971200177823a78f8981ea6b065d4f8",
            "2f6a13e14f265a32e09963c5cdab9aa5c971200177823a78f8981ea6b065d4f8",
        ],
    )?;
    let dispatch = pin_call(
        s,
        build,
        route,
        0x103,
        0x605,
        [
            "9fb135aadec80af4cf1b9a7a4873e4ba4a8c801c36abd418dcbc7ecbc26e55e9",
            "21787f08262e09110017149fefa129fd12fa2f4f74f09130d88ea15c5907178c",
        ],
    )?;
    // The jump table is outside the pinned body. Join enum case 12 to the exact move of
    // the normalized String and options. The distinct scheduled and upload arms stay native.
    let table = rip_lea(s, dispatch + 0x2f8, [0x48, 0x8d, 0x0d])?;
    let entries = s.read(table, 10 * 4)?;
    let (other_cases, text_case) = entries.split_at(9 * 4);
    let delta = i32::from_le_bytes(text_case.try_into().ok()?) as isize;
    if table.checked_add_signed(delta)? != dispatch + 0x49a
        || other_cases.chunks_exact(4).any(|case| case == text_case)
    {
        return None;
    }
    let send = pin_call(
        s,
        build,
        dispatch,
        0x506,
        0x568,
        [
            "480df4a44c72106dc0741d80c72447e6fb54bfb5436609ee7a334ec90a5fc615",
            "29a541e0c8917c161106cc40c59721eea34f6133e62d86c1745bc1e1c5a9b6ab",
        ],
    )?;
    let location = rip_lea(s, send + 0x362, [0x4c, 0x8d, 0x0d])?;
    let path_len = s.read_usize(location + 8)?;
    if path_len > 512
        || s.read_u32(location + 16)? != 825
        || !s.read(s.read_usize(location)?, path_len)?.ends_with(SOURCE)
    {
        return None;
    }

    // The source moves the owned String at +0x60 and channel ID at +0x88 into its capture
    // after constructing the other fields. This call has four arguments. The success path
    // copies the entire capture into the named future. The failure path destroys the capture.
    let target = pin_call(
        s,
        build,
        send,
        0x373,
        0x167,
        [
            "0b4d26540dd376612edb2829edfa33dea7e22e66ac8afb85dab33514f3757ea3",
            "fedd328b2b0aeeaf73a97f1d7e8afa695b36634be9f11c11df7902f0ca4a5c84",
        ],
    )?;
    let owner = pin_call(
        s,
        build,
        target,
        0x9d,
        0xa6,
        [
            "5cfe24b05bcd66da27e87b7659cb03a53a5e103b238cc2490942a0edd6d7ae7f",
            "e47ce7750a1618bcb635a49e21f590ee4a447a24b3ac113a14c0152a9b06c881",
        ],
    )?;
    let name = rip_lea(s, owner + 0x72, [0x48, 0x8d, 0x05])?;
    let future = rip_lea(s, owner + 0x63, [0x48, 0x8d, 0x05])?;
    if s.read(name, CLOSURE.len())? != CLOSURE
        || s.read_usize(future + 8)? != CAPTURE_BYTES
        || s.read_usize(future + 16)? != align_of::<Capture>()
    {
        return None;
    }
    let drop_capture = s.read_usize(future)?;
    if call(s, target, 0x14b)? != drop_capture {
        return None;
    }
    pin(
        s,
        build,
        drop_capture,
        0xaf,
        [
            "7358f1ce89b178c127e7e30db41617890356d62df79a3d28f07029c1ea2e665d",
            "2d81da74367f6ebf63efdfccfe1fc52ff6d2fd087fecad6d33a4e4d0c999492d",
        ],
    )?;
    let poll = s.read_usize(future + 24)?;
    pin(
        s,
        build,
        poll,
        0x307,
        [
            "5d6763f01a0fb134924747adaf4b236986a2b31c4892431b684507ad6d50abe6",
            "92c8610bffdb6d49d97d83bcc7321c08cb98d695fee1124ae68f23b5832091f1",
        ],
    )?;
    // The poll borrows pointer and length at +0x68/+0x70. Both normal completion and
    // cancellation release the same String at +0x60 with this destructor.
    let release = pin_call(
        s,
        build,
        poll,
        0x2a8,
        0x2a,
        [
            "2b5f0f8f2e059718fdf0d0865ea5a34a4ac5f66ceb37be76464eb9e76856c0e9",
            "2b5f0f8f2e059718fdf0d0865ea5a34a4ac5f66ceb37be76464eb9e76856c0e9",
        ],
    )?;
    let tail = s.read(drop_capture + 0xa3, 5)?;
    let delta = i32::from_le_bytes(tail[1..].try_into().ok()?) as isize;
    if tail[0] != 0xe9 || (drop_capture + 0xa8).checked_add_signed(delta)? != release {
        return None;
    }
    let callers = s.code_refs(send..send + 1);
    let [caller] = callers.as_slice() else {
        return None;
    };
    if caller.function != dispatch || caller.line.addr != dispatch + 0x506 || caller.line.len != 5 {
        return None;
    }
    Some((send + 0x373, target, release))
}

fn rip_lea(s: &ReferenceScan<'_, '_>, at: usize, prefix: [u8; 3]) -> Option<usize> {
    let bytes = s.read(at, 7)?;
    if bytes[..3] != prefix {
        return None;
    }
    let delta = i32::from_le_bytes(bytes[3..].try_into().ok()?) as isize;
    (at + 7).checked_add_signed(delta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use phoenix_hook::image::{Image, Segment};
    use std::borrow::Cow;

    #[test]
    fn projection_names_only_the_content_and_channel_of_the_capture() {
        let mut capture = Capture([std::mem::MaybeUninit::uninit(); CAPTURE_BYTES]);
        let start = std::ptr::from_mut(&mut capture);
        // SAFETY: the fixture initializes the channel word and inspects the String address only.
        unsafe {
            start
                .cast::<u8>()
                .add(CHANNEL_OFFSET)
                .cast::<u64>()
                .write(41);
            assert_eq!(channel(start), 41);
            assert_eq!(content(start).addr() - start.addr(), CONTENT_OFFSET);
        }
        assert_eq!(size_of::<Capture>(), CAPTURE_BYTES);
        assert_eq!(size_of::<NativeString>(), 24);
    }

    #[test]
    #[ignore = "requires EMBERCORD_OFFLINE_PHOENIX pointing to a signed 2.0.101989/102170 file"]
    fn signed_ordinary_capture_joins_the_parser_and_named_continuation() {
        let path =
            std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit official fixture file");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let scan = ReferenceScan::new(image);
        let commands = crate::command_runtime::official_locators::locate_scanned(&scan).unwrap();
        let prepared = locate(&scan, &commands).unwrap();
        assert_eq!(call(&scan, prepared.call, 0), Some(prepared.target));
        assert_eq!(prepared.clone_string, commands.composer.clone_string);

        // Give the upload case the same target as case 12 while preserving every code byte.
        let route = call(&scan, commands.composer.entry, 0x8dd).unwrap();
        let dispatch = call(&scan, route, 0x103).unwrap();
        let table = rip_lea(&scan, dispatch + 0x2f8, [0x48, 0x8d, 0x0d]).unwrap();
        let mut entries = image.read(table, 40).unwrap().to_vec();
        entries.copy_within(36..40, 20);
        let changed = Image {
            path: image.path.clone(),
            build_id: image.build_id,
            segments: std::iter::once(Segment {
                addr: table,
                bytes: Cow::Owned(entries),
                executable: false,
                writable: false,
            })
            .chain(image.segments.iter().map(|segment| Segment {
                addr: segment.addr,
                bytes: Cow::Borrowed(segment.bytes.as_ref()),
                executable: segment.executable,
                writable: segment.writable,
            }))
            .collect(),
            eh_frame_hdr: image.eh_frame_hdr,
            arm_exidx: image.arm_exidx,
            pdata: image.pdata,
            pointer_width: image.pointer_width,
        };
        assert!(locate(&ReferenceScan::legacy(&changed), &commands).is_err());
    }
}
