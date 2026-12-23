//! Borrow the current attachment on the signed Phoenix 2.0.101989 preparation route.

use crate::native_layout_read::{read as read_bytes, word};
use phoenix_hook::x86::read_memory;
use std::num::NonZeroU64;

// Observer RSP includes the pushed return address. The preparation frame has
// RBP = its outgoing RSP+0x80, so its +0x858 and +0x830 are these observer slots.
const MESSAGE: usize = 0x8e0;
const CHOSEN_URL: usize = 0x8b8;
const VECTOR_BASE: usize = 0xa8;
const VECTOR_COUNT: usize = 0xb0;
const ATTACHMENT_SIZE: usize = 0x230;

const CONTENT_TYPE: usize = 0x88;
const WIDTH: usize = 0x1b0;
const HEIGHT: usize = 0x1b8;
const FILENAME: usize = 0x1d0;
const ORIGINAL_URL: usize = 0x1e0;
const ID: usize = 0x1f0;
const FLAGS: usize = 0x1f8;
const PROXY_URL: usize = 0x218;
const EPHEMERAL: usize = 0x228;
const ARC_DATA: usize = 0x10;
const COPY_LIMIT: usize = 64 * 1024;

pub(super) struct Attachment {
    pub(super) id: NonZeroU64,
    pub(super) width: Option<u32>,
    pub(super) height: Option<u32>,
    pub(super) original_url: String,
    pub(super) chosen_url: String,
    pub(super) content_type: String,
}

/// Read only at a validated call within the preparation loop, after the chooser
/// returned and before its output is dropped. RSI is the iterator index before
/// the increment, and R15 is the end of the borrowed attachment vector.
pub(super) fn read(rsp: usize, rsi: usize, r15: usize) -> Option<Attachment> {
    if rsp % 16 != 8 {
        return None;
    }
    let message = address(rsp, MESSAGE)?;
    let base = address(message, VECTOR_BASE)?;
    let count = address(message, VECTOR_COUNT)?;
    if base == 0
        || !base.is_multiple_of(8)
        || rsi >= count
        || base.checked_add(count.checked_mul(ATTACHMENT_SIZE)?)? != r15
    {
        return None;
    }
    let attachment = base.checked_add(rsi.checked_mul(ATTACHMENT_SIZE)?)?;
    if word(attachment, FLAGS)? != 0 || read_bytes::<1>(attachment, EPHEMERAL)? != [0] {
        return None;
    }
    if arc_string(attachment, FILENAME)??.starts_with("SPOILER_") {
        return None;
    }

    let content_type = native_string(attachment, CONTENT_TYPE)?;
    let subtype = content_type.strip_prefix("image/")?;
    if !subtype
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !subtype.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                )
        })
    {
        return None;
    }

    let original_url = arc_string(attachment, ORIGINAL_URL)??;
    let proxy_url = arc_string(attachment, PROXY_URL)?;
    let chosen_url = native_string(rsp, CHOSEN_URL)?;
    if chosen_url != proxy_url.as_deref().unwrap_or(&original_url) {
        return None;
    }

    Some(Attachment {
        id: NonZeroU64::new(word(attachment, ID)?)?,
        width: dimension(attachment, WIDTH)?,
        height: dimension(attachment, HEIGHT)?,
        original_url,
        chosen_url,
        content_type,
    })
}

fn address(owner: usize, offset: usize) -> Option<usize> {
    usize::try_from(word(owner, offset)?).ok()
}

fn dimension(attachment: usize, offset: usize) -> Option<Option<u32>> {
    match u32::from_le_bytes(read_bytes(attachment, offset)?) {
        0 => Some(None),
        1 => {
            let value = u32::from_le_bytes(read_bytes(attachment, offset.checked_add(4)?)?);
            (value != 0).then_some(Some(value))
        }
        _ => None,
    }
}

fn arc_string(owner: usize, offset: usize) -> Option<Option<String>> {
    let arc = address(owner, offset)?;
    let length = address(owner, offset.checked_add(8)?)?;
    if length == 0 {
        return Some(None);
    }
    if arc == 0 || !arc.is_multiple_of(8) {
        return None;
    }
    copy_string(arc.checked_add(ARC_DATA)?, length).map(Some)
}

fn native_string(owner: usize, offset: usize) -> Option<String> {
    let capacity = address(owner, offset)?;
    if capacity > isize::MAX as usize {
        return None;
    }
    let pointer = address(owner, offset.checked_add(8)?)?;
    let length = address(owner, offset.checked_add(16)?)?;
    if length > capacity {
        return None;
    }
    copy_string(pointer, length)
}

fn copy_string(pointer: usize, length: usize) -> Option<String> {
    if pointer == 0 || length == 0 || length > COPY_LIMIT {
        return None;
    }
    pointer.checked_add(length)?;
    let bytes = read_memory(pointer, length)?;
    if bytes.len() != length {
        return None;
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const ORIGINAL: &str = "https://cdn.example.invalid/attachments/4/2/fixture.png?hm=synthetic";
    const PROXY: &str = "https://media.example.invalid/attachments/4/2/fixture.png?hm=synthetic";

    #[repr(align(16))]
    struct Stack([u64; 0x910 / 8]);

    struct ArcText {
        words: Vec<u64>,
        len: usize,
    }

    struct Fixture {
        stack: Box<Stack>,
        records: Box<[[u64; ATTACHMENT_SIZE / 8]; 2]>,
        message: Box<[u64; 0xb8 / 8]>,
        _filename: ArcText,
        _original: ArcText,
        _proxy: ArcText,
    }

    fn arc(text: &str) -> ArcText {
        let mut words = vec![0; ARC_DATA / 8];
        for chunk in text.as_bytes().chunks(8) {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            words.push(u64::from_le_bytes(word));
        }
        ArcText {
            words,
            len: text.len(),
        }
    }

    fn put_arc(record: &mut [u64], offset: usize, text: &ArcText) {
        record[offset / 8] = text.words.as_ptr() as u64;
        record[offset / 8 + 1] = text.len as u64;
    }

    fn put_string(owner: &mut [u64], offset: usize, value: &str) {
        owner[offset / 8] = value.len() as u64;
        owner[offset / 8 + 1] = value.as_ptr() as u64;
        owner[offset / 8 + 2] = value.len() as u64;
    }

    impl Fixture {
        fn new(filename: &str) -> Self {
            let filename = arc(filename);
            let original = arc(ORIGINAL);
            let proxy = arc(PROXY);
            let mut records = Box::new([[0; ATTACHMENT_SIZE / 8]; 2]);
            let record = &mut records[1];
            record[ID / 8] = 2;
            record[WIDTH / 8] = (2048_u64 << 32) | 1;
            record[HEIGHT / 8] = (1536_u64 << 32) | 1;
            put_arc(record, FILENAME, &filename);
            put_arc(record, ORIGINAL_URL, &original);
            put_arc(record, PROXY_URL, &proxy);
            put_string(record, CONTENT_TYPE, "image/png");

            let mut message = Box::new([0; 0xb8 / 8]);
            message[VECTOR_BASE / 8] = records.as_ptr() as u64;
            message[VECTOR_COUNT / 8] = records.len() as u64;
            let mut stack = Box::new(Stack([0; 0x910 / 8]));
            stack.0[1 + MESSAGE / 8] = message.as_ptr() as u64;
            put_string(&mut stack.0, CHOSEN_URL + 8, PROXY);
            Self {
                stack,
                records,
                message,
                _filename: filename,
                _original: original,
                _proxy: proxy,
            }
        }

        fn rsp(&self) -> usize {
            self.stack.0.as_ptr() as usize + 8
        }

        fn end(&self) -> usize {
            self.records.as_ptr() as usize + self.records.len() * ATTACHMENT_SIZE
        }
    }

    /// Lend the synthetic caller's initialized, aligned stack for one lookup.
    pub(in crate::fix_images_quality) fn with_frame(f: impl FnOnce(usize, usize, &str)) {
        let mut frame = Fixture::new("fixture.png");
        let rsp = frame.stack.0.as_mut_ptr() as usize + 8;
        f(rsp, frame.end(), PROXY);
    }

    #[test]
    fn copies_the_current_native_attachment_and_chooser_source() {
        let fixture = Fixture::new("fixture.png");
        let image = read(fixture.rsp(), 1, fixture.end()).unwrap();
        drop(fixture);
        assert_eq!(image.id.get(), 2);
        assert_eq!((image.width, image.height), (Some(2048), Some(1536)));
        assert_eq!(image.original_url, ORIGINAL);
        assert_eq!(image.chosen_url, PROXY);
        assert_eq!(image.content_type, "image/png");
    }

    #[test]
    fn original_source_and_absent_dimensions_follow_native_tags() {
        let mut fixture = Fixture::new("fixture.png");
        fixture.records[1][PROXY_URL / 8..PROXY_URL / 8 + 2].fill(0);
        fixture.records[1][HEIGHT / 8] = 0xaabb_ccdd_0000_0000;
        put_string(&mut fixture.stack.0, CHOSEN_URL + 8, ORIGINAL);
        let image = read(fixture.rsp(), 1, fixture.end()).unwrap();
        assert_eq!((image.width, image.height), (Some(2048), None));
        assert_eq!(image.chosen_url, ORIGINAL);
    }

    #[test]
    fn refuses_changed_ownership_concealment_and_unknown_metadata() {
        let mut fixture = Fixture::new("fixture.png");
        let (rsp, end) = (fixture.rsp(), fixture.end());
        assert!(read(rsp, 2, end).is_none());
        assert!(read(rsp, 1, end - ATTACHMENT_SIZE).is_none());
        fixture.message[VECTOR_COUNT / 8] = u64::MAX;
        assert!(read(rsp, 1, end).is_none());
        fixture.message[VECTOR_COUNT / 8] = 2;
        put_string(&mut fixture.stack.0, CHOSEN_URL + 8, ORIGINAL);
        assert!(read(rsp, 1, end).is_none());
        put_string(&mut fixture.stack.0, CHOSEN_URL + 8, PROXY);
        fixture.records[1][FLAGS / 8] = 8;
        assert!(read(rsp, 1, end).is_none());
        fixture.records[1][FLAGS / 8] = 0;
        fixture.records[1][EPHEMERAL / 8] = 1;
        assert!(read(rsp, 1, end).is_none());
        fixture.records[1][EPHEMERAL / 8] = 0;
        fixture.records[1][WIDTH / 8] = 2;
        assert!(read(rsp, 1, end).is_none());

        let spoiler = Fixture::new("SPOILER_fixture.png");
        assert!(read(spoiler.rsp(), 1, spoiler.end()).is_none());
    }
}
