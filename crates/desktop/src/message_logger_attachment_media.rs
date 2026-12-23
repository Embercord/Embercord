//! Read-only alignment witness for the ordinary attachment projection.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use phoenix_hook::x86;
use std::num::NonZeroU64;

const PREPARE: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-chat-model/src\\prepare.rs";
const ATTACHMENTS: usize = 0xa8;
const MEDIA: usize = 0x160;
const FLAGS: usize = 0x190;
const ATTACHMENT_SIZE: usize = 0x230;
const ATTACHMENT_ID: usize = 0x1f0;
const MEDIA_SIZE: usize = 0x2d8;
const MEDIA_ATTACHMENT_KIND: u64 = 1;
const MEDIA_ATTACHMENT_ID: usize = 8;
const MEDIA_ATTACHMENT_INDEX: usize = 0x2b8;
const MEDIA_FLAG: usize = 0x2d1;
const MAX_ATTACHMENTS: usize = 64;
const MAX_MEDIA: usize = 256;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Layout(());
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StillMetadata(());

const SLICES: u32 = 1;
const MEDIA_PRESENT: u32 = 1 << 1;
const FLAGS_COVER_ATTACHMENTS: u32 = 1 << 2;
const ATTACHMENT_MEDIA: u32 = 1 << 3;
const INDEX_VALID: u32 = 1 << 4;
const MATCHING_ID: u32 = 1 << 5;
const CLASSIFICATION_READ: u32 = 1 << 6;
pub(crate) const ALIGNED: u32 = 1 << 7;

use crate::native_layout_read::call;
pub(super) use crate::native_layout_read::{pinned, pinned_call};

fn prepare_row(s: &ReferenceScan<'_, '_>) -> Option<usize> {
    let mut refs = s.source_code_refs(PREPARE, 776, 28);
    refs.sort_unstable_by_key(|reference| reference.function);
    let [first, second, third] = refs.as_slice() else {
        return None;
    };
    let target = call(s, first.function, 0x2e4)?;
    for (reference, len, source_offset, call_offset) in [
        (first, 0x8e4, 0x145, 0x2e4),
        (second, 0x957, 0x193, 0x321),
        (third, 0x974, 0x193, 0x321),
    ] {
        let start = reference.function;
        if s.function_bounds(start) != Some((start, start.checked_add(len)?))
            || reference.line.addr != start.checked_add(source_offset)?
            || call(s, start, call_offset) != Some(target)
        {
            return None;
        }
    }
    pinned(
        s,
        target,
        0x2fc7,
        "36e7fc1a1f4230e0a2f8e78b5849f116cec994fd6ad0056226fd066b01c741a8",
    )?;
    Some(target)
}

fn attachment_id(s: &ReferenceScan<'_, '_>) -> Option<()> {
    let field = b"\x48\x8B\x3F\x4C\x8D\x8F\xF0\x01\x00\x00";
    let mut formatters = s.find_bytes_iter(field).filter_map(|hit| {
        let start = hit.checked_sub(0x26)?;
        pinned(
            s,
            start,
            0x443,
            "b5053615f93c4d0eff6ae1adc2e2ae92265dd9c9692230fb66b1e1f0323a7f24",
        )?;
        for (offset, name) in [(0xc, b"Attachment".as_slice()), (0x3c, b"id".as_slice())] {
            let at = start.checked_add(offset)?;
            let target = x86::disasm(s.read(at, 7)?, at, 1).first()?.target?;
            if s.read(target, name.len()) != Some(name) {
                return None;
            }
        }
        Some(start)
    });
    formatters.next()?;
    formatters.next().is_none().then_some(())
}

pub(crate) fn verify(s: &ReferenceScan<'_, '_>, ordinary_projection: usize) -> Option<Layout> {
    if s.pointer_width != 8 {
        return None;
    }
    // The ordinary projection passes the canonical attachment slice and the
    // two derived slices together. The builder strides the media and attachment
    // slices. Its file iterator bounds-checks the per-index byte against the
    // byte slice's count and uses 0xff when it is absent.
    pinned(
        s,
        ordinary_projection,
        0x10b,
        "363d2f8f0fe0469ba920c76fbce8a84f055fe98a94099e81d72ab8e4cf00a8c2",
    )?;
    let builder = pinned_call(
        s,
        ordinary_projection,
        0x7f,
        0x1d1,
        "eb71f3ef787368d3fc7847ed13e0581403a3667399754167e51d2d579a2ca5d3",
    )?;
    let files = pinned_call(
        s,
        builder,
        0xd2,
        0xe5,
        "82a86ac0495d3a0a9496fcd1c0aba74293044504348e23774c803b69c397114f",
    )?;
    let file_iter = pinned_call(
        s,
        files,
        0x2d,
        0x2f4,
        "e029643aac9af61b79cea4f577d9ecc0667e5f2f8f8a241033104b8fcec00e4b",
    )?;
    pinned_call(
        s,
        file_iter,
        0x78,
        0x5c,
        "d92002e29f134a5456799f4e701dadbe8dcafa71246fa157d9b3933b639ed237",
    )?;

    // The common preparation body puts the two producer outputs in the exact
    // row fields above. The media builder stamps the tag and copies the ID
    // from the canonical Attachment. The two constructors preserve the
    // attachment's running index, and the push copies the full record.
    let prepare = prepare_row(s)?;
    let media = pinned_call(
        s,
        prepare,
        0xfc7,
        0x1ac4,
        "75a229ea2e4daee293e67273758683129f16615bb47e768e98afa2444f9cb43d",
    )?;
    pinned_call(
        s,
        media,
        0x95f,
        0xdf,
        "4b7e7fa8646daf241cc55055793d872d79b23d460d46be8404bd5ac97c92d0ea",
    )?;
    pinned_call(
        s,
        media,
        0x8eb,
        0xe1,
        "4831999ead993627d79ab377ebf702ec3cb2714871b1d211daf8105f0c20fc43",
    )?;
    pinned_call(
        s,
        media,
        0xe9e,
        0x58,
        "67e315e686663f888e03a1c02b071f458eb7b37d90ff80d702dde33960ceb480",
    )?;
    let flags = pinned_call(
        s,
        prepare,
        0x10ec,
        0x66,
        "c8509a78c74bab39af7d6c3b9387b9b31a2beaa1dad36087494144f7a6827220",
    )?;
    let collect_flags = pinned_call(
        s,
        flags,
        0x54,
        0x6c,
        "9a2f6378b1cefb3fc7a3d68f8091c997445b748a8d30a7d9e05c445c5eede00c",
    )?;
    let write_flags = pinned_call(
        s,
        collect_flags,
        0x4c,
        0xa9,
        "b3effb7cb42d968ac451f7599d8efceeb3526a19f2f1e6b164eafb82ff31d0b6",
    )?;
    // Both producers call the same classifier. The media builder stores
    // its answer at record +0x2d1, and the byte loop writes it once per
    // canonical attachment in order.
    let classify = pinned_call(
        s,
        write_flags,
        0x75,
        0x3d,
        "d39de3c26ca2d155a3fdb6141207cfbc0224d7352ff6987697e6969420b1c539",
    )?;
    attachment_id(s)?;
    (call(s, media, 0xdbd) == Some(classify)).then_some(Layout(()))
}

fn read<const N: usize>(address: usize) -> Option<[u8; N]> {
    address.checked_add(N)?;
    x86::read_memory(address, N)?.try_into().ok()
}

fn slice(
    owner: usize,
    offset: usize,
    stride: usize,
    align: usize,
    limit: usize,
) -> Option<(usize, usize)> {
    let header = read::<16>(owner.checked_add(offset)?)?;
    let data = usize::from_le_bytes(header[..8].try_into().ok()?);
    let len = usize::from_le_bytes(header[8..].try_into().ok()?);
    if len > limit || (len != 0 && (data == 0 || !data.is_multiple_of(align))) {
        return None;
    }
    data.checked_add(len.checked_mul(stride)?)?;
    Some((data, len))
}

impl StillMetadata {
    pub(super) fn verify(s: &ReferenceScan<'_, '_>, element: usize) -> Option<Self> {
        pinned(
            s,
            element,
            0x54f,
            "e6d36b130a8e6e3b2956985b2097dc9303b26e72941f709c3c42f3cfce1ac337",
        )?;
        // Validate the canonical serializer's flags, filename, content type
        // and ephemeral value readers, including their string representations.
        for (offset, len, digest) in [
            (
                0xbd,
                0xc0,
                "133b1bb1b711f00871b03a1f8880b0f42d0a260edb82820e1baaedb5b2fae965",
            ),
            (
                0x1b4,
                0xc3,
                "1d7061cd8f9d26f1d6528a857ed4bc1492c863c06f5b8a1bdc7a1020dde91053",
            ),
            (
                0x27a,
                0xd4,
                "1904657cba4ba58cee575c79f0c317480b1679d503100b67576ed9b5e98a3261",
            ),
            (
                0x374,
                0xcb,
                "75ec2ae7563bcf7333604df8e636ca39a4c088511d30e1b66ae83311ec3fee2b",
            ),
        ] {
            pinned_call(s, element, offset, len, digest)?;
        }
        Some(Self(()))
    }

    fn matches(&self, attachment: usize) -> Option<()> {
        let word = |offset| read(attachment.checked_add(offset)?).map(u64::from_le_bytes);
        if word(0x1f8)? != 0
            || read::<1>(attachment.checked_add(0x228)?)? != [0]
            || word(0x88)? == u64::MAX
        {
            return None;
        }

        let mime = usize::try_from(word(0x90)?).ok()?;
        let png_or_jpeg = match word(0x98)? {
            9 => read::<9>(mime)? == *b"image/png",
            10 => read::<10>(mime)? == *b"image/jpeg",
            _ => false,
        };
        if !png_or_jpeg {
            return None;
        }

        // Check the native spoiler prefix without copying the full filename.
        const SPOILER: &[u8; 8] = b"SPOILER_";
        let filename = usize::try_from(word(0x1d0)?).ok()?;
        let len = usize::try_from(word(0x1d8)?).ok()?;
        if filename == 0 || !filename.is_multiple_of(8) || !(1..=255).contains(&len) {
            return None;
        }
        let start = filename.checked_add(0x10)?;
        let prefix_len = len.min(SPOILER.len());
        start.checked_add(prefix_len)?;
        let prefix = x86::read_memory(start, prefix_len)?;
        (prefix.len() == prefix_len && prefix != SPOILER).then_some(())
    }
}

impl Layout {
    /// # Safety
    /// Same canonical Message and derived-row borrow as `observe`.
    pub(super) unsafe fn single_attachment(
        &self,
        message: usize,
        derived: usize,
        still_metadata: Option<&StillMetadata>,
    ) -> Option<NonZeroU64> {
        let (attachment, 1) = slice(message, ATTACHMENTS, ATTACHMENT_SIZE, 8, 1)? else {
            return None;
        };
        let (record, 1) = slice(derived, MEDIA, MEDIA_SIZE, 8, 1)? else {
            return None;
        };
        let (flag, 1) = slice(derived, FLAGS, 1, 1, 1)? else {
            return None;
        };
        let id = NonZeroU64::new(u64::from_le_bytes(read(
            attachment.checked_add(ATTACHMENT_ID)?,
        )?))?;
        if !is_unclassified_first_attachment(record, id)
            || read::<1>(flag)? != [0xff]
            || !still_metadata.is_none_or(|metadata| metadata.matches(attachment).is_some())
        {
            return None;
        }
        Some(id)
    }

    /// # Safety
    /// Both arguments must be the synchronous borrows of the canonical
    /// Message and its derived row at the verified ordinary projection call.
    /// Their buffers must remain live and immutable through these reads.
    pub(crate) unsafe fn observe(&self, message: usize, derived: usize) -> Option<u32> {
        if message == 0 || derived == 0 {
            return None;
        }
        let (attachments, count) =
            slice(message, ATTACHMENTS, ATTACHMENT_SIZE, 8, MAX_ATTACHMENTS)?;
        let (media, media_count) = slice(derived, MEDIA, MEDIA_SIZE, 8, MAX_MEDIA)?;
        let (flags, flag_count) = slice(derived, FLAGS, 1, 1, MAX_ATTACHMENTS)?;
        let mut stages = SLICES;
        if media_count != 0 {
            stages |= MEDIA_PRESENT;
        }
        if flag_count == count {
            stages |= FLAGS_COVER_ATTACHMENTS;
        }
        for i in 0..media_count {
            let record = media.checked_add(i.checked_mul(MEDIA_SIZE)?)?;
            if u64::from_le_bytes(read(record)?) != MEDIA_ATTACHMENT_KIND {
                continue;
            }
            stages |= ATTACHMENT_MEDIA;
            let index = usize::from_le_bytes(read(record.checked_add(MEDIA_ATTACHMENT_INDEX)?)?);
            if index >= count {
                continue;
            }
            stages |= INDEX_VALID;
            let attachment = attachments.checked_add(index.checked_mul(ATTACHMENT_SIZE)?)?;
            let id = u64::from_le_bytes(read(attachment.checked_add(ATTACHMENT_ID)?)?);
            if id == 0 || u64::from_le_bytes(read(record.checked_add(MEDIA_ATTACHMENT_ID)?)?) != id
            {
                continue;
            }
            stages |= MATCHING_ID;
            if index >= flag_count {
                continue;
            }
            let [flag] = read(flags.checked_add(index)?)?;
            // The native classifier can store 0xff for no classification.
            // Compare the byte from the verified index, including that case.
            stages |= CLASSIFICATION_READ;
            if flag_count == count && read::<1>(record.checked_add(MEDIA_FLAG)?)? == [flag] {
                return Some(stages | ALIGNED);
            }
        }
        Some(stages)
    }
}

/// A checked 0x2d8 ordinary media record is live for this synchronous read.
/// The caller checks its native type and lifetime before passing its address.
pub(super) fn is_unclassified_first_attachment(record: usize, id: NonZeroU64) -> bool {
    let word = |offset| {
        record
            .checked_add(offset)
            .and_then(|at| read(at))
            .map(u64::from_le_bytes)
    };
    word(0) == Some(MEDIA_ATTACHMENT_KIND)
        && word(MEDIA_ATTACHMENT_ID) == Some(id.get())
        && word(MEDIA_ATTACHMENT_INDEX) == Some(0)
        && record.checked_add(MEDIA_FLAG).and_then(read::<1>) == Some([0xff])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(8))]
    struct Filename([u8; 32]);

    #[test]
    fn ordinary_still_refuses_native_concealment_and_unknown_metadata() {
        let metadata = StillMetadata(());
        let ordinary = Filename(*b"................picture.png.....");
        let spoiler = Filename(*b"................SPOILER_pic.png.");
        let mut attachment = [0u64; ATTACHMENT_SIZE / 8];
        attachment[0x90 / 8] = b"image/png".as_ptr() as u64;
        attachment[0x98 / 8] = 9;
        attachment[0x1d0 / 8] = ordinary.0.as_ptr() as u64;
        attachment[0x1d8 / 8] = 11;
        assert_eq!(metadata.matches(attachment.as_ptr() as usize), Some(()));

        for (offset, value) in [
            (0x88, u64::MAX),
            (0x90, 0),
            (0x90, b"image/gif".as_ptr() as u64),
            (0x98, 256),
            (0x1d0, spoiler.0.as_ptr() as u64),
            (0x1d8, 0),
            (0x1f8, 8),
            (0x1f8, 0x80),
            (0x1f8, u64::MAX),
            (0x228, 1),
        ] {
            let mut ineligible = attachment;
            ineligible[offset / 8] = value;
            assert_eq!(metadata.matches(ineligible.as_ptr() as usize), None);
        }
    }
}

