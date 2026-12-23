//! Temporary Phoenix attachment owners decoded from the process-owned history.
use serde::{Deserialize, Serialize};
use crate::reference_scan::ReferenceScan;
use embercord_features::message_logger::{Attachment, MessageKey};
use phoenix_hook::x86;
use std::{ffi::c_void, mem::MaybeUninit};

const UPDATE_SIZE: usize = 0x1b0;
const UPDATE_ID: usize = 0x170;
const UPDATE_CHANNEL: usize = 0x178;
const ATTACHMENTS: usize = 0xe0;
const VECTOR_SIZE: usize = 24;
const ATTACHMENT_SIZE: usize = 0x230;
const ATTACHMENT_ID: usize = 0x1f0;
const MAX_ATTACHMENTS: usize = 64;
const MAX_JSON: usize = 1024 * 1024;
const ERR: u64 = 2;

type Parse = unsafe extern "C" fn(*mut u8, *const u8, usize) -> *mut u8;
type DropUpdate = unsafe extern "C" fn(*mut u8);
type DropError = unsafe extern "C" fn(*mut c_void);
crate::fn_ptr_addr!(Parse, parse_addr);
crate::fn_ptr_addr!(DropUpdate, drop_update_addr);
crate::fn_ptr_addr!(DropError, drop_error_addr);

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    #[serde(with = "parse_addr")]
    parse: Parse,
    #[serde(with = "drop_update_addr")]
    drop_update: DropUpdate,
    #[serde(with = "drop_error_addr")]
    drop_error: DropError,
}

/// Borrow of the native Vec header. Its cap, data, and length are at 0, 8, and 16.
pub(crate) struct NativeAttachments<'owner> {
    header: &'owner [MaybeUninit<u8>],
}

impl NativeAttachments<'_> {
    pub(crate) fn as_ptr(&self) -> *const u8 {
        self.header.as_ptr().cast()
    }
}

fn function(scan: &ReferenceScan<'_, '_>, start: usize, len: usize) -> bool {
    scan.function_bounds(start) == Some((start, start + len))
}

fn at(scan: &ReferenceScan<'_, '_>, address: usize, bytes: &[u8]) -> bool {
    scan.read(address, bytes.len()) == Some(bytes)
}

fn call(scan: &ReferenceScan<'_, '_>, address: usize) -> Option<usize> {
    x86::call_target(scan, scan.read(address, 5)?, address)
        .filter(|&(len, _)| len == 5)
        .map(|(_, target)| target)
}

fn referenced_address(scan: &ReferenceScan<'_, '_>, instruction: usize) -> Option<usize> {
    x86::disasm(scan.read(instruction, 7)?, instruction, 1)
        .first()?
        .target
}

fn literal(scan: &ReferenceScan<'_, '_>, instruction: usize, expected: &[u8]) -> bool {
    referenced_address(scan, instruction).is_some_and(|target| at(scan, target, expected))
}
pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Option<Prepared> {
    // Anchor on the native caller's borrowed slice and success-result copy, then
    // follow the actual relative call. All other offsets are local to verified bodies.
    let output =
        b"\x90\x83\x7D\xA0\x02\x74\x3F\x48\x8D\x55\xA0\x41\xB8\xB0\x01\x00\x00\x48\x89\xF1";
    let args = b"\x4C\x8B\x45\xB0\x48\x89\xBD\x50\x01\x00\x00\x48\x89\x95\x58\x01\x00\x00\x4C\x89\x85\x60\x01\x00\x00\x48\x8D\x4D\xA0";
    let mut callers = scan.find_bytes_iter(output).filter_map(|hit| {
        let start = hit.checked_sub(0x66)?;
        (function(scan, start, 0xd0) && at(scan, start + 0x44, args)).then_some(start)
    });
    let caller = callers.next()?;
    if callers.next().is_some() || scan.pointer_width != 8 {
        return None;
    }
    let parser = call(scan, caller + 0x61)?;
    let schema = call(scan, parser + 0xd7)?;
    let update_drop = call(scan, parser + 0x13b)?;

    // The parser transfers either the whole 0x1b0-byte Update or a bare boxed
    // serde error in the second word. The caller's error conversion takes the
    // bare pointer and destroys it with the allocation-matched error owner.
    let convert_error = call(scan, caller + 0xb0)?;
    let error_drop = call(scan, convert_error + 0x13b)?;
    let error_free = call(scan, error_drop + 0x37)?;
    if !function(scan, parser, 0x1fa)
        || !at(scan, parser + 0x59, b"\x48\x89\x95\xD0\x04\x00\x00\x4C\x89\x85\xD8\x04\x00\x00")
        || !at(scan, parser + 0xdc, b"\x90\x4C\x8B\xBD\x58\x01\x00\x00\x4C\x8B\xB5\x60\x01\x00\x00\x49\x83\xFF\x02\x74\x53")
        || !at(scan, parser + 0x134, b"\x48\x8D\x8D\x08\x03\x00\x00")
        || !at(scan, parser + 0x16a, b"\x4C\x89\x76\x08\x48\xC7\x06\x02\x00\x00\x00")
        || !at(scan, parser + 0x177, b"\x48\x8D\x4E\x10\x48\x8D\x55\xB8\x41\xB8\xA0\x01\x00\x00")
        || !at(scan, caller + 0xac, b"\x48\x8B\x4D\xA8")
        || !function(scan, convert_error, 0x16a)
        || !at(scan, convert_error + 0x1b, b"\x48\x89\x4D\xE8")
        || !at(scan, convert_error + 0x137, b"\x48\x8B\x4D\xE8")
        || !function(scan, error_drop, 0x8c)
        || !at(scan, error_drop + 0x13, b"\x48\x8B\x01\x48\x83\xF8\x01\x74\x25\x48\x85\xC0\x75\x53\x48\x8B\x51\x10\x48\x85\xD2\x74\x4A\x48\x89\xCE\x48\x8B\x49\x08\x41\xB8\x01\x00\x00\x00")
        || !at(scan, error_drop + 0x74, b"\xBA\x28\x00\x00\x00\x41\xB8\x08\x00\x00\x00")
        || call(scan, error_drop + 0x7f) != Some(error_free)
        || !function(scan, error_free, 0x34)
    {
        return None;
    }

    // The required snowflakes enter distinct temporaries from the object
    // decoder and move together to result offsets +0x170 and +0x178.
    if !function(scan, schema, 0x3f28)
        || !literal(scan, parser + 0xbc, b"MessageUpdate")
        || !literal(scan, schema + 0x2ce1, b"id")
        || !literal(scan, schema + 0x2d63, b"channel_id")
        || !at(scan, schema + 0x643, b"\x48\x89\x95\x60\x08\x00\x00")
        || !at(scan, schema + 0xe0e, b"\x48\x89\x95\x68\x08\x00\x00")
        || !at(scan, schema + 0x2d06, b"\x4C\x89\x8D\x60\x08\x00\x00")
        || !at(scan, schema + 0x2d88, b"\x4C\x89\x8D\x68\x08\x00\x00")
        || !at(scan, schema + 0x2b2a, b"\x48\x8B\x85\x60\x08\x00\x00\x48\x89\x85\x80\x04\x00\x00\x48\x8B\x85\x68\x08\x00\x00\x48\x89\x85\x88\x04\x00\x00")
        || !at(scan, schema + 0x2bb0, b"\x48\x8D\x8D\x50\x05\x00\x00\x48\x8D\x95\x10\x03\x00\x00\x41\xB8\xB0\x01\x00\x00")
    {
        return None;
    }

    let optional = call(scan, schema + 0x314e)?;
    let array = call(scan, optional + 0xa2)?;
    let vector_parser = call(scan, array + 0x70)?;
    let element = call(scan, vector_parser + 0x116)?;
    let element_schema = scan.read_usize(referenced_address(scan, element + 0x2270)?)?;
    let element_drop = call(scan, update_drop + 0x127)?;
    let vector_free = call(scan, update_drop + 0x157)?;
    if !function(scan, optional, 0xcd)
        || !function(scan, array, 0x187)
        || call(scan, schema + 0x1ec8) != Some(array)
        || !function(scan, vector_parser, 0x27a)
        || !function(scan, element, 0x34f1)
        || !at(scan, element_schema, b"struct Attachment with 26 elements")
        || !literal(scan, schema + 0x388d, b"attachments")
        || !at(scan, schema + 0x1f96, b"\x48\x8B\x85\xE0\x09\x00\x00\x48\x89\x85\x70\x09\x00\x00")
        || !at(scan, schema + 0x2e20, b"\x48\x8B\x85\x70\x09\x00\x00")
        || !at(scan, schema + 0x2a9e, b"\x48\x89\xB5\xF0\x03\x00\x00\x0F\x28\x85\xF0\x01\x00\x00\x0F\x11\x85\xF8\x03\x00\x00")
        || !at(scan, vector_parser + 0xc0, b"\x48\x69\xCE\x30\x02\x00\x00")
        || !function(scan, update_drop, 0x42e)
        || !at(scan, update_drop + 0xd1, b"\x48\x83\xB8\xE0\x00\x00\x00\xFF\x0F\x84\x7E\x00\x00\x00\x48\x8B\x45\xF8\x48\x8D\x88\xE0\x00\x00\x00\x48\x89\x4D\xE0\x48\x8B\x80\xF0\x00\x00\x00\x48\x89\x45\xE8\x48\x85\xC0\x74\x4A\x48\x8B\x45\xF8\x48\x8B\xB0\xE8\x00\x00\x00")
        || !at(scan, update_drop + 0x13b, b"\x48\x81\xC6\x30\x02\x00\x00")
        || !function(scan, element_drop, 0x36a)
        || call(scan, vector_parser + 0x21a) != Some(element_drop)
        || !function(scan, vector_free, 0x4e)
        || call(scan, vector_parser + 0x250) != Some(vector_free)
    {
        return None;
    }

    // Independently tie the element ID offset to the native Attachment formatter.
    let id_projection = b"\x48\x8B\x3F\x4C\x8D\x8F\xF0\x01\x00\x00";
    let mut ids = scan.find_bytes_iter(id_projection).filter(|&address| {
        address.checked_sub(0x26).is_some_and(|start| {
            function(scan, start, 0x443)
                && literal(scan, start + 0xc, b"Attachment")
                && literal(scan, start + 0x3c, b"id")
        })
    });
    ids.next()?;
    if ids.next().is_some() {
        return None;
    }

    // SAFETY: the unique native caller, typed parser paths, two owner drops and
    // layout-sensitive instructions were verified in the same x64 image.
    Some(unsafe {
        Prepared {
            parse: std::mem::transmute::<usize, Parse>(parser),
            drop_update: std::mem::transmute::<usize, DropUpdate>(update_drop),
            drop_error: std::mem::transmute::<usize, DropError>(error_drop),
        }
    })
}

#[repr(C, align(16))]
struct UpdateBytes([MaybeUninit<u8>; UPDATE_SIZE]);

impl UpdateBytes {
    fn ptr(&self) -> *const u8 {
        self.0.as_ptr().cast()
    }

    fn word(&self, offset: usize) -> u64 {
        // SAFETY: callers read only words initialized for the validated variant.
        unsafe { self.ptr().add(offset).cast::<u64>().read_unaligned() }
    }
}

struct UpdateOwner {
    bytes: UpdateBytes,
    drop_update: DropUpdate,
}

impl Drop for UpdateOwner {
    fn drop(&mut self) {
        // SAFETY: the native parse transferred a successful owned result.
        unsafe { (self.drop_update)(self.bytes.0.as_mut_ptr().cast()) };
    }
}

fn payload(key: MessageKey, attachments: &[Attachment]) -> Option<Vec<u8>> {
    if attachments.len() > MAX_ATTACHMENTS {
        return None;
    }
    let mut ids = std::collections::HashSet::with_capacity(attachments.len());
    let fields = attachments
        .iter()
        .map(|attachment| {
            let id = attachment.fields.get("id")?.as_str()?.parse().ok()?;
            (attachment.id == id && ids.insert(id)).then_some(&attachment.fields)
        })
        .collect::<Option<Vec<_>>>()?;
    let encoded = serde_json::to_vec(&serde_json::json!({
        "id": key.message().to_string(),
        "channel_id": key.channel().to_string(),
        "attachments": fields,
    }))
    .ok()?;
    (encoded.len() <= MAX_JSON).then_some(encoded)
}

impl Prepared {
    /// # Safety
    /// Call on the live Phoenix thread covered by the prepared image. The
    /// callback must borrow the Vec synchronously and never free or retain its
    /// header or elements. The image must remain loaded throughout.
    pub(crate) unsafe fn with_attachments<R>(
        &self,
        key: MessageKey,
        attachments: &[Attachment],
        render: impl FnOnce(&NativeAttachments<'_>) -> R,
    ) -> Option<R> {
        let json = payload(key, attachments)?;
        let mut bytes = UpdateBytes([MaybeUninit::uninit(); UPDATE_SIZE]);
        // SAFETY: the aligned output area and shared slice obey the native caller ABI.
        unsafe { (self.parse)(bytes.0.as_mut_ptr().cast(), json.as_ptr(), json.len()) };
        if bytes.word(0) == ERR {
            let error = bytes.word(8) as *mut c_void;
            if !error.is_null() {
                // SAFETY: on this variant the second word transfers a boxed serde error.
                unsafe { (self.drop_error)(error) };
            }
            return None;
        }
        let owner = UpdateOwner {
            bytes,
            drop_update: self.drop_update,
        };
        let bytes = &owner.bytes;
        if bytes.word(UPDATE_ID) != key.message().get()
            || bytes.word(UPDATE_CHANNEL) != key.channel().get()
        {
            return None;
        }
        let cap = bytes.word(ATTACHMENTS) as usize;
        if cap > isize::MAX as usize / ATTACHMENT_SIZE {
            return None;
        }
        let len = bytes.word(ATTACHMENTS + 16) as usize;
        let data = bytes.word(ATTACHMENTS + 8) as usize;
        if len != attachments.len() || len > cap || data == 0 || !data.is_multiple_of(8) {
            return None;
        }
        for (index, attachment) in attachments.iter().enumerate() {
            let address = data.checked_add(index * ATTACHMENT_SIZE + ATTACHMENT_ID)?;
            let raw = x86::read_memory(address, 8)?;
            if u64::from_le_bytes(raw.try_into().ok()?) != attachment.id.get() {
                return None;
            }
        }
        Some(render(&NativeAttachments {
            header: &bytes.0[ATTACHMENTS..ATTACHMENTS + VECTOR_SIZE],
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires explicit EMBERCORD_OFFLINE_PHOENIX current public executable"]
    fn signed_message_update_attachment_decoder() {
        let path = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit immutable fixture");
        let bytes = std::fs::read(&path).unwrap();
        let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
        let image = file.image();
        let scan = ReferenceScan::legacy(image);
        let prepared = prepare(&scan).expect("exact native decoder and owners");
        let base = image.pdata.unwrap().0;
        assert_eq!(prepared.parse as usize - base, 0xa5ccf90);
        assert_eq!(prepared.drop_update as usize - base, 0xa54bd20);
        assert_eq!(prepared.drop_error as usize - base, 0x946c230);
    }
}

