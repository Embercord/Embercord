//! Owned JSON attachment snapshots from the independently verified native Message.
mod current;
#[cfg(feature = "native-development-hooks")]
#[path = "message_logger_attachment_ready.rs"]
mod ready;

use crate::{
    context_menu_official_locators::SelectedMessage, message_logger_background,
    reference_scan::ReferenceScan,
};
#[cfg(feature = "native-development-hooks")]
use crate::{
    message_logger_attachment_media,
    message_logger_fixture::{self, AttachmentMediaStage},
    message_logger_ui::{self, Scope},
    native_call_observer,
};
use embercord_features::message_logger::{Attachment, MessageKey};
#[cfg(feature = "native-development-hooks")]
use phoenix_hook::image::Image;
use phoenix_hook::x86;
use std::ffi::c_void;
#[cfg(feature = "native-development-hooks")]
use std::{cell::Cell, num::NonZeroU64, sync::OnceLock};

const ATTACHMENTS_OFFSET: usize = 0xa0;
const MAX_ATTACHMENTS: usize = 64;
const MAX_JSON_BYTES: usize = 1024 * 1024;
#[cfg(feature = "native-development-hooks")]
const ROW_ATTACHMENTS: &[u8] = b"external/+desktop_crates+ld_desktop_src/misc/incubator/libdiscord/desktop/discord-desktop-chat-attachments/src\\row_attachments.rs";
const ERROR_DROP: &[u8] = b"\x55\x56\x48\x83\xEC\x48\x48\x8D\x6C\x24\x40\x48\xC7\x45\x00\xFE\xFF\xFF\xFF\x48\x8B\x01\x48\x83\xF8\x01\x74\x25\x48\x85\xC0\x75\x53\x48\x8B\x51\x10\x48\x85\xD2\x74\x4A\x48\x89\xCE\x48\x8B\x49\x08\x41\xB8\x01\x00\x00\x00";

type Serialize = unsafe extern "C" fn(*mut CompactSerializer, *const u8) -> *mut c_void;
type Free = unsafe extern "C" fn(*mut u8, usize, usize);
type DropError = unsafe extern "C" fn(*mut c_void);
crate::fn_ptr_addr!(Serialize, serialize_addr);
crate::fn_ptr_addr!(Free, free_addr);
crate::fn_ptr_addr!(DropError, drop_error_addr);

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reader {
    #[serde(with = "serialize_addr")]
    serialize: Serialize,
    #[serde(with = "free_addr")]
    free: Free,
    #[serde(with = "drop_error_addr")]
    drop_error: DropError,
    message_id: usize,
    channel_id: usize,
}

#[cfg(feature = "native-development-hooks")]
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RenderProbe {
    site: usize,
    target: usize,
    publication_sites: [usize; 3],
    publication_target: usize,
    message_id: usize,
    channel_id: usize,
    pub(crate) media: message_logger_attachment_media::Layout,
    still_metadata: Option<message_logger_attachment_media::StillMetadata>,
    ready: Option<ready::Prepared>,
}

#[cfg(feature = "native-development-hooks")]
static PROBE: OnceLock<RenderProbe> = OnceLock::new();

#[cfg(feature = "native-development-hooks")]
#[derive(Clone, Copy)]
struct PendingMedia {
    scope: Scope,
    message: u64,
    output: usize,
    attachment: Option<NonZeroU64>,
}

#[cfg(feature = "native-development-hooks")]
thread_local! {
    // The verified ordinary wrapper passes the same sret address to publication.
    // The address is only compared and is never dereferenced outside the call.
    static PENDING_MEDIA: Cell<Option<PendingMedia>> = const { Cell::new(None) };
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn prepare_render_probe(
    s: &ReferenceScan<'_, '_>,
    message: &SelectedMessage,
) -> Result<RenderProbe, String> {
    let error = "native attachment renderer proof changed";
    let refs = s.source_code_refs(ROW_ATTACHMENTS, 124, 27);
    let [reference] = refs.as_slice() else {
        return Err(error.into());
    };
    let caller = reference.function;
    let site = caller + 0xad;
    let target = branch(s, site, 0xe8).ok_or(error)?;
    let args = b"\x48\x89\xD9\x48\x89\xF2\x49\x89\xF8\x4D\x89\xF9";
    let id = b"\x48\x8B\x8E\xE8\x01\x00\x00";
    let message_argument = b"\x49\x89\xD4\x48\x89\xCB";
    let vector =
        b"\x49\x8B\x84\x24\xA8\x00\x00\x00\x49\x69\x8C\x24\xB0\x00\x00\x00\x30\x02\x00\x00";
    if message.message_id_offset != 0x1e8
        || message.message_bytes != 0x2b0
        || !owner(s, caller, 0xdc)
        || !owner(s, target, 0x3ad)
        || s.read(site - args.len(), args.len()) != Some(args)
        || s.read(site + 5, id.len()) != Some(id)
        || s.read(target + 0x2c, message_argument.len()) != Some(message_argument)
        || s.read(target + 0x41, vector.len()) != Some(vector)
    {
        return Err(error.into());
    }
    let publication_target = branch(s, site + 0xf, 0xe8).ok_or(error)?;
    let publication_calls: Vec<_> = s
        .code_refs(publication_target..publication_target + 1)
        .into_iter()
        .filter(|reference| reference.line.len == 5 && reference.line.text.starts_with("call "))
        .collect();
    let mut publication_calls = publication_calls;
    publication_calls.sort_unstable_by_key(|reference| reference.function);
    let publication_owners: Vec<_> = publication_calls
        .iter()
        .filter_map(|reference| s.function_bounds(reference.function))
        .map(|(start, end)| end - start)
        .collect();
    let publish_args = b"\x49\x89\xD6\x48\x89\xCB\x48\x8D\x74\x24\x20\x48\x89\x0E";
    if publication_owners != [0x44, 0xdc, 0x63]
        || !owner(s, publication_target, 0x82)
        || s.read(publication_target + 0xc, publish_args.len()) != Some(publish_args)
    {
        return Err(error.into());
    }
    let publication_sites = publication_calls
        .into_iter()
        .map(|reference| reference.line.addr)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| error)?;
    let (site, target) = ordinary_projection(s, publication_sites).ok_or(error)?;
    let media = message_logger_attachment_media::verify(s, target)
        .ok_or("native attachment media layout changed")?;
    let still_metadata = ready::paint_requested()
        .then(|| still_metadata(s, message))
        .map(|result| result.ok_or("native attachment still metadata layout changed"))
        .transpose()?;
    Ok(RenderProbe {
        site,
        target,
        publication_sites,
        publication_target,
        message_id: message.message_id_offset,
        channel_id: message.channel_id_offset,
        media,
        still_metadata,
        ready: ready::requested().then(|| ready::prepare(s)).transpose()?,
    })
}

#[cfg(feature = "native-development-hooks")]
fn ordinary_projection(
    s: &ReferenceScan<'_, '_>,
    publications: [usize; 3],
) -> Option<(usize, usize)> {
    let publish = publications[0];
    let caller = publish.checked_sub(0x34)?;
    let site = caller + 0x29;
    let target = branch(s, site, 0xe8)?;
    let message_argument = b"\x4C\x89\xC0\x49\x89\xD0\x48\x89\xCA\x48\x8B\xB1\xE8\x01\x00\x00";
    let publish_arguments = b"\x48\x89\xF1\x48\x89\xFA";
    let read_vector = b"\x84\xC0\x74\x5C\x41\x0F\x10\x86\xA8\x00\x00\x00";
    (owner(s, caller, 0x44)
        && owner(s, target, 0x10b)
        && s.read(caller + 9, message_argument.len()) == Some(message_argument)
        && s.read(site + 5, publish_arguments.len()) == Some(publish_arguments)
        && s.read(target + 0x26, read_vector.len()) == Some(read_vector))
    .then_some((site, target))
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn attach_render_probe(
    image: &Image<'static>,
    mut probe: RenderProbe,
) -> Result<(), String> {
    let error = "native attachment renderer observation refused";
    let RenderProbe {
        site,
        target,
        publication_sites,
        publication_target,
        ..
    } = probe;
    let calls = [
        (site, target),
        (publication_sites[0], publication_target),
        (publication_sites[1], publication_target),
        (publication_sites[2], publication_target),
    ];
    if calls.iter().any(|&(site, target)| {
        image
            .read(site, 5)
            .and_then(|code| x86::call_target(image, code, site))
            != Some((5, target))
    }) {
        return Err(error.into());
    }
    if let Some(ready) = probe.ready.take() {
        ready::attach(image, ready)?;
    }
    PROBE.set(probe).map_err(|_| error)?;
    // SAFETY: the exact scoped callsite and borrowed canonical Message ABI were
    // verified. The shared trampoline forwards the original argument bytes.
    let entry = unsafe { native_call_observer::configure(6, target, observe_render) }?;
    // SAFETY: all three callsites publish the same row projection. The observer
    // reads only the original arguments as scalars.
    let publication_entry =
        unsafe { native_call_observer::configure(7, publication_target, observe_publication) }?;
    // SAFETY: the native process is suspended during this opt-in attachment.
    if unsafe { image.hook_call(site, &[], entry) }.map_err(|_| error)? != target {
        return Err(error.into());
    }
    for site in publication_sites {
        // SAFETY: the same suspension and preflight checks apply to these callsites.
        if unsafe { image.hook_call(site, &[], publication_entry) }.map_err(|_| error)?
            != publication_target
        {
            return Err(error.into());
        }
    }
    Ok(())
}

#[cfg(feature = "native-development-hooks")]
unsafe fn observe_render(args: &native_call_observer::Arguments) {
    PENDING_MEDIA.set(None);
    if !crate::command_runtime::no_send_guard_status().0
        || args.rcx == 0
        || args.rdx == 0
        || args.r8 == 0
        || args.r9 == 0
    {
        return;
    }
    message_logger_fixture::mark(message_logger_fixture::Stage::NativeAttachmentProjectionEntered);
    let (Some(probe), Some(scope)) = (PROBE.get(), message_logger_ui::retained_scope()) else {
        return;
    };
    let message = args.rdx;
    if read_word(message + probe.channel_id) == Some(scope.channel.get())
        && let Some(id) = read_word(message + probe.message_id).filter(|&id| id != 0)
        && let Some(len) = read_word(message + ATTACHMENTS_OFFSET + 16)
    {
        let stage = if len == 0 {
            message_logger_fixture::Stage::NativeAttachmentProjectionEmpty
        } else {
            message_logger_fixture::Stage::NativeAttachmentRenderer
        };
        message_logger_fixture::mark(stage);
        let observe_ready = ready::active();
        if observe_ready {
            ready::invalidate(scope, id);
        }
        if len != 0
            && (observe_ready || !message_logger_fixture::attachment_media_published())
            && let Some(checks) = unsafe { probe.media.observe(message, args.r8) }
        {
            message_logger_fixture::attachment_media_checks(checks);
            if checks & message_logger_attachment_media::ALIGNED != 0 {
                PENDING_MEDIA.set(Some(PendingMedia {
                    scope,
                    message: id,
                    output: args.rcx,
                    attachment: if observe_ready {
                        // SAFETY: this is the same synchronous canonical and
                        // derived native borrow just validated by `observe`.
                        unsafe {
                            probe.media.single_attachment(
                                message,
                                args.r8,
                                probe.still_metadata.as_ref(),
                            )
                        }
                    } else {
                        None
                    },
                }));
                message_logger_fixture::attachment_media(AttachmentMediaStage::Indexed);
            }
        }
    }
}

#[cfg(feature = "native-development-hooks")]
unsafe fn observe_publication(args: &native_call_observer::Arguments) {
    if !crate::command_runtime::no_send_guard_status().0 || args.rcx == 0 || args.rdx == 0 {
        return;
    }
    let Some(probe) = PROBE.get() else {
        return;
    };
    // The original Win64 return address is immediately after the validated 5-byte call.
    let Some(return_address) = read_word(args.rsp) else {
        return;
    };
    let Some(route) = probe
        .publication_sites
        .iter()
        .position(|site| return_address == (*site + 5) as u64)
    else {
        return;
    };
    message_logger_fixture::attachment_publication(route);
    if route == 0
        && let Some(pending) = PENDING_MEDIA.take()
        && pending.output == args.rdx
        && pending.message == args.rcx as u64
        && message_logger_ui::retained_scope() == Some(pending.scope)
    {
        message_logger_fixture::attachment_media(AttachmentMediaStage::Published);
        if let Some(id) = pending.attachment {
            ready::published(pending.scope, pending.message, id);
        }
    }
}

fn branch(s: &ReferenceScan<'_, '_>, at: usize, op: u8) -> Option<usize> {
    let bytes = s.read(at, 5)?;
    if bytes[0] != op {
        return None;
    }
    let displacement = i32::from_le_bytes(bytes[1..].try_into().ok()?) as isize;
    let target = (at + bytes.len()).checked_add_signed(displacement)?;
    s.is_code(target).then_some(target)
}

fn owner(s: &ReferenceScan<'_, '_>, start: usize, len: usize) -> bool {
    s.function_bounds(start) == Some((start, start + len))
}

#[cfg(feature = "native-development-hooks")]
pub(crate) fn still_metadata(
    s: &ReferenceScan<'_, '_>,
    message: &SelectedMessage,
) -> Option<message_logger_attachment_media::StillMetadata> {
    let (_, element) = attachment_vector(s, message)?;
    message_logger_attachment_media::StillMetadata::verify(s, element)
}

fn attachment_vector(
    s: &ReferenceScan<'_, '_>,
    message: &SelectedMessage,
) -> Option<(usize, usize)> {
    let fields = message.serialized_fields;
    let field_call = fields + 0x321;
    let label_rip = field_call - 0x12;
    let label = x86::disasm(s.read(label_rip, 7)?, label_rip, 1)
        .first()?
        .target?;
    let args = b"\x4C\x8D\x88\xA0\x00\x00\x00";
    if message.message_bytes != 0x2b0
        || !owner(s, fields, 0xa29)
        || s.read(label_rip - args.len(), args.len()) != Some(args)
        || s.read(label, 11) != Some(b"attachments")
    {
        return None;
    }
    let field = branch(s, field_call, 0xe8)?;
    let object_field = branch(s, field + 0x53, 0xe8)?;
    let vector = branch(s, object_field + 0x7d, 0xe9)?;
    let element = branch(s, vector + 0xbb, 0xe8)?;
    let vector_input = b"\x48\x89\xCE\x48\x8B\x7A\x08\x4C\x8B\x6A\x10\x4D\x69\xE5\x30\x02\x00\x00";
    let struct_writer = b"\x66\xC7\x44\x24\x20\x00\x01\x48\x89\x7C\x24\x28";
    if !owner(s, field, 0xd9)
        || !owner(s, object_field, 0xa3)
        || !owner(s, vector, 0x131)
        || !owner(s, element, 0x54f)
        || branch(s, vector + 0xf8, 0xe8) != Some(element)
        || s.read(vector + 0xf, vector_input.len()) != Some(vector_input)
        || s.read(element + 0x4a, struct_writer.len()) != Some(struct_writer)
    {
        return None;
    }
    Some((vector, element))
}

fn legacy_writer(s: &ReferenceScan<'_, '_>, writer: usize) -> Option<()> {
    let append = branch(s, writer + 3, 0xe9)?;
    let append_bytes = branch(s, append + 3, 0xe9)?;
    let writer_tail = b"\x4C\x8B\x77\x10\x48\x85\xF6";
    (owner(s, append_bytes, 0x46)
        && s.read(append_bytes + 0x1a, writer_tail.len()) == Some(writer_tail))
    .then_some(())
}

pub(crate) fn prepare(s: &ReferenceScan<'_, '_>, message: &SelectedMessage) -> Option<Reader> {
    let (vector, element) = attachment_vector(s, message)?;
    let writer = branch(s, vector + 0x51, 0xe8)?;

    // Both branches of the native serde Error box destructor free with the
    // same host allocator as Vec growth. The string branch supplies alignment 1.
    let [error] = s.find_bytes(ERROR_DROP).try_into().ok()?;
    let free = branch(s, error + 0x37, 0xe8)?;
    if !owner(s, error, 0x8c)
        || branch(s, error + 0x7f, 0xe8) != Some(free)
        || !owner(s, free, 0x34)
    {
        return None;
    }
    legacy_writer(s, writer)
        .or_else(|| current::writer_contract(s, vector, element, writer, error, free))?;
    // SAFETY: the semantic field, stride, writer, and host deallocator were verified.
    Some(unsafe {
        Reader {
            serialize: std::mem::transmute::<usize, Serialize>(vector),
            free: std::mem::transmute::<usize, Free>(free),
            drop_error: std::mem::transmute::<usize, DropError>(error),
            message_id: message.message_id_offset,
            channel_id: message.channel_id_offset,
        }
    })
}

#[repr(C)]
struct NativeBytes {
    capacity: usize,
    data: *mut u8,
    len: usize,
}

#[repr(C)]
struct CompactSerializer {
    writer: *mut NativeBytes,
}

struct NativeOutput {
    bytes: NativeBytes,
    free: Free,
}

impl Drop for NativeOutput {
    fn drop(&mut self) {
        if self.bytes.capacity != 0 && !self.bytes.data.is_null() {
            // SAFETY: this buffer was created and grown by the validated native writer.
            unsafe { (self.free)(self.bytes.data, self.bytes.capacity, 1) };
        }
    }
}

fn read_word(address: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        x86::read_memory(address, 8)?.try_into().ok()?,
    ))
}

impl Reader {
    /// # Safety
    /// The caller holds the complete, immutable native Message and its attachment
    /// owners under the canonical State borrow through the entire synchronous call.
    pub(crate) unsafe fn copy(
        &self,
        message: *const u8,
        key: MessageKey,
    ) -> Option<Vec<Attachment>> {
        let address = message as usize;
        if message.is_null()
            || read_word(address.checked_add(self.message_id)?)? != key.message().get()
            || read_word(address.checked_add(self.channel_id)?)? != key.channel().get()
        {
            return None;
        }
        let vector = address.checked_add(ATTACHMENTS_OFFSET)?;
        let capacity = usize::try_from(read_word(vector)?).ok()?;
        let len = usize::try_from(read_word(vector.checked_add(16)?)?).ok()?;
        if len > capacity || len > MAX_ATTACHMENTS {
            return None;
        }
        if len == 0 {
            return Some(Vec::new());
        }
        let data = usize::try_from(read_word(vector.checked_add(8)?)?).ok()?;
        if data == 0 || data % 8 != 0 {
            return None;
        }
        let mut output = NativeOutput {
            bytes: NativeBytes {
                capacity: 0,
                data: std::ptr::NonNull::<u8>::dangling().as_ptr(),
                len: 0,
            },
            free: self.free,
        };
        let mut serializer = CompactSerializer {
            writer: &mut output.bytes,
        };
        // SAFETY: the live validated vector remains borrowed, and the fresh byte writer
        // uses the same native allocation contract as its matching Drop.
        let error = unsafe { (self.serialize)(&mut serializer, vector as *const u8) };
        if !error.is_null() {
            // SAFETY: the serializer transferred its owned native serde error.
            unsafe { (self.drop_error)(error) };
            return None;
        }
        if output.bytes.len > output.bytes.capacity || output.bytes.len > MAX_JSON_BYTES {
            return None;
        }
        let bytes = x86::read_memory(output.bytes.data as usize, output.bytes.len)
            .filter(|bytes| bytes.len() == output.bytes.len)?;
        let attachments =
            message_logger_background::gateway_attachments(serde_json::from_slice(&bytes).ok()?)?;
        (attachments.len() == len).then_some(attachments)
    }
}

