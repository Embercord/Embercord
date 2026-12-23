//! The stock timeline's named reply context and its native Div materialization.

use serde::{Deserialize, Serialize};
use crate::{
    native_layout_read::{call, pinned, pinned_call},
    native_shared_string,
    reference_scan::ReferenceScan,
};
use phoenix_hook::pattern::Pattern;
use std::num::NonZeroU64;

const NAME: &[u8] = b"message-reply-context-";
const PREVIEW: &[u8] = b"reply-preview-";
const TAG: &[u8; 7] = b"ec-vrq-";
const ROW_FORMAT: &[u8] = b"\x0cmessage-row-\xc0\x00";
const QUOTE_FORMAT: &[u8] = b"\x16message-reply-context-\xc0\x00";
const UNLOADED_LABEL: &[u8] = b"Message could not be loadedREPLY_QUOTE_MESSAGE_NOT_LOADED";
const UNLOADED_KEY_OFFSET: usize = b"Message could not be loaded".len();
const CONTEXT_OFFSET: usize = 0xd0;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QuoteContext {
    site: usize,
    target: usize,
    pub(super) plain_site: usize,
    pub(super) plain_target: usize,
    pub(super) setter: usize,
}

impl QuoteContext {
    pub(crate) fn site(&self) -> usize {
        self.site
    }

    pub(crate) fn target(&self) -> usize {
        self.target
    }

    /// Yields the base message ID. The caller must also prove the current
    /// route, stock unloaded state and exact reference before handling hover.
    ///
    /// # Safety
    /// The caller lends a complete, live Interactivity from the verified Div
    /// materializer or paint call. The native context string stays live for
    /// the duration of this call.
    #[cfg(target_arch = "x86_64")]
    pub(crate) unsafe fn base(&self, interactivity: *const u8) -> Option<NonZeroU64> {
        if interactivity.is_null() {
            return None;
        }
        // The Div+8 pointer owns a context SharedString at this separate slot.
        unsafe { self.read_name(interactivity.add(CONTEXT_OFFSET)) }
    }

    /// # Safety
    /// The verified painter borrows one complete Interactivity. Only
    /// inspect inline storage after confirming the exact initialized size.
    pub(super) unsafe fn private_base(&self, owner: *const u8) -> Option<NonZeroU64> {
        let name = unsafe { owner.add(CONTEXT_OFFSET) };
        if unsafe { name.read() } != 23 {
            return None;
        }
        let bytes = unsafe { std::slice::from_raw_parts(name.add(1), 23) };
        bytes.starts_with(TAG).then(|| parse_name(bytes)).flatten()
    }

    /// # Safety
    /// The current signed materializer supplies a live optional SharedString.
    pub(super) unsafe fn read_name(&self, name: *const u8) -> Option<NonZeroU64> {
        let len = match unsafe { name.read() } {
            n @ 0..=0x17 => usize::from(n),
            0x18 | 0x19 => unsafe { name.add(16).cast::<usize>().read_unaligned() },
            _ => return None,
        };
        if !(PREVIEW.len() + 1..=NAME.len() + 20).contains(&len) {
            return None;
        }
        // SAFETY: the live Div owns the active string and its bytes.
        let name = unsafe { native_shared_string::read(name) }?;
        parse_name(name.as_bytes())
    }
}

pub(super) fn parse_name(name: &[u8]) -> Option<NonZeroU64> {
    if name.len() == 23 && name.starts_with(TAG) {
        let digits = &name[TAG.len()..];
        if !digits
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        return NonZeroU64::new(u64::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?);
    }
    let digits = name
        .strip_prefix(NAME)
        .or_else(|| name.strip_prefix(PREVIEW))?;
    if digits.len() > 20 || *digits.first()? == b'0' {
        return None;
    }
    let mut value = 0u64;
    for &byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    NonZeroU64::new(value)
}

pub(super) fn passive_tag(id: NonZeroU64) -> [u8; 23] {
    let mut tag = [0; 23];
    tag[..TAG.len()].copy_from_slice(TAG);
    for (i, ch) in tag[TAG.len()..].iter_mut().enumerate() {
        *ch = b"0123456789abcdef"[((id.get() >> ((15 - i) * 4)) & 15) as usize];
    }
    tag
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(super) struct Preview {
    pub base: NonZeroU64,
    pub target: NonZeroU64,
}

impl Preview {
    pub fn matches(self, key: super::render::Key) -> bool {
        self.base == key.base.message
            && key.base.channel == key.reference.channel
            && self.target == key.reference.message
    }
}

/// # Safety
/// The pinned caller initializes its saved R8 pointer in both arms. Only
/// the reference-bearing arm initializes the target at offset eight.
pub(super) unsafe fn passive_id(bundle: *const u8) -> Option<Preview> {
    if bundle.is_null() {
        return None;
    }
    // Variant zero also covers deleted previews and cannot prove a reference.
    if unsafe { bundle.cast::<u32>().read_unaligned() } != 1 {
        return None;
    }
    let target = NonZeroU64::new(unsafe { bundle.add(8).cast::<u64>().read_unaligned() })?;
    let source = unsafe { bundle.add(0x28).cast::<*const u64>().read_unaligned() };
    if source.is_null() {
        return None;
    }
    let base = NonZeroU64::new(unsafe { source.read_unaligned() })?;
    (target != base).then_some(Preview { base, target })
}

fn literal(scan: &ReferenceScan<'_, '_>, bytes: &[u8]) -> Option<usize> {
    let mut hits = scan.find_bytes_iter(bytes);
    let at = hits.next()?;
    hits.next().is_none().then_some(at)
}

fn anchored_body(
    scan: &ReferenceScan<'_, '_>,
    anchor: usize,
    offset: usize,
    size: usize,
    digest: &str,
) -> Option<usize> {
    let mut hits = scan
        .code_refs(anchor..anchor.checked_add(1)?)
        .into_iter()
        .filter(|hit| {
            hit.function.checked_add(offset) == Some(hit.line.addr)
                && hit.line.text.starts_with("lea rdx,")
                && pinned(scan, hit.function, size, digest).is_some()
        });
    let body = hits.next()?.function;
    hits.next().is_none().then_some(body)
}

fn rip_lea(scan: &ReferenceScan<'_, '_>, at: usize, opcode: &[u8]) -> Option<usize> {
    let instruction = scan.read(at, 7)?;
    if !instruction.starts_with(opcode) {
        return None;
    }
    let rel = i32::from_le_bytes(instruction[3..].try_into().ok()?) as isize;
    at.checked_add(7)?.checked_add_signed(rel)
}

fn stock_context(scan: &ReferenceScan<'_, '_>) -> Option<(usize, usize, usize)> {
    // Props+0x568 is both the stock message-row ID and the wrapper's RDX.
    let row = anchored_body(
        scan,
        literal(scan, ROW_FORMAT)?,
        0x21bb,
        0x2acb,
        "5fe2fae982130bbfe9ee07c3dbe424c5ace6173e67b0ef49057216afe3b5d31c",
    )?;
    let wrapper = pinned_call(
        scan,
        row,
        0x1eff,
        0x429,
        "141efdfb165b073cf438a42a9f5b37368a68d9aabedaa6987401b486e98f0518",
    )?;
    if rip_lea(scan, wrapper + 0x93, b"\x48\x8d\x15")? != literal(scan, QUOTE_FORMAT)? {
        return None;
    }
    let decimal = rip_lea(scan, wrapper + 0x81, b"\x48\x8d\x05")?;
    pinned(
        scan,
        decimal,
        0x10d,
        "a82d57c7660fa074e9273e99f61b28e8ae7e773305addd12a0b9b9b8a62f54c8",
    )?;
    pinned_call(
        scan,
        wrapper,
        0xa1,
        0x16a,
        "d6722addb9da2e671ce0ebde8bda310169d5f136a8ea3d51c6637945a876d856",
    )?;
    let setter = pinned_call(
        scan,
        wrapper,
        0xc4,
        0xad,
        "b8d23ee2f904691089f46051a63b5045be219dacef91e456974fb3caffb17137",
    )?;
    let owner = pinned_call(
        scan,
        setter,
        0x74,
        0xd6,
        "c47511d18e2058315abfc084aa9288e401248a30802618244ba4b4adc8eb834d",
    )?;
    pinned_call(
        scan,
        owner,
        0x8c,
        0xe9,
        "a0db974dd18bff0fa8ba82c387df0320ee8d6b9e11d59a7a84553c435cfcc4bb",
    )?;
    // The setter runs before either branch renders into this quote context.
    let child = pinned_call(
        scan,
        wrapper,
        0x14b,
        0x2a84,
        "008cc31113389c610b30c42fc33180f80b7b9f7316b2173039f35d2bc659cff1",
    )?;
    if call(scan, wrapper, 0x41b)? != child {
        return None;
    }
    // Passive text skips the wrapper's name. This distinct call lends
    // the parent immediately before the text is appended. The zero arm
    // returns the parent unchanged. Variant one also supplies the target.
    let plain = pinned_call(
        scan,
        child,
        0x1fd4,
        0x168,
        "5c8a426e08c70e49e974ebf644c8255382e9447ffd947d1fcb259139c63bd9c9",
    )?;
    pinned_call(
        scan,
        setter,
        0x2f,
        0x71,
        "d197221597115919e010ef4521b9eb1b96284ed915b64f15f4e55b453e7d9ac7",
    )?;
    pinned_call(
        scan,
        setter,
        0x49,
        0x2a,
        "2b5f0f8f2e059718fdf0d0865ea5a34a4ac5f66ceb37be76464eb9e76856c0e9",
    )?;
    if scan.read(child + 0x50, 7)? != b"\x4c\x89\x85\x80\x23\x00\x00"
        || scan.read(child + 0x1fb8, 11)? != b"\x48\x8d\x8d\x80\x23\x00\x00\x48\x89\x4a\x28"
    {
        return None;
    }
    // This producer copies the reference pair from Message+0x218 and
    // constructs the plain-text quote consumed by the two branches above.
    let producer = literal(scan, b"\x14reply-gradient-name-\xc0\x00")?;
    anchored_body(
        scan,
        producer,
        0x8df,
        0x104f,
        "3aee681355c995a7b694f1f2b8dc6107ce621f277366f167062678f7fc88ec32",
    )?;
    let format = pinned_call(
        scan,
        plain,
        0xfe,
        0x9b,
        "5cb40d36181b62716471212630dc7e2e0932a7b15c20f0854ab7e15df5223489",
    )?;
    pinned_call(
        scan,
        plain,
        0x10f,
        0x98,
        "10b86eabbd14a54cd4ecd4add060a521bb4bc50ae4ebb0db23cd943286b06420",
    )?;
    let title = rip_lea(scan, plain + 0xea, b"\x48\x8d\x15")?;
    let template = rip_lea(scan, format + 0x50, b"\x48\x8d\x15")?;
    if scan.read(title, 7)? != b"preview"
        || scan.read(template, 12)? != b"\x06reply-\xc0\x01-\xc0\x00"
        || scan.read(child + 0x2976, 9)? != b"\x4c\x8b\x43\x18\xb9\x01\x00\x00\x00"
        || scan.read(child + 0x1f9e, 7)? != b"\x48\x89\x0a\x4c\x89\x42\x08"
    {
        return None;
    }
    Some((child + 0x1fd4, plain, setter))
}

fn stock_unloaded_branch(scan: &ReferenceScan<'_, '_>) -> Option<()> {
    let fallback = literal(scan, UNLOADED_LABEL)?;
    let prepare = anchored_body(
        scan,
        fallback + UNLOADED_KEY_OFFSET,
        0x63c,
        0x1405,
        "98d4aad148d65db1a952f0defc9046f110c5c3bebb1916a464737e9a2c659d8c",
    )?;
    // State selection follows the stock same-channel reference lookup. The
    // first jump-table arm builds the unloaded text, the second is deleted.
    pinned_call(
        scan,
        prepare,
        0x108,
        0x73,
        "1a03b6091be10f2c6b6b5b93b71d6c6e835c2a33ca26aa1e6ae722d6b9c0e657",
    )?;
    let table = rip_lea(scan, prepare + 0x598, b"\x48\x8d\x0d")?;
    let entry = |slot: usize| {
        let rel = i32::from_le_bytes(scan.read(table.checked_add(slot)?, 4)?.try_into().ok()?);
        table.checked_add_signed(rel as isize)
    };
    (entry(0)? == prepare + 0x5fa
        && entry(4)? == prepare + 0x79a
        && rip_lea(scan, entry(0)?, b"\x48\x8d\x05")? == fallback)
        .then_some(())
}

fn materializer(scan: &ReferenceScan<'_, '_>) -> Option<(usize, usize)> {
    // Mana carries its config payload+0x158 into its Div context helper.
    let prologue =
        Pattern::new("55 41 57 41 56 41 55 41 54 56 57 53 B8 28 20 00 00 E8 ?? ?? ?? ?? 48 29 C4");
    let mut owners = scan.scan(prologue).into_iter().filter(|&address| {
        pinned(
            scan,
            address,
            0x1210b,
            "eaf3f242ac1cb56b3e3e735b61c2897f20a0f1f5499b6f86abc3ed1f469f41b6",
        )
        .is_some()
    });
    let converter = owners.next()?;
    if owners.next().is_some() {
        return None;
    }
    // The shared finalizer receives the same original payload at args+0x70.
    // The converter reads its optional interaction Rc at +0x70. Its
    // 16-byte header precedes the context name at payload+0x158.
    if scan.read(converter + 0x6bca, 15)?
        != b"\x48\x8b\x85\x58\x1f\x00\x00\x48\x8b\x40\x70\x48\x8d\x48\x10"
        || scan.read(converter + 0x6be7, 7)? != b"\x0f\xb6\x82\x58\x01\x00\x00"
    {
        return None;
    }
    let finish = pinned_call(
        scan,
        converter,
        0xd3d2,
        0x3f5b,
        "e72bc0de9830ebfd87d2832a5291891eba01674bba0346bd0e520151698b8951",
    )?;
    // Win64 (out: &mut Div, source: Div, name: SharedString) -> out. The source
    // is consumed. The caller moves the complete 0x88-byte output into its
    // retained element before native prepaint computes a hitbox.
    let target = pinned_call(
        scan,
        finish,
        0x542,
        0x9e,
        "067aa5f3c4636125a28773a554542a4af3beb15ae019392d982eabebd4af7c5c",
    )?;
    pinned_call(
        scan,
        target,
        0x31,
        0x35,
        "4b3a4af553bd1966d045c1e8a0d08d50ca06dae2fe01419ef41d24092b409524",
    )?;
    Some((finish + 0x542, target))
}

pub(crate) fn prepare_scanned(scan: &ReferenceScan<'_, '_>) -> Result<QuoteContext, String> {
    let (plain_site, plain_target, setter) =
        stock_context(scan).ok_or("ValidReply stock quote child or base message name changed")?;
    stock_unloaded_branch(scan).ok_or("ValidReply stock unloaded quote branch changed")?;
    let (site, target) =
        materializer(scan).ok_or("ValidReply quote context materialization changed")?;
    Ok(QuoteContext {
        site,
        target,
        plain_site,
        plain_target,
        setter,
    })
}

#[cfg(test)]
mod tests;
