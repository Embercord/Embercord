//! Optional native IconArt elements. Metadata is prepared once before hooks and published after.
use crate::{
    button_locators::ButtonGlyphs,
    gpui::{self, ChatIcon},
    icon_locators,
    reference_scan::ReferenceScan,
};
use std::{mem::MaybeUninit, sync::OnceLock};

type IntoAny = unsafe extern "C" fn(*mut gpui::RawAnyElement, *mut u8) -> *mut gpui::RawAnyElement;
pub(crate) struct Prepared {
    metadata: icon_locators::IconArt,
    glyphs: ButtonGlyphs,
}
struct Symbols {
    into_any: IntoAny,
    metadata: icon_locators::IconArt,
    glyphs: ButtonGlyphs,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();

pub(crate) fn prepare_scanned(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    let (button, glyphs) =
        gpui::native_button_metadata().ok_or("native Button glyphs unavailable")?;
    let has_glyph = glyphs.document.is_some();
    #[cfg(feature = "native-development-hooks")]
    let has_glyph = has_glyph || glyphs.chat.calendar.is_some() || glyphs.chat.keyboard.is_some();
    if !has_glyph {
        return Err("native settings row glyphs unavailable".into());
    }
    let metadata = icon_locators::locate(scan, &button)?;
    if metadata.props_bytes != icon_locators::PROPS_BYTES || !gpui::supports_push_any() {
        return Err("native IconArt storage or element ownership unavailable".into());
    }
    Ok(Prepared { metadata, glyphs })
}
pub(crate) fn attach_prepared(prepared: Prepared) -> Result<(), String> {
    // SAFETY: Prepared is constructible only after the typed 120-byte IconArt converter, its
    // two-argument ABI, native defaults, actual renderer and drop ownership all validate.
    let into_any = unsafe { std::mem::transmute::<usize, IntoAny>(prepared.metadata.into_any) };
    SYMBOLS
        .set(Symbols {
            into_any,
            metadata: prepared.metadata,
            glyphs: prepared.glyphs,
        })
        .map_err(|_| "native IconArt metadata already published".into())
}

// Exact validated native payload size/alignment. No oversized scratch or initialized stand-in
// for inactive enum storage: native constructors also leave those bytes uninitialized.
#[repr(C, align(8))]
struct Props(MaybeUninit<[u8; icon_locators::PROPS_BYTES]>);
unsafe fn write<T>(props: *mut u8, at: usize, value: T) {
    debug_assert!(at + size_of::<T>() <= icon_locators::PROPS_BYTES);
    // SAFETY: the startup locator cross-checks every active field within the exact native object.
    unsafe { props.add(at).cast::<T>().write_unaligned(value) };
}
/// Construct the actual native IconArt. Call synchronously from a GPUI render, like
/// the other native element builders; no Window/App or borrowed source string is retained.
pub(crate) fn render(icon: ChatIcon, pixels: f32) -> Option<gpui::RawAnyElement> {
    if !pixels.is_finite() || !(1.0..=256.0).contains(&pixels) {
        return None;
    }
    let symbols = SYMBOLS.get()?;
    let glyph = icon.glyph(symbols.glyphs)?;
    let at = &symbols.metadata;
    let mut props = Props(MaybeUninit::uninit());
    let pointer = props.0.as_mut_ptr().cast::<u8>();
    let mut out = MaybeUninit::<gpui::RawAnyElement>::uninit();
    // SAFETY: all active/default encodings are witnessed in two real native IconArt callers and
    // checked against the actual render/drop paths. Absent art/label/palette payloads and padding
    // stay inactive. The native converter moves exactly 120 bytes and owns the resulting element.
    unsafe {
        write(pointer, 0, u64::MAX);
        for field in at.palette {
            write(pointer, field, 0u32);
        }
        write(pointer, at.size, at.custom_size);
        write(pointer, at.size + 4, pixels);
        write(pointer, at.label, 0xffu8);
        write(pointer, at.scale, 1.0f32);
        write(pointer, at.rotation, 0.0f32);
        write(pointer, at.glyph, glyph);
        write(pointer, at.mirror, 0u8);
        (symbols.into_any)(out.as_mut_ptr(), pointer);
        Some(out.assume_init())
    }
}
