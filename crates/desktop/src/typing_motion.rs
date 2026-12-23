//! NoTypingAnimation. Ordinary dots use the shared sampler. Custom typing
//! glyphs have their own presentation mode and never enter that sampler.
use serde::{Deserialize, Serialize};
use crate::typing_motion_locators::{self, CONFIG_BYTES, TypingMotion};
use phoenix_hook::image::Image;
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[cfg(feature = "native-development-hooks")]
#[path = "typing_motion_preview.rs"]
pub(crate) mod preview;

#[repr(C, align(8))]
struct Config([u8; CONFIG_BYTES]);
struct Policy {
    returns: [usize; 2],
    expected: [u8; CONFIG_BYTES],
    stopped: Config,
    enabled_at_startup: bool,
}
static POLICY: OnceLock<Policy> = OnceLock::new();
static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
static GLYPH_RENDER: AtomicUsize = AtomicUsize::new(0);
static AVAILABLE: AtomicBool = AtomicBool::new(false);

// Four native pointer arguments enter in RCX/RDX/R8/R9. Only RDX may change.
// Restore the exact native stack before the tail jump: the original function
// returns EAX (phase tag) and XMM0 (phase), and owns/drops ElementId as before.
#[cfg(all(windows, target_arch = "x86_64"))]
std::arch::global_asm!(
    ".text", ".p2align 4", ".globl embercord_typing_motion_entry", ".seh_proc embercord_typing_motion_entry",
    "embercord_typing_motion_entry:","sub rsp,88",".seh_stackalloc 88",".seh_endprologue",
    "mov [rsp+32],rcx","mov [rsp+40],rdx","mov [rsp+48],r8","mov [rsp+56],r9",
    "mov rcx,[rsp+88]","call {select}","mov rdx,rax",
    "mov rcx,[rsp+32]","mov r8,[rsp+48]","mov r9,[rsp+56]","add rsp,88",
    "jmp qword ptr [rip+{original}]", ".seh_endproc",
    select=sym select_config,original=sym ORIGINAL,
);
#[cfg(all(windows, target_arch = "x86_64"))]
unsafe extern "C" {
    fn embercord_typing_motion_entry();
}

pub fn available() -> bool {
    AVAILABLE.load(Ordering::Acquire)
}
pub fn active_enabled() -> Option<bool> {
    if !available() {
        return None;
    }
    POLICY.get().map(|policy| policy.enabled_at_startup)
}

fn stopped_config(original: [u8; CONFIG_BYTES], fields: &[(usize, usize); 4]) -> Config {
    let mut bytes = original;
    for &(offset, width) in fields {
        bytes[offset..offset + width].fill(0);
    }
    Config(bytes)
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    found: TypingMotion,
    enabled_at_startup: bool,
    #[cfg(feature = "native-development-hooks")]
    preview: Option<usize>,
}

/// Discover and snapshot policy without publishing state or modifying native code.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn prepare(image: &Image<'_>) -> Result<Prepared, String> {
    prepare_scanned(&crate::reference_scan::ReferenceScan::legacy(image))
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn prepare_scanned(
    scan: &crate::reference_scan::ReferenceScan<'_, '_>,
) -> Result<Prepared, String> {
    let found = typing_motion_locators::locate_scanned(scan)?;
    #[cfg(feature = "native-development-hooks")]
    let preview = preview::prepare(scan, &found)?;
    let enabled_at_startup = std::panic::catch_unwind(|| {
        crate::config::preference("NoTypingAnimation").requested_enabled
    })
    .unwrap_or(false);
    Ok(Prepared {
        found,
        enabled_at_startup,
        #[cfg(feature = "native-development-hooks")]
        preview,
    })
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn install(image: &Image<'static>) -> Result<TypingMotion, String> {
    attach_prepared(image, prepare(image)?)
}

/// Attach during suspended pre-entry startup, after shared discovery is dropped.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<TypingMotion, String> {
    let Prepared {
        found,
        enabled_at_startup,
        #[cfg(feature = "native-development-hooks")]
        preview,
    } = prepared;
    let policy = Policy {
        returns: found.sites.map(|site| site.return_address),
        expected: found.config,
        stopped: stopped_config(found.config, &found.duration_fields),
        enabled_at_startup,
    };
    POLICY
        .set(policy)
        .map_err(|_| "typing motion already initialized")?;
    if enabled_at_startup {
        // All discovery finishes before startup. Neither policy is active
        // until both native paths have been prepared and published.
        if let Some(glyph) = found.custom_glyph {
            // SAFETY: custom_glyph checks the renderer, its owned layout copy,
            // the four modes, and the native no-animation path before startup.
            let render = unsafe {
                image.hook_entry(
                    glyph.render,
                    typing_motion_locators::PROLOGUE,
                    found.prologue_len,
                    render_glyph as *const () as usize,
                )
            }
            .map_err(|error| error.to_string())?;
            GLYPH_RENDER.store(render, Ordering::Release);
        }
        // SAFETY: the single sampler entry covers both ordinary dot callers.
        let original = unsafe {
            image.hook_entry(
                found.sampler,
                typing_motion_locators::PROLOGUE,
                found.prologue_len,
                embercord_typing_motion_entry as *const () as usize,
            )
        }
        .map_err(|error| error.to_string())?;
        ORIGINAL.store(original, Ordering::Release);
    }
    #[cfg(feature = "native-development-hooks")]
    if let Some(preview) = preview {
        preview::publish(preview)?;
    }
    AVAILABLE.store(true, Ordering::Release);
    Ok(found)
}

type GlyphRender = unsafe extern "C" fn(*mut u8, *mut u8, *mut u8, *mut u8) -> *mut u8;

/// Only change the mode on the renderer's private, consumed layout copy.
/// The native renderer still owns the images, label, and all cleanup.
unsafe fn present_glyph(
    enabled: bool,
    render: GlyphRender,
    output: *mut u8,
    layout: *mut u8,
    window: *mut u8,
    app: *mut u8,
) -> *mut u8 {
    if enabled && !layout.is_null() {
        let mode = unsafe { layout.add(typing_motion_locators::GLYPH_MODE) };
        if matches!(unsafe { mode.read() }, 1..=3) {
            unsafe { mode.write(0) };
        }
    }
    unsafe { render(output, layout, window, app) }
}

unsafe extern "C" fn render_glyph(
    output: *mut u8,
    layout: *mut u8,
    window: *mut u8,
    app: *mut u8,
) -> *mut u8 {
    // Installed only for enabled starts. On a partial startup, forward unchanged.
    let render =
        unsafe { std::mem::transmute::<usize, GlyphRender>(GLYPH_RENDER.load(Ordering::Acquire)) };
    unsafe { present_glyph(available(), render, output, layout, window, app) }
}

unsafe fn choose(policy: &Policy, return_address: usize, original: *const u8) -> *const u8 {
    // Do not read any configuration for unrelated animations. For the two
    // validated sites, RDX borrows a complete initialized 80-byte constant/copy.
    if !policy.enabled_at_startup || !policy.returns.contains(&return_address) || original.is_null()
    {
        return original;
    }
    let bytes = unsafe { original.cast::<[u8; CONFIG_BYTES]>().read_unaligned() };
    if bytes != policy.expected {
        return original;
    }
    policy.stopped.0.as_ptr()
}

unsafe extern "C" fn select_config(return_address: usize, original: *const u8) -> *const u8 {
    if !available() {
        return original;
    }
    let Some(policy) = POLICY.get() else {
        return original;
    };
    unsafe { choose(policy, return_address, original) }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIELDS: [(usize, usize); 4] = [(0, 8), (8, 4), (16, 8), (24, 4)];
    #[test]
    fn custom_typing_stops_only_the_three_motion_modes_on_owned_frames() {
        const MODE: usize = typing_motion_locators::GLYPH_MODE;
        unsafe extern "C" fn draw(
            out: *mut u8,
            frame: *mut u8,
            window: *mut u8,
            app: *mut u8,
        ) -> *mut u8 {
            unsafe {
                out.write(frame.add(MODE).read());
                out.add(1).write(window.read());
                out.add(2).write(app.read());
                *out.add(3) += 1;
            }
            out
        }
        for enabled in [false, true] {
            for mode in 0..=u8::MAX {
                let mut source = [0x5a; 112];
                source[MODE] = mode;
                let mut expected = source;
                if enabled && matches!(mode, 1 | 2 | 3) {
                    expected[MODE] = 0;
                }
                let mut owned = source;
                let mut out = [0; 4];
                let (mut window, mut app) = (41, 42);
                let result = unsafe {
                    present_glyph(
                        enabled,
                        draw,
                        out.as_mut_ptr(),
                        owned.as_mut_ptr(),
                        &mut window,
                        &mut app,
                    )
                };
                assert_eq!(result, out.as_mut_ptr());
                assert_eq!(out, [expected[MODE], 41, 42, 1]);
                assert_eq!(owned, expected);
                assert_eq!(source[MODE], mode);
            }
        }
    }
    #[test]
    fn sample_custom_typing_frames_keep_the_emoji_level_and_playing() {
        const MODE: usize = typing_motion_locators::GLYPH_MODE;
        type Sample = [(i8, u8); 3];

        // Model the native contract with independent row offsets and emoji playback
        // samples. The production adapter only owns the layout mode byte.
        unsafe extern "C" fn sample(
            out: *mut u8,
            layout: *mut u8,
            wave: *mut u8,
            emoji: *mut u8,
        ) -> *mut u8 {
            unsafe {
                let mode = layout.add(MODE).read();
                let wave = wave.cast::<[i8; 3]>().read();
                let emoji = emoji.cast::<[u8; 3]>().read();
                out.cast::<Sample>().write(std::array::from_fn(|i| {
                    let y = if mode == 0 { 0 } else { wave[i] };
                    (y, emoji[i])
                }));
            }
            out
        }

        let waves = [[0_i8, -3, -6], [-3, -6, -3], [-6, -3, 0], [-3, 0, -3]];
        let playback = [[0_u8, 1, 2], [1, 2, 0], [2, 0, 1], [0, 1, 2]];
        for mode in [1, 2, 3] {
            for (wave, emoji) in waves.into_iter().zip(playback) {
                for enabled in [false, true] {
                    let mut layout = [0; 112];
                    layout[MODE] = mode;
                    let (mut wave, mut emoji) = (wave, emoji);
                    let mut actual: Sample = [(99, 99); 3];
                    unsafe {
                        present_glyph(
                            enabled,
                            sample,
                            actual.as_mut_ptr().cast(),
                            layout.as_mut_ptr(),
                            wave.as_mut_ptr().cast(),
                            emoji.as_mut_ptr(),
                        );
                    }
                    assert_eq!(
                        actual,
                        std::array::from_fn(|i| (if enabled { 0 } else { wave[i] }, emoji[i]))
                    );
                }
            }
        }
    }

    fn fixture_policy(enabled: bool) -> Policy {
        let expected = [0x5a; CONFIG_BYTES];
        Policy {
            returns: [11, 22],
            expected,
            stopped: stopped_config(expected, &FIELDS),
            enabled_at_startup: enabled,
        }
    }
    #[test]
    fn changes_only_duration_fields_and_retains_borrowed_configuration() {
        let policy = fixture_policy(true);
        let original = policy.expected;
        for index in 0..CONFIG_BYTES {
            let changed = FIELDS
                .iter()
                .any(|&(offset, width)| (offset..offset + width).contains(&index));
            assert_eq!(
                policy.stopped.0[index],
                if changed { 0 } else { original[index] }
            );
        }
        assert_eq!((policy.stopped.0.as_ptr() as usize) % 8, 0);
        assert_eq!(original, [0x5a; CONFIG_BYTES]);
    }
    #[test]
    fn selects_only_both_validated_callers_with_matching_bytes() {
        let policy = fixture_policy(true);
        let original = policy.expected;
        for address in policy.returns {
            assert_eq!(
                unsafe { choose(&policy, address, original.as_ptr()) },
                policy.stopped.0.as_ptr()
            );
        }
        assert_eq!(
            unsafe { choose(&policy, 33, std::ptr::null()) },
            std::ptr::null()
        );
        let mut changed = original;
        changed[40] ^= 1;
        assert_eq!(
            unsafe { choose(&policy, 11, changed.as_ptr()) },
            changed.as_ptr()
        );
        assert_eq!(
            unsafe { choose(&fixture_policy(false), 11, original.as_ptr()) },
            original.as_ptr()
        );
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    std::arch::global_asm!(
        ".text",
        ".p2align 4",
        ".globl embercord_typing_motion_mock",
        "embercord_typing_motion_mock:",
        "inc qword ptr [rcx]",
        "mov [rcx+8],rdx",
        "mov [rcx+16],r8",
        "mov [rcx+24],r9",
        "mov eax,0xA55A",
        "movd xmm0,dword ptr [rcx+32]",
        "ret",
        ".p2align 4",
        ".globl embercord_typing_motion_test_invoke",
        ".seh_proc embercord_typing_motion_test_invoke",
        "embercord_typing_motion_test_invoke:",
        "sub rsp,88",
        ".seh_stackalloc 88",
        ".seh_endprologue",
        "mov rax,rcx",
        "mov rcx,rdx",
        "mov rdx,r8",
        "mov r8,r9",
        "mov r9,[rsp+128]",
        "call rax",
        ".globl embercord_typing_motion_test_return",
        "embercord_typing_motion_test_return:",
        "mov r10,[rsp+136]",
        "mov [r10],eax",
        "movd dword ptr [r10+4],xmm0",
        "add rsp,88",
        "ret",
        ".seh_endproc",
    );
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn native_tail_bridge_preserves_all_arguments_owned_call_and_mixed_return() {
        unsafe extern "C" {
            fn embercord_typing_motion_mock();
            fn embercord_typing_motion_test_return();
            fn embercord_typing_motion_test_invoke(
                entry: usize,
                record: *mut usize,
                config: *const u8,
                window: usize,
                app: usize,
                out: *mut u32,
            );
        }
        let mut policy = fixture_policy(true);
        policy.returns[0] = embercord_typing_motion_test_return as *const () as usize;
        let original = policy.expected;
        assert!(POLICY.set(policy).is_ok());
        ORIGINAL.store(
            embercord_typing_motion_mock as *const () as usize,
            Ordering::Release,
        );
        let mut record = [0usize; 5];
        record[4] = 0.375f32.to_bits() as usize;
        let mut output = [0u32; 2];
        AVAILABLE.store(true, Ordering::Release);
        unsafe {
            embercord_typing_motion_test_invoke(
                embercord_typing_motion_entry as *const () as usize,
                record.as_mut_ptr(),
                original.as_ptr(),
                0x11223344,
                0x55667788,
                output.as_mut_ptr(),
            )
        };
        AVAILABLE.store(false, Ordering::Release);
        assert_eq!(record[0], 1);
        assert_eq!(record[1], POLICY.get().unwrap().stopped.0.as_ptr() as usize);
        assert_eq!(record[2], 0x11223344);
        assert_eq!(record[3], 0x55667788);
        assert_eq!(output, [0xa55a, 0.375f32.to_bits()]);
        assert_eq!(original, [0x5a; CONFIG_BYTES]);
        let images = unsafe { Image::loaded() };
        let entry = embercord_typing_motion_entry as *const () as usize;
        assert!(images.iter().any(|image| {
            image
                .function_bounds(entry)
                .is_some_and(|(start, end)| start == entry && end > start)
        }));
    }
}

