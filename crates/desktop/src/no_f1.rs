//! Narrow default binding filter, latched before native key registration.
use serde::{Deserialize, Serialize};
use crate::no_f1_locators::{self, HelpDefaults};
use phoenix_hook::image::Image;
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Pair {
    pointer: usize,
    len: usize,
}
struct Symbols {
    found: HelpDefaults,
    original: AtomicUsize,
    enabled_at_startup: bool,
}
static SYMBOLS: OnceLock<Symbols> = OnceLock::new();
static INSTALLED: AtomicBool = AtomicBool::new(false);

#[cfg(all(windows, target_arch = "x86_64"))]
#[path = "no_f1/parser.rs"]
mod parser;

// The native Rust accessor returns a fat pointer in RAX/RDX. Neither bridge
// assumes that a Rust tuple and an extern-C struct share a return convention.
// Both call frames reserve Win64 shadow space and have explicit unwind records.
#[cfg(all(windows, target_arch = "x86_64"))]
std::arch::global_asm!(
    ".text", ".p2align 4", ".globl embercord_no_f1_entry", ".seh_proc embercord_no_f1_entry",
    "embercord_no_f1_entry:", "sub rsp,56", ".seh_stackalloc 56", ".seh_endprologue",
    "lea r8,[rsp+32]", "call {adapter}", "mov rax,[rsp+32]", "mov rdx,[rsp+40]",
    "add rsp,56", "ret", ".seh_endproc",
    ".p2align 4", ".globl embercord_no_f1_invoke", ".seh_proc embercord_no_f1_invoke",
    "embercord_no_f1_invoke:", "sub rsp,56", ".seh_stackalloc 56", ".seh_endprologue",
    "mov [rsp+32],r9", "mov rax,rcx", "mov rcx,rdx", "mov edx,r8d", "call rax",
    "mov r8,[rsp+32]", "mov [r8],rax", "mov [r8+8],rdx", "add rsp,56", "ret", ".seh_endproc",
    adapter=sym getter_adapter,
);
#[cfg(all(windows, target_arch = "x86_64"))]
unsafe extern "C" {
    fn embercord_no_f1_entry();
    fn embercord_no_f1_invoke(original: usize, descriptor: *const u8, platform: u8, out: *mut Pair);
}

pub fn available() -> bool {
    INSTALLED.load(Ordering::Acquire)
}

/// Effective value for the current process. Preference changes apply next launch.
pub fn active_enabled() -> Option<bool> {
    if !available() {
        return None;
    }
    SYMBOLS.get().map(|symbols| symbols.enabled_at_startup)
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    found: HelpDefaults,
    enabled_at_startup: bool,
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
    let found = no_f1_locators::locate_scanned(scan)?;
    // Source PluginManager.isRestartNeeded defaults patched plugins to restart
    // required. Latching keeps shortcut queries and native registrations equal.
    let enabled_at_startup =
        std::panic::catch_unwind(|| crate::config::preference("NoF1").requested_enabled)
            .unwrap_or(false);
    Ok(Prepared {
        found,
        enabled_at_startup,
    })
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub fn install(image: &Image<'static>) -> Result<HelpDefaults, String> {
    attach_prepared(image, prepare(image)?)
}

/// Attach during suspended pre-entry startup, after shared discovery is dropped.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<HelpDefaults, String> {
    let Prepared {
        found,
        enabled_at_startup,
    } = prepared;
    let views = if found.inline_parser && enabled_at_startup {
        Some(parser::Views::new(image, &found)?)
    } else {
        None
    };
    SYMBOLS
        .set(Symbols {
            found,
            original: AtomicUsize::new(0),
            enabled_at_startup,
        })
        .map_err(|_| "NoF1 already installed")?;
    // SAFETY: launcher queues LoadLibraryW before ResumeThread; DllMain invokes
    // settings::install synchronously before the native application's entry.
    // The complete
    // leaf ABI and all 16 displaced bytes are validated before mutation.
    let original = unsafe {
        image.hook_entry(
            found.getter,
            no_f1_locators::PROLOGUE,
            16,
            embercord_no_f1_entry as *const () as usize,
        )
    }
    .map_err(|e| e.to_string())?;
    SYMBOLS
        .get()
        .expect("NoF1 symbols initialized")
        .original
        .store(original, Ordering::Release);
    if let Some(views) = views {
        // SAFETY: still before native registration. Keep the query adapter
        // transparent until the companion parser is also ready.
        unsafe { parser::attach(image, found.binding_parser, views)? };
    }
    INSTALLED.store(true, Ordering::Release);
    Ok(found)
}

fn filter(pair: Pair, descriptor: usize, found: &HelpDefaults, enabled: bool) -> Pair {
    if !enabled || pair.len != 2 {
        return pair;
    }
    let native_help = (descriptor == found.descriptor && pair.pointer == found.primary)
        || found
            .secondary
            .is_some_and(|help| descriptor == help.descriptor && pair.pointer == help.primary);
    if native_help {
        Pair { len: 1, ..pair }
    } else {
        pair
    }
}

unsafe fn native_selection(descriptor: *const u8, platform: u8, found: &HelpDefaults) -> Pair {
    // Installation-window fallback reproduces the fully validated leaf without
    // recursively calling the newly hooked address before its trampoline exists.
    let alternate_len = unsafe {
        descriptor
            .add(found.alternate_len_field)
            .cast::<usize>()
            .read_unaligned()
    };
    let field = found.primary_field
        + if platform & 1 != 0 && alternate_len != 0 {
            16
        } else {
            0
        };
    Pair {
        pointer: unsafe { descriptor.add(field).cast::<usize>().read_unaligned() },
        len: unsafe { descriptor.add(field + 8).cast::<usize>().read_unaligned() },
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
unsafe extern "C" fn getter_adapter(descriptor: *const u8, platform: u8, out: *mut Pair) {
    let Some(symbols) = SYMBOLS.get() else {
        unsafe { out.write(Pair { pointer: 8, len: 0 }) };
        return;
    };
    let original = symbols.original.load(Ordering::Acquire);
    let mut pair = Pair::default();
    if original == 0 {
        pair = unsafe { native_selection(descriptor, platform, &symbols.found) };
    } else {
        // SAFETY: bridge forwards both native arguments and captures RAX/RDX.
        unsafe { embercord_no_f1_invoke(original, descriptor, platform, &raw mut pair) };
    }
    unsafe {
        out.write(filter(
            pair,
            descriptor as usize,
            &symbols.found,
            symbols.enabled_at_startup && (!symbols.found.inline_parser || available()),
        ))
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    fn found() -> HelpDefaults {
        HelpDefaults {
            getter: 0,
            descriptor: 0x1234,
            primary: 0x5678,
            primary_field: 24,
            primary_len_field: 32,
            alternate_len_field: 48,
            registry: 0,
            registry_len: 0,
            descriptor_size: 0,
            help_action_vtable: 0,
            binding_parser: 0,
            inline_parser: false,
            registrar: 0,
            secondary: None,
        }
    }
    #[test]
    fn removes_only_validated_help_f1_and_keeps_the_first_shortcut() {
        let found = found();
        let pair = Pair {
            pointer: found.primary,
            len: 2,
        };
        assert_eq!(
            filter(pair, found.descriptor, &found, true),
            Pair { len: 1, ..pair }
        );
        assert_eq!(filter(pair, found.descriptor, &found, false), pair);
        assert_eq!(filter(pair, found.descriptor + 8, &found, true), pair);
        for pair in [
            Pair {
                pointer: found.primary + 16,
                len: 2,
            },
            Pair {
                pointer: found.primary,
                len: 3,
            },
            Pair {
                pointer: found.primary,
                len: 0,
            },
        ] {
            assert_eq!(filter(pair, found.descriptor, &found, true), pair);
        }
        let second = crate::no_f1_locators::HelpDefinition {
            descriptor: 0x9000,
            primary: 0xa000,
            registry: 0,
            registry_len: 0,
            descriptor_size: 0,
            help_action_vtable: 0,
        };
        let found = HelpDefaults {
            secondary: Some(second),
            ..found
        };
        let pair = Pair {
            pointer: second.primary,
            len: 2,
        };
        assert_eq!(
            filter(pair, second.descriptor, &found, true),
            Pair { len: 1, ..pair }
        );
        assert_eq!(filter(pair, second.descriptor, &found, false), pair);
        assert_eq!(filter(pair, found.descriptor, &found, true), pair);
    }
    #[test]
    fn native_selection_preserves_platform_choice_without_owning_either_slice() {
        let found = found();
        let mut fields = [0usize; 7];
        fields[3] = 0x1000;
        fields[4] = 2;
        fields[5] = 0x2000;
        fields[6] = 1;
        assert_eq!(
            unsafe { native_selection(fields.as_ptr().cast(), 0, &found) },
            Pair {
                pointer: 0x1000,
                len: 2
            }
        );
        assert_eq!(
            unsafe { native_selection(fields.as_ptr().cast(), 1, &found) },
            Pair {
                pointer: 0x2000,
                len: 1
            }
        );
        fields[6] = 0;
        assert_eq!(
            unsafe { native_selection(fields.as_ptr().cast(), 1, &found) },
            Pair {
                pointer: 0x1000,
                len: 2
            }
        );
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    std::arch::global_asm!(
        ".text",
        ".p2align 4",
        ".globl embercord_no_f1_test_pair",
        "embercord_no_f1_test_pair:",
        "mov [rcx+16],dl",
        "mov rax,[rcx]",
        "mov rdx,[rcx+8]",
        "ret"
    );
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn win64_bridge_forwards_descriptor_and_platform_and_captures_both_return_registers() {
        unsafe extern "C" {
            fn embercord_no_f1_test_pair();
        }
        let mut fields = [0x11223344usize, 0x55667788, 0];
        let mut out = Pair::default();
        unsafe {
            embercord_no_f1_invoke(
                embercord_no_f1_test_pair as *const () as usize,
                fields.as_mut_ptr().cast(),
                1,
                &raw mut out,
            )
        };
        assert_eq!(fields[2], 1);
        assert_eq!(
            out,
            Pair {
                pointer: fields[0],
                len: fields[1]
            }
        );
    }
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn native_entry_applies_latched_default_and_has_windows_unwind_metadata() {
        unsafe extern "C" {
            fn embercord_no_f1_test_pair();
        }
        let mut fields = [0x12345678usize, 2, 0];
        let mut found = found();
        found.descriptor = fields.as_ptr() as usize;
        found.primary = fields[0];
        assert!(
            SYMBOLS
                .set(Symbols {
                    found,
                    original: AtomicUsize::new(embercord_no_f1_test_pair as *const () as usize),
                    enabled_at_startup: true
                })
                .is_ok()
        );
        let mut out = Pair::default();
        unsafe {
            embercord_no_f1_invoke(
                embercord_no_f1_entry as *const () as usize,
                fields.as_mut_ptr().cast(),
                1,
                &raw mut out,
            )
        };
        assert_eq!(fields[2], 1);
        assert_eq!(
            out,
            Pair {
                pointer: fields[0],
                len: 1
            }
        );
        assert_eq!(fields[1], 2);
        // The Settings page compares its committed value with this startup value.
        INSTALLED.store(true, Ordering::Release);
        assert_eq!(active_enabled(), Some(true));
        let images = unsafe { Image::loaded() };
        for address in [
            embercord_no_f1_entry as *const () as usize,
            embercord_no_f1_invoke as *const () as usize,
        ] {
            assert!(images.iter().any(|image| {
                image
                    .function_bounds(address)
                    .is_some_and(|(start, end)| start == address && end > start)
            }));
        }
    }
}
