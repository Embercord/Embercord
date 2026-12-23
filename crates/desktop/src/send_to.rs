//! Preserve the exact journaled SendTo shortcut around Phoenix's own asynchronous writer.
//! No polling, UI/App borrow, COM shortcut editor, process launch or account operation.
use serde::{Deserialize, Serialize};
use crate::{reference_scan::ReferenceScan, send_to_locators};
use embercord_core::{
    runtime_selection::versioned_runtime_location,
    shortcut_journal::{
        LEGACY_SEND_TO_LINK, OFFICIAL_SEND_TO_LINK, SendToGuard, SendToPaths, path_key, plain,
    },
};
use phoenix_hook::{image::Image, x86};
use std::{
    ffi::{OsString, c_void},
    io,
    os::windows::ffi::OsStringExt,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use windows::{
    Win32::{
        System::Com::CoTaskMemFree,
        UI::Shell::{
            FOLDERID_LocalAppData, FOLDERID_RoamingAppData, FOLDERID_SendTo, KF_FLAG_DEFAULT,
            SHGetKnownFolderPath,
        },
    },
    core::GUID,
};

type Worker = unsafe extern "C" fn(*mut c_void);
#[derive(Clone, Copy, Serialize, Deserialize)]
enum Alias {
    Legacy,
    Official,
}
struct Attached {
    original: Worker,
    alias: Alias,
}
static ATTACHED: OnceLock<Attached> = OnceLock::new();
static OBSERVED: AtomicBool = AtomicBool::new(false);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared(send_to_locators::SendTo, Alias);

/// Static discovery shares the one ephemeral startup index; no filesystem/Shell API is used here.
pub(crate) fn prepare(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    send_to_locators::locate(scan).map(|site| Prepared(site, Alias::Legacy))
}

pub(crate) fn prepare_official(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    send_to_locators::locate_official(scan).map(|site| Prepared(site, Alias::Official))
}
pub fn ready() -> bool {
    ATTACHED.get().is_some()
}
/// Install only while the launcher holds native startup suspended, after discovery is released.
pub(crate) fn attach_prepared(image: &Image<'static>, prepared: Prepared) -> Result<(), String> {
    if ready() {
        return Err("SendTo preservation already installed".into());
    }
    let Prepared(found, alias) = prepared;
    let call = image
        .read(found.call, 5)
        .ok_or("SendTo worker call unavailable")?;
    if call.first() != Some(&0xe8)
        || x86::call_target(image, call, found.call).map(|(_, target)| target) != Some(found.worker)
    {
        return Err("SendTo worker call changed after discovery".into());
    }
    // SAFETY: unique native call has one opaque owning environment argument and returns unit.
    // Startup remains suspended through publication, so this hook cannot execute before ATTACHED.
    let original = unsafe { image.hook_call(found.call, &[], worker as *const () as usize) }
        .map_err(|error| error.to_string())?;
    // SAFETY: hook_call returns the validated call's actual original target, not a guessed entry.
    ATTACHED
        .set(Attached {
            original: unsafe { std::mem::transmute::<usize, Worker>(original) },
            alias,
        })
        .map_err(|_| "SendTo preservation already installed".to_owned())
}
fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    // SAFETY: Shell owns this returned null-terminated allocation, released before native work.
    let value = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }
        .map_err(|_| io::Error::other("KnownFolder lookup failed"))?;
    let path = PathBuf::from(OsString::from_wide(unsafe { value.as_wide() }));
    unsafe { CoTaskMemFree(Some(value.0.cast())) };
    Ok(path)
}
fn paths(alias: Alias) -> io::Result<Option<SendToPaths>> {
    // Called on the existing native worker, never under DllMain's loader lock or an App/UI lease.
    let local = known_folder(&FOLDERID_LocalAppData)?;
    let root = local.join("Embercord");
    let name = match alias {
        Alias::Legacy => LEGACY_SEND_TO_LINK,
        Alias::Official => {
            // Authenticated development releases can live under their own temporary roots.
            // Only a runtime loaded from the managed installation may access this journal.
            let Ok(module) = crate::update_host::runtime_module_path() else {
                return Ok(None);
            };
            let Ok((loaded_root, _)) = versioned_runtime_location(&module) else {
                return Ok(None);
            };
            if path_key(loaded_root) != path_key(&root) {
                return Ok(None);
            }
            plain(&module)?;
            OFFICIAL_SEND_TO_LINK
        }
    };
    Ok(Some(SendToPaths {
        link: known_folder(&FOLDERID_SendTo)?.join(name),
        journal: known_folder(&FOLDERID_RoamingAppData)?
            .join("Embercord/shortcut-backups/journal.json"),
        launcher: root.join("Embercord.exe"),
    }))
}
unsafe extern "C" fn worker(environment: *mut c_void) {
    let Some(state) = ATTACHED.get() else {
        return;
    };
    // The native source starts this writer once. Repeated calls still forward unchanged, without
    // broadening this into a persistent shortcut manager or retaining any native environment.
    let first = !OBSERVED.swap(true, Ordering::AcqRel);
    let guard = if first {
        match catch_unwind(AssertUnwindSafe(|| match paths(state.alias)? {
            Some(paths) => SendToGuard::capture(&paths),
            None => Ok(None),
        })) {
            Ok(Ok(guard)) => guard,
            Ok(Err(error)) => {
                log::warn!("SendTo preservation capture skipped: {:?}", error.kind());
                None
            }
            Err(_) => {
                log::warn!("SendTo preservation capture failed");
                None
            }
        }
    } else {
        None
    };
    // SAFETY: forward the sole owning environment pointer exactly once. Original consumes it;
    // this adapter never inspects, copies, retains or drops that native allocation.
    unsafe { (state.original)(environment) };
    if let Some(guard) = guard {
        match catch_unwind(AssertUnwindSafe(|| guard.restore_after_native_write())) {
            Ok(Ok(_)) => log::info!("SendTo preservation completed after native writer"),
            Ok(Err(error)) => log::warn!("SendTo preservation restore skipped: {:?}", error.kind()),
            Err(_) => log::warn!("SendTo preservation restore failed"),
        }
    }
}

