//! One-shot STA Common Item Dialog task. COM objects stay on that thread; only owned Rust data
//! enters the bounded result slot. No join, GPUI pointer or polling loop is involved.
use embercord_core::backups::{self, ExportScope, ImportRevision};
use crate::backup_task as task;
use std::{
    ffi::OsString,
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
};
use windows::{
    Win32::{
        Foundation::{ERROR_CANCELLED, HWND},
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            CoTaskMemFree, CoUninitialize,
        },
        UI::Shell::{
            Common::COMDLG_FILTERSPEC, FOS_DONTADDTORECENT, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM,
            FOS_NOCHANGEDIR, FOS_OVERWRITEPROMPT, FOS_PATHMUSTEXIST, FileOpenDialog,
            FileSaveDialog, IFileDialog, IFileOpenDialog, IFileSaveDialog, SIGDN_FILESYSPATH,
        },
    },
    core::{HRESULT, Interface, PCWSTR, PWSTR},
};
use windows_sys::Win32::{
    System::Threading::GetCurrentProcessId,
    UI::WindowsAndMessaging::{
        GA_ROOTOWNER, GetAncestor, GetClassNameW, GetForegroundWindow, GetWindowThreadProcessId,
    },
};

pub enum Request {
    ImportDrafts {
        guard: crate::draft_workspace::ImportGuard,
    },
    Import {
        profile_path: PathBuf,
        revision: ImportRevision,
    },
    Export {
        profile_path: PathBuf,
        scope: ExportScope,
        bytes: Vec<u8>,
        filename: &'static str,
    },
}

pub enum Completion {
    Drafts(DraftImportResult),
    Cancelled,
    Failed(Failure),
    Import {
        profile_path: PathBuf,
        revision: ImportRevision,
        bytes: Vec<u8>,
    },
    Exported(ExportScope),
}

/// Static, operation-specific diagnostics. Never pass filesystem paths, source bytes or the
/// operating system's possibly private error text back into the settings page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Picker,
    Read,
    InvalidImport,
    ExportDestination,
    ExportWrite,
    Worker,
}

impl Failure {
    pub fn message(self) -> &'static str {
        match self {
            Self::Picker => {
                "Could not complete the file picker. Saved settings and existing backup files were kept."
            }
            Self::Read => {
                "Could not read the selected settings file. Check file access and retry. Existing settings were kept."
            }
            Self::InvalidImport => {
                "The selected settings file could not be read as a supported backup. Choose a JSON settings backup within the 8 MiB limit. Existing settings were kept."
            }
            Self::ExportDestination => {
                "Could not use the selected backup destination. Choose another backup file outside the active settings file. Existing settings and backups were kept."
            }
            Self::ExportWrite => {
                "Could not write the settings backup. Check destination access and retry. Existing settings and backups were kept."
            }
            Self::Worker => {
                "The file operation stopped unexpectedly. Check your current settings and backup file before retrying."
            }
        }
    }
}

/// Sanitized owned outcome only: selected paths, source bytes and records stay on the STA.
pub enum DraftImportResult {
    Cancelled,
    Invalid,
    Existing,
    Imported(usize),
    Failed,
}

static TASK: task::TaskSlot<Completion> = task::TaskSlot::new();

pub fn is_active() -> bool {
    TASK.is_active()
}

fn valid_owner(hwnd: *mut std::ffi::c_void) -> bool {
    // Match the same process-owned native GPUI window class used by refresh::redraw. Shell
    // dialogs/menus or another process must not become an accidental owner of this task.
    unsafe {
        if hwnd.is_null() {
            return false;
        }
        let mut process = 0;
        if GetWindowThreadProcessId(hwnd, &raw mut process) == 0 || process != GetCurrentProcessId()
        {
            return false;
        }
        let mut class = [0u16; 32];
        let length = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
        length > 0
            && class[..length as usize]
                .iter()
                .copied()
                .eq("Zed::Window".encode_utf16())
    }
}

fn owner() -> io::Result<usize> {
    // SAFETY: OS HWND ownership is checked; no native GPUI object is read or retained.
    unsafe {
        let foreground = GetForegroundWindow();
        let hwnd = GetAncestor(foreground, GA_ROOTOWNER);
        if !valid_owner(hwnd) {
            Err(io::Error::other(
                "no current client window for the file dialog",
            ))
        } else {
            Ok(hwnd as usize)
        }
    }
}

/// Call on the UI thread. Returns immediately; false coalesces a request while one is active.
pub fn start(request: Request) -> io::Result<bool> {
    if !TASK.try_start() {
        return Ok(false);
    }
    let owner = match owner() {
        Ok(owner) => owner,
        Err(error) => {
            TASK.abort_start();
            return Err(error);
        }
    };
    let drafts = matches!(&request, Request::ImportDrafts { .. });
    let started = std::thread::Builder::new()
        .name("embercord-file-dialog".into())
        .spawn(move || {
            let completion =
                std::panic::catch_unwind(|| run(request, owner)).unwrap_or_else(|_| {
                    if drafts {
                        Completion::Drafts(DraftImportResult::Failed)
                    } else {
                        Completion::Failed(Failure::Worker)
                    }
                });
            TASK.complete(completion);
            crate::refresh::redraw();
        });
    match started {
        Ok(thread) => {
            drop(thread);
            Ok(true)
        }
        Err(error) => {
            TASK.abort_start();
            Err(error)
        }
    }
}

/// Only drain from the verified UI render callback, never from the STA task.
pub fn take_result() -> Option<Completion> {
    TASK.take()
}

fn run(request: Request, owner: usize) -> Completion {
    run_with_picker(request, |save, filename, title| {
        choose(save, filename, title, owner)
    })
}

/// The real task path accepts one explicit picker result. Fixtures substitute only selection;
/// bounded reads, destination protection and atomic export still use the production functions.
fn run_with_picker(
    request: Request,
    picker: impl FnOnce(bool, &str, &str) -> io::Result<Option<PathBuf>>,
) -> Completion {
    match request {
        Request::ImportDrafts { guard } => {
            // Keep the reservation across selection, bounded read/parse and no-clobber commit.
            // New workspace sessions cannot load a pre-import empty snapshot in that interval.
            let _guard = guard;
            Completion::Drafts(import_drafts(|| {
                picker(false, "", "Import Draft Workspace")
            }))
        }
        Request::Import {
            profile_path,
            revision,
        } => {
            let selected = match picker(false, "", "Import Settings") {
                Ok(Some(selected)) => selected,
                Ok(None) => return Completion::Cancelled,
                Err(_) => return Completion::Failed(Failure::Picker),
            };
            let bytes = match backups::read_import(&selected) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                    return Completion::Failed(Failure::InvalidImport);
                }
                Err(_) => return Completion::Failed(Failure::Read),
            };
            Completion::Import {
                profile_path,
                revision,
                bytes,
            }
        }
        Request::Export {
            profile_path,
            scope,
            bytes,
            filename,
        } => {
            let destination = match picker(true, filename, "Export Settings") {
                Ok(Some(destination)) => destination,
                Ok(None) => return Completion::Cancelled,
                Err(_) => return Completion::Failed(Failure::Picker),
            };
            if backups::ensure_export_destination(&destination, &profile_path).is_err() {
                return Completion::Failed(Failure::ExportDestination);
            }
            match backups::write_export(&destination, &bytes) {
                Ok(()) => Completion::Exported(scope),
                Err(_) => Completion::Failed(Failure::ExportWrite),
            }
        }
    }
}

fn import_drafts(picker: impl FnOnce() -> io::Result<Option<PathBuf>>) -> DraftImportResult {
    use embercord_core::plugin_data::PluginData;
    use embercord_features::draft_workspace::{DATA_KEY, parse_vencord_drafts};
    let selected = match picker() {
        Ok(Some(path)) => path,
        Ok(None) => return DraftImportResult::Cancelled,
        Err(_) => return DraftImportResult::Failed,
    };
    let bytes = match backups::read_import(&selected) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            return DraftImportResult::Invalid;
        }
        Err(_) => return DraftImportResult::Failed,
    };
    let drafts = match parse_vencord_drafts(&bytes) {
        Ok(drafts) => drafts,
        Err(_) => return DraftImportResult::Invalid,
    };
    match PluginData::open().and_then(|store| store.initialize_if_absent(DATA_KEY, &drafts)) {
        Ok(()) => DraftImportResult::Imported(drafts.len()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => DraftImportResult::Existing,
        Err(_) => DraftImportResult::Failed,
    }
}

fn wide(text: &str) -> Vec<u16> {
    std::ffi::OsStr::new(text)
        .encode_wide()
        .chain(Some(0))
        .collect()
}
fn com_error(_: windows::core::Error) -> io::Error {
    io::Error::other("native file dialog failed")
}

struct Com;
impl Drop for Com {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}
struct TaskString(PWSTR);
impl Drop for TaskString {
    fn drop(&mut self) {
        unsafe { CoTaskMemFree(Some(self.0.0.cast())) };
    }
}

fn choose(
    save: bool,
    suggested_name: &str,
    title: &str,
    owner: usize,
) -> io::Result<Option<PathBuf>> {
    // This is a fresh one-shot STA thread, not the UI callback's native Window/App frame.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok() }.map_err(com_error)?;
    let _com = Com;
    // SAFETY: generated COM interfaces are created, used and released on this initialized STA.
    unsafe {
        if !valid_owner(owner as *mut _) {
            return Err(io::Error::other(
                "client window closed before file selection",
            ));
        }
        let dialog: IFileDialog = if save {
            let dialog: IFileSaveDialog =
                CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER).map_err(com_error)?;
            dialog.cast().map_err(com_error)?
        } else {
            let dialog: IFileOpenDialog =
                CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).map_err(com_error)?;
            dialog.cast().map_err(com_error)?
        };
        let options = dialog.GetOptions().map_err(com_error)?
            | FOS_FORCEFILESYSTEM
            | FOS_PATHMUSTEXIST
            | FOS_NOCHANGEDIR
            | FOS_DONTADDTORECENT
            | if save {
                FOS_OVERWRITEPROMPT
            } else {
                FOS_FILEMUSTEXIST
            };
        dialog.SetOptions(options).map_err(com_error)?;
        let json_label = wide("JSON files (*.json)");
        let json_pattern = wide("*.json");
        let all_label = wide("All files (*.*)");
        let all_pattern = wide("*.*");
        let filters = [
            COMDLG_FILTERSPEC {
                pszName: PCWSTR(json_label.as_ptr()),
                pszSpec: PCWSTR(json_pattern.as_ptr()),
            },
            COMDLG_FILTERSPEC {
                pszName: PCWSTR(all_label.as_ptr()),
                pszSpec: PCWSTR(all_pattern.as_ptr()),
            },
        ];
        dialog.SetFileTypes(&filters).map_err(com_error)?;
        dialog.SetFileTypeIndex(1).map_err(com_error)?;
        let extension = wide("json");
        dialog
            .SetDefaultExtension(PCWSTR(extension.as_ptr()))
            .map_err(com_error)?;
        let title = wide(title);
        dialog.SetTitle(PCWSTR(title.as_ptr())).map_err(com_error)?;
        let filename = wide(suggested_name);
        if save {
            dialog
                .SetFileName(PCWSTR(filename.as_ptr()))
                .map_err(com_error)?;
        }
        if let Err(error) = dialog.Show(Some(HWND(owner as *mut _))) {
            if error.code() == HRESULT::from_win32(ERROR_CANCELLED.0) {
                return Ok(None);
            }
            return Err(com_error(error));
        }
        let item = dialog.GetResult().map_err(com_error)?;
        let path = TaskString(item.GetDisplayName(SIGDN_FILESYSPATH).map_err(com_error)?);
        if path.0.0.is_null() {
            return Err(io::Error::other("native file dialog returned no path"));
        }
        // GetDisplayName supplies an allocated NUL-terminated UTF-16 filesystem path. Copy it
        // with a long-path bound into owned OsString before releasing the COM task allocation.
        let mut end = 0;
        while end < 32768 && *path.0.0.add(end) != 0 {
            end += 1;
        }
        if end == 0 || end == 32768 {
            return Err(io::Error::other("native file path exceeds the limit"));
        }
        let selected = OsString::from_wide(std::slice::from_raw_parts(path.0.0, end));
        Ok(Some(PathBuf::from(selected)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_core::{Profile, platform_settings::MAX_DOCUMENT_BYTES};
    use std::{fs, path::Path};

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "embercord-backup-task-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            // Fixtures create only direct child files, never user-selected or private paths.
            for entry in fs::read_dir(&self.0).unwrap() {
                fs::remove_file(entry.unwrap().path()).unwrap();
            }
            fs::remove_dir(&self.0).unwrap();
        }
    }

    fn export_request(profile_path: &Path, bytes: &[u8]) -> Request {
        Request::Export {
            profile_path: profile_path.to_owned(),
            scope: ExportScope::PrivateSettings,
            bytes: bytes.to_vec(),
            filename: "synthetic-settings.json",
        }
    }

    #[test]
    fn export_cancel_destination_failure_write_failure_and_retry_keep_existing_files() {
        let fixture = Fixture::new();
        let profile_path = fixture.path("profile.json");
        let backup_path = fixture.path("backup.json");
        let mut profile = Profile::default();
        profile.extra.insert(
            "syntheticUnknown".into(),
            serde_json::json!({"keep": [false, null, 0, ""]}),
        );
        let bytes = profile.to_private_bytes().unwrap();
        fs::write(&profile_path, &bytes).unwrap();
        let old_backup = br#"{"syntheticOldBackup":true}"#;
        fs::write(&backup_path, old_backup).unwrap();

        let cancelled = run_with_picker(export_request(&profile_path, &bytes), |save, name, _| {
            assert!(save);
            assert_eq!(name, "synthetic-settings.json");
            Ok(None)
        });
        assert!(matches!(cancelled, Completion::Cancelled));
        let picker_failure = run_with_picker(export_request(&profile_path, &bytes), |_, _, _| {
            Err(io::Error::other(
                "synthetic private path must not enter the UI",
            ))
        });
        assert!(matches!(
            picker_failure,
            Completion::Failed(Failure::Picker)
        ));
        assert_eq!(fs::read(&backup_path).unwrap(), old_backup);

        let unsafe_destination =
            run_with_picker(export_request(&profile_path, &bytes), |_, _, _| {
                Ok(Some(profile_path.clone()))
            });
        assert!(matches!(
            unsafe_destination,
            Completion::Failed(Failure::ExportDestination)
        ));
        let failed_write = run_with_picker(export_request(&profile_path, &bytes), |_, _, _| {
            Ok(Some(fixture.path("missing-parent").join("backup.json")))
        });
        assert!(matches!(
            failed_write,
            Completion::Failed(Failure::ExportWrite)
        ));
        assert_eq!(fs::read(&profile_path).unwrap(), bytes);
        assert_eq!(fs::read(&backup_path).unwrap(), old_backup);

        let exported = run_with_picker(export_request(&profile_path, &bytes), |_, _, _| {
            Ok(Some(backup_path.clone()))
        });
        assert!(matches!(
            exported,
            Completion::Exported(ExportScope::PrivateSettings)
        ));
        assert_eq!(fs::read(&profile_path).unwrap(), bytes);
        assert_eq!(fs::read(&backup_path).unwrap(), bytes);
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 2);
    }

    #[test]
    fn import_read_failures_are_distinct_and_success_retains_the_original_revision() {
        let fixture = Fixture::new();
        let profile_path = fixture.path("profile.json");
        let selected = fixture.path("selected.json");
        let profile = Profile::default();
        let original = profile.to_private_bytes().unwrap();
        fs::write(&profile_path, &original).unwrap();
        let request = || Request::Import {
            profile_path: profile_path.clone(),
            revision: backups::capture_import_revision(&profile, &profile_path).unwrap(),
        };

        let unreadable = run_with_picker(request(), |save, name, _| {
            assert!(!save && name.is_empty());
            Ok(Some(selected.clone()))
        });
        assert!(matches!(unreadable, Completion::Failed(Failure::Read)));
        fs::write(&selected, vec![b' '; MAX_DOCUMENT_BYTES + 1]).unwrap();
        let oversized = run_with_picker(request(), |_, _, _| Ok(Some(selected.clone())));
        assert!(matches!(
            oversized,
            Completion::Failed(Failure::InvalidImport)
        ));
        assert_eq!(fs::read(&profile_path).unwrap(), original);

        let incoming = br#"{"plugins":{"synthetic":{"enabled":false,"keep":null}}}"#;
        fs::write(&selected, incoming).unwrap();
        let completion = run_with_picker(request(), |_, _, _| Ok(Some(selected.clone())));
        let Completion::Import {
            profile_path: returned_path,
            revision,
            bytes,
        } = completion
        else {
            panic!("a bounded selected file must return the owned import input");
        };
        assert_eq!(returned_path, profile_path);
        assert_eq!(bytes, incoming);
        // Selection and reading must not commit or refresh the pre-dialog revision: a later
        // UI edit still makes this result stale when the real renderer attempts its commit.
        let mut later_profile = profile.clone();
        later_profile
            .extra
            .insert("syntheticLaterEdit".into(), serde_json::json!(false));
        let error =
            backups::commit_import_if_unchanged(&later_profile, &bytes, &returned_path, &revision)
                .err()
                .expect("the original import revision must reject a later UI edit");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(fs::read(&profile_path).unwrap(), original);
    }
}
