//! Manual OS-picker check using synthetic temporary settings only. No Phoenix injection/APPDATA.
//! Run the example, click its window, save to the printed fixture path, then click again/import it.
#[cfg(windows)]
#[path = "../src/backup_files.rs"]
mod backup_files;
#[cfg(windows)]
#[path = "../src/backup_task.rs"]
mod backup_task;

// This settings-only fixture never constructs the private-data request. Keep its adapter
// dependency type available without loading the real workspace or touching private storage.
#[cfg(windows)]
mod draft_workspace {
    pub struct ImportGuard;
}

#[cfg(windows)]
mod refresh {
    use std::sync::atomic::{AtomicUsize, Ordering};
    pub static WINDOW: AtomicUsize = AtomicUsize::new(0);
    pub const WAKE: u32 = 0x8000 + 73;
    pub fn redraw() {
        let hwnd = WINDOW.load(Ordering::Acquire);
        if hwnd != 0 {
            // SAFETY: only an owned OS HWND is posted to; no GPUI pointer exists in this fixture.
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW(
                    hwnd as *mut _,
                    WAKE,
                    0,
                    0,
                )
            };
        }
    }
}

#[cfg(windows)]
mod fixture {
    use super::{
        backup_files::{self, Completion, Request},
        refresh,
    };
    use embercord_core::{
        Profile,
        backups::{self, ExportScope},
        import_vencord_bytes,
    };
    use std::{
        ffi::c_void,
        path::PathBuf,
        sync::{Mutex, OnceLock, atomic::Ordering},
    };
    use windows_sys::Win32::{
        Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM},
        System::LibraryLoader::GetModuleHandleW,
        UI::WindowsAndMessaging::{
            CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG,
            PostQuitMessage, SetWindowTextW, TranslateMessage, WM_DESTROY, WM_LBUTTONUP, WNDPROC,
            WS_OVERLAPPEDWINDOW, WS_VISIBLE,
        },
    };

    // The stable public Win32 WNDCLASSW layout, matching the cached generated binding. Its brush
    // is null; this avoids changing shared Cargo features just for a diagnostic owner window.
    #[repr(C)]
    struct WindowClass {
        style: u32,
        procedure: WNDPROC,
        class_extra: i32,
        window_extra: i32,
        instance: HINSTANCE,
        icon: *mut c_void,
        cursor: *mut c_void,
        brush: *mut c_void,
        menu: *const u16,
        name: *const u16,
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassW(class: *const WindowClass) -> u16;
    }

    struct State {
        expected: Profile,
        current: Profile,
        path: PathBuf,
        import_next: bool,
        done: bool,
    }
    static STATE: OnceLock<Mutex<State>> = OnceLock::new();
    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }
    fn title(hwnd: HWND, text: &str) {
        unsafe { SetWindowTextW(hwnd, wide(text).as_ptr()) };
    }

    fn click(hwnd: HWND) {
        if backup_files::is_active() {
            return;
        }
        let mut state = STATE.get().unwrap().lock().unwrap();
        if state.done {
            return;
        }
        let request = if state.import_next {
            match backups::capture_import_revision(&state.current, &state.path) {
                Ok(revision) => Request::Import {
                    profile_path: state.path.clone(),
                    revision,
                },
                Err(_) => {
                    println!("FAIL: synthetic target revision check");
                    return;
                }
            }
        } else {
            Request::Export {
                profile_path: state.path.clone(),
                scope: ExportScope::PrivateSettings,
                bytes: backups::export_bytes(&state.expected, ExportScope::PrivateSettings)
                    .unwrap(),
                filename: "synthetic-backup.json",
            }
        };
        state.done = false;
        drop(state);
        match backup_files::start(request) {
            Ok(true) => title(hwnd, "Synthetic backup fixture — file picker active"),
            Ok(false) => {}
            Err(_) => {
                println!("FAIL: could not start picker; click this fixture window again");
                title(hwnd, "Synthetic fixture — click window to retry");
            }
        }
    }

    fn completion(hwnd: HWND) {
        let Some(result) = backup_files::take_result() else {
            return;
        };
        let mut state = STATE.get().unwrap().lock().unwrap();
        match result {
            Completion::Drafts(_) => {
                println!("FAIL: unexpected draft import outcome in settings-only fixture");
            }
            Completion::Cancelled => {
                println!("CANCEL: no import applied; a second click can open the picker again");
                title(hwnd, "Synthetic fixture — cancelled; click window to retry");
            }
            Completion::Failed(_) => {
                println!("FAIL: file operation failed; no import applied (no values logged)");
                title(hwnd, "Synthetic fixture — operation failed; click to retry");
            }
            Completion::Exported(scope) => {
                if scope != ExportScope::PrivateSettings {
                    println!("FAIL: unexpected export scope");
                    return;
                }
                state.import_next = true;
                println!(
                    "EXPORT: click fixture window again and choose the same synthetic-backup.json"
                );
                title(
                    hwnd,
                    "Synthetic fixture — export done; click window to import same file",
                );
            }
            Completion::Import {
                profile_path,
                revision,
                bytes,
            } => {
                match backups::commit_import_if_unchanged(
                    &state.current,
                    &bytes,
                    &profile_path,
                    &revision,
                ) {
                    Ok(prepared) => {
                        let matches = prepared.profile == state.expected
                            && Profile::load(&profile_path)
                                .is_ok_and(|saved| saved == state.expected);
                        state.current = prepared.profile;
                        state.done = true;
                        if matches {
                            println!(
                                "PASS: synthetic private settings/CSS/unknown-field roundtrip verified"
                            );
                            title(
                                hwnd,
                                "PASS — synthetic backup roundtrip verified; close this window",
                            );
                        } else {
                            println!(
                                "FAIL: imported content differs from synthetic fixture (values omitted)"
                            );
                            title(hwnd, "FAIL — chose a different file; values omitted");
                        }
                    }
                    Err(_) => {
                        println!("FAIL: synthetic commit rejected; previous target kept");
                        title(hwnd, "Synthetic fixture — import rejected; click to retry");
                    }
                }
            }
        }
    }

    unsafe extern "system" fn procedure(
        hwnd: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let handled = std::panic::catch_unwind(|| match message {
            WM_LBUTTONUP => {
                click(hwnd);
                true
            }
            refresh::WAKE => {
                completion(hwnd);
                true
            }
            WM_DESTROY => {
                refresh::WINDOW.store(0, Ordering::Release);
                unsafe { PostQuitMessage(0) };
                true
            }
            _ => false,
        })
        .unwrap_or(false);
        if handled {
            0
        } else {
            unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
        }
    }

    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "embercord-picker-fixture-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&root)?;
        std::fs::write(
            root.join("invalid-settings.json"),
            br#"{"settings":{},"quickCss":null}"#,
        )?;
        let path = root.join("profile.json");
        let current = Profile::default();
        current.save(&path)?;
        let mut expected = Profile::default();
        import_vencord_bytes(br#"{"settings":{"autoUpdate":false,"futureGlobal":{"keep":[false,null,0]},"plugins":{"SyntheticOnly":{"enabled":false,"unknown":{"x":null}}}},"quickCss":"/* synthetic Unicode: \u2713 */\r\n","backupExtension":false}"#, &mut expected)?;
        expected.extra.insert(
            "syntheticPrivateExtension".into(),
            serde_json::json!({"keep":true}),
        );
        STATE
            .set(Mutex::new(State {
                expected,
                current,
                path,
                import_next: false,
                done: false,
            }))
            .map_err(|_| "fixture already initialized")?;
        println!("Temporary synthetic fixture folder: {}", root.display());
        println!(
            "SAVE / IMPORT THIS FILE ONLY: {}",
            root.join("synthetic-backup.json").display()
        );
        println!(
            "Click inside the fixture window to start. Do not select personal settings. Files are retained."
        );
        // SAFETY: this standalone process owns the class/window/message loop. No Phoenix/account
        // state is loaded, no APPDATA override is set, and no fixture folders are deleted.
        unsafe {
            let instance = GetModuleHandleW(std::ptr::null());
            let class = wide("Zed::Window");
            let definition = WindowClass {
                style: 0,
                procedure: Some(procedure),
                class_extra: 0,
                window_extra: 0,
                instance,
                icon: std::ptr::null_mut(),
                cursor: std::ptr::null_mut(),
                brush: std::ptr::null_mut(),
                menu: std::ptr::null(),
                name: class.as_ptr(),
            };
            if RegisterClassW(&raw const definition) == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let name = wide("Synthetic backup fixture — click inside window to export");
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                name.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                760,
                200,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            refresh::WINDOW.store(hwnd as usize, Ordering::Release);
            let mut message: MSG = std::mem::zeroed();
            loop {
                let status = GetMessageW(&raw mut message, std::ptr::null_mut(), 0, 0);
                if status < 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                if status == 0 {
                    break;
                }
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    fixture::run()
}
#[cfg(not(windows))]
fn main() {
    eprintln!("Windows-only manual picker fixture; no operation performed.");
}
