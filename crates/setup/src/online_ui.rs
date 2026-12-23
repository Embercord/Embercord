//! Transient native Setup task owner. No runtime polling helper or detached worker.
use crate::online::InstallOutcome;
use std::{
    mem::size_of,
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, WPARAM},
    UI::{
        Controls::{
            TASKDIALOG_BUTTON, TASKDIALOGCONFIG, TDCBF_CANCEL_BUTTON, TDE_CONTENT,
            TDF_ALLOW_DIALOG_CANCELLATION, TDF_CALLBACK_TIMER, TDF_SHOW_MARQUEE_PROGRESS_BAR,
            TDM_CLICK_BUTTON, TDM_ENABLE_BUTTON, TDM_SET_ELEMENT_TEXT,
            TDM_SET_MARQUEE_PROGRESS_BAR, TDM_SET_PROGRESS_BAR_MARQUEE, TDN_BUTTON_CLICKED,
            TDN_CREATED, TDN_DESTROYED, TDN_TIMER, TaskDialogIndirect,
        },
        WindowsAndMessaging::{
            IDCANCEL, IDRETRY, MB_ICONWARNING, MB_RETRYCANCEL, MessageBoxW, SendMessageW,
        },
    },
};

pub enum TaskOutcome {
    OnlineInstall(InstallOutcome),
    RuntimeRepair(embercord_core::release_store::RepairOutcome),
}

#[derive(Clone, Copy)]
pub enum TaskKind {
    OnlineInstall,
    RuntimeRepair,
    #[cfg(test)]
    NoIoPreview,
}

impl TaskKind {
    pub(crate) fn text(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::OnlineInstall => (
                "Embercord Experimental",
                "Preparing the signed Experimental release",
                "Setup is checking the selected Phoenix executable, verifying the publisher’s signature and downloading the release for the next normal launch. Cancelling waits for Setup to reach a safe stopping point.",
            ),
            Self::RuntimeRepair => (
                "Embercord repair",
                "Repairing client files",
                "Verifying and restoring client files for the installed version. This keeps your current version. Phoenix must be closed. Cancel waits for the current operation to stop safely.",
            ),
            #[cfg(test)]
            Self::NoIoPreview => (
                "Embercord no-I/O preview",
                "Running a bounded fake worker",
                "Running a bounded no-I/O worker. No installation, settings, shortcuts, registry, plugin or network operations are performed.",
            ),
        }
    }
}

pub(crate) type ResultType = Result<TaskOutcome, String>;
pub(crate) type Work = Box<dyn FnOnce(Arc<AtomicBool>) -> ResultType + Send>;
const FINISHED: i32 = 100;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

struct State {
    work: Option<Work>,
    worker: Option<JoinHandle<ResultType>>,
    cancelled: Arc<AtomicBool>,
    done: Arc<AtomicBool>,
    start_error: Option<String>,
    result: Option<ResultType>,
}

/// The worker starts only after a live dialog exists. Its HWND never leaves the UI thread.
/// The transient native dialog timer reads only an atomic completion flag (~200 ms cadence).
/// Cancellation keeps the dialog alive until completion; all exit paths cancel and join the owner.
pub fn prepare(kind: TaskKind, work: Work) -> ResultType {
    let mut state = State {
        work: Some(work),
        worker: None,
        start_error: None,
        result: None,
        cancelled: Arc::new(AtomicBool::new(false)),
        done: Arc::new(AtomicBool::new(false)),
    };
    let (title, instruction, content) = kind.text();
    let title = wide(title);
    let instruction = wide(instruction);
    let content = wide(content);
    let finish = wide("Finish");
    let button = TASKDIALOG_BUTTON {
        nButtonID: FINISHED,
        pszButtonText: finish.as_ptr(),
    };
    let config = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION | TDF_SHOW_MARQUEE_PROGRESS_BAR | TDF_CALLBACK_TIMER,
        dwCommonButtons: TDCBF_CANCEL_BUTTON,
        pszWindowTitle: title.as_ptr(),
        pszMainInstruction: instruction.as_ptr(),
        pszContent: content.as_ptr(),
        cButtons: 1,
        pButtons: &button,
        nDefaultButton: IDCANCEL,
        pfCallback: Some(callback),
        lpCallbackData: (&raw mut state) as isize,
        ..Default::default()
    };
    let hr =
        unsafe { TaskDialogIndirect(&config, ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) };
    state.cancelled.store(true, Ordering::Relaxed);
    // Even unexpected dialog failure cannot leave a network or file writer outliving Setup.
    unsafe {
        join_worker(&raw mut state);
    }
    let result = state.result.take().unwrap_or_else(|| {
        Err(state
            .start_error
            .unwrap_or_else(|| "The Setup task did not start.".into()))
    });
    if hr < 0 {
        return Err(format!("Could not display native Setup (HRESULT {hr:#x}). The task was cancelled and joined. {}", result.err().unwrap_or_else(|| "The operation may have completed; keep the installation state and check with the matching installer.".into())));
    }
    result
}

unsafe extern "system" fn callback(
    hwnd: HWND,
    notification: u32,
    wparam: WPARAM,
    _: LPARAM,
    data: isize,
) -> i32 {
    // Do not hold a Rust reference to State across a native call: SendMessage may reenter.
    let state = data as *mut State;
    match notification as i32 {
        TDN_CREATED => {
            unsafe {
                SendMessageW(hwnd, TDM_ENABLE_BUTTON as u32, FINISHED as usize, 0);
                SendMessageW(hwnd, TDM_SET_MARQUEE_PROGRESS_BAR as u32, 1, 0);
                SendMessageW(hwnd, TDM_SET_PROGRESS_BAR_MARQUEE as u32, 1, 50);
            }
            let (work, cancelled, done) = unsafe {
                let state = &mut *state;
                (
                    state.work.take(),
                    state.cancelled.clone(),
                    state.done.clone(),
                )
            };
            let Some(work) = work else {
                return 0;
            };
            // The worker receives no HWND and cannot message a stale or reused window.
            match std::thread::Builder::new().name("Embercord Setup task".into()).spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(cancelled)))
                    .unwrap_or_else(|_| Err("Setup task failed. Keep the installation state and use its matching installer for recovery.".into()));
                done.store(true, Ordering::Release);
                result
            }) {
                Ok(worker) => unsafe { (*state).worker = Some(worker); },
                Err(error) => {
                    unsafe {
                        (*state).start_error = Some(format!("Could not start the Setup task: {error}."));
                        (*state).done.store(true, Ordering::Release);
                    }
                }
            }
        }
        TDN_BUTTON_CLICKED if wparam == FINISHED as usize => {
            if !unsafe { (*state).done.load(Ordering::Acquire) } {
                return 1;
            }
        }
        TDN_BUTTON_CLICKED => {
            let done = unsafe {
                (*state).cancelled.store(true, Ordering::Relaxed);
                (*state).done.load(Ordering::Acquire)
            };
            if !done {
                let cancelling =
                    wide("Cancelling safely. Waiting for the current operation to finish safely.");
                unsafe {
                    SendMessageW(hwnd, TDM_ENABLE_BUTTON as u32, IDCANCEL as usize, 0);
                    SendMessageW(
                        hwnd,
                        TDM_SET_ELEMENT_TEXT as u32,
                        TDE_CONTENT as usize,
                        cancelling.as_ptr() as isize,
                    );
                }
                return 1; // S_FALSE prevents Cancel / window-close from detaching the task.
            }
        }
        TDN_TIMER => {
            let done = unsafe { (*state).done.load(Ordering::Acquire) };
            if done {
                unsafe {
                    SendMessageW(hwnd, TDM_ENABLE_BUTTON as u32, FINISHED as usize, 1);
                    SendMessageW(hwnd, TDM_CLICK_BUTTON as u32, FINISHED as usize, 0);
                }
            }
        }
        TDN_DESTROYED => unsafe {
            join_worker(state);
        },
        _ => {}
    }
    0
}

/// Destruction requests cancellation and joins without using the destroyed HWND.
/// No State reference survives the join; the worker owns no State pointer or HWND.
unsafe fn join_worker(state: *mut State) {
    let worker = unsafe {
        (*state).cancelled.store(true, Ordering::Relaxed);
        (*state).worker.take()
    };
    if let Some(worker) = worker {
        let result = worker.join().unwrap_or_else(|_| Err("Setup task failed. Keep the installation state and use its matching installer for recovery.".into()));
        unsafe {
            (*state).result = Some(result);
        }
    }
}

pub fn retry_bootstrap(text: &str) -> bool {
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            wide(text).as_ptr(),
            wide("Repair launcher and Setup only").as_ptr(),
            MB_RETRYCANCEL | MB_ICONWARNING,
        ) == IDRETRY
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    #[ignore = "requires opt-in and one manual Cancel click in the native Setup dialog"]
    fn native_cancel_joins_no_io_worker() {
        assert_eq!(
            std::env::var("EMBERCORD_SETUP_NATIVE_UI_FIXTURE").as_deref(),
            Ok("cancel"),
            "Set EMBERCORD_SETUP_NATIVE_UI_FIXTURE=cancel before this manual fixture."
        );
        let finished = Arc::new(AtomicBool::new(false));
        let worker_finished = finished.clone();
        let result = prepare(
            TaskKind::OnlineInstall,
            Box::new(move |cancelled| {
                let deadline = Instant::now() + Duration::from_secs(30);
                while !cancelled.load(Ordering::Relaxed) && Instant::now() < deadline {
                    std::thread::park_timeout(Duration::from_millis(20));
                }
                let observed_cancel = cancelled.load(Ordering::Relaxed);
                worker_finished.store(true, Ordering::Release);
                Err(if observed_cancel {
                    "native fixture cancellation joined"
                } else {
                    "native fixture timed out without cancellation"
                }
                .into())
            }),
        );
        assert_eq!(result.err().unwrap(), "native fixture cancellation joined");
        assert!(finished.load(Ordering::Acquire));
    }
}
