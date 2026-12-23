//! A native ABI lifecycle/settings example, without Phoenix hooks or worker processes.
use embercord_plugin_api::privacy::{OptionalReport, PendingReport, ReportSender};
use embercord_plugin_api::{ABI_VERSION, HostV1, PluginV1};
use std::sync::{
    Mutex,
    atomic::{AtomicPtr, AtomicUsize, Ordering},
};
static HOST: AtomicPtr<HostV1> = AtomicPtr::new(std::ptr::null_mut());
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static INITIALIZATIONS: AtomicUsize = AtomicUsize::new(0);
static CHANGES: AtomicUsize = AtomicUsize::new(0);
static SHUTDOWNS: AtomicUsize = AtomicUsize::new(0);
static GREETING: Mutex<String> = Mutex::new(String::new());
fn settings() -> Result<serde_json::Value, ()> {
    let host = HOST.load(Ordering::Acquire);
    if host.is_null() {
        return Err(());
    }
    // SAFETY: Embercord pins this immutable HostV1 and its context for the process lifetime.
    let host = unsafe { &*host };
    for _ in 0..3 {
        let size = unsafe { (host.settings_json)(host.context, std::ptr::null_mut(), 0) };
        if size > 65536 {
            return Err(());
        }
        let mut bytes = vec![0; size];
        let actual = unsafe { (host.settings_json)(host.context, bytes.as_mut_ptr(), bytes.len()) };
        if actual > bytes.len() {
            continue;
        }
        bytes.truncate(actual);
        return serde_json::from_slice(&bytes).map_err(|_| ());
    }
    Err(())
}
fn apply() -> Result<(), ()> {
    let settings = settings()?;
    if settings.get("failInitialization").and_then(|v| v.as_bool()) == Some(true) {
        return Err(());
    }
    let greeting = settings
        .get("greeting")
        .and_then(|v| v.as_str())
        .unwrap_or("Hello from native Rust");
    *GREETING.lock().map_err(|_| ())? = greeting.into();
    Ok(())
}
unsafe extern "C" fn initialize(host: *const HostV1) -> i32 {
    std::panic::catch_unwind(|| {
        if host.is_null() {
            return 1;
        }
        // SAFETY: the host supplies a readable ABI prefix and a complete immutable
        // HostV1 only when its header declares a compatible size/version. Check that
        // prefix before constructing any reference to the complete host value.
        if unsafe { HostV1::from_raw(host) }.is_none() {
            return 2;
        }
        HOST.store(host.cast_mut(), Ordering::Release);
        INITIALIZATIONS.fetch_add(1, Ordering::AcqRel);
        if apply().is_err() {
            return 3;
        }
        ACTIVE.store(1, Ordering::Release);
        0
    })
    .unwrap_or(99)
}
unsafe extern "C" fn settings_changed() {
    let _ = std::panic::catch_unwind(|| {
        if apply().is_ok() {
            CHANGES.fetch_add(1, Ordering::AcqRel);
        }
    });
}
unsafe extern "C" fn shutdown() {
    let _ = std::panic::catch_unwind(|| {
        ACTIVE.store(0, Ordering::Release);
        HOST.store(std::ptr::null_mut(), Ordering::Release);
        if let Ok(mut greeting) = GREETING.lock() {
            greeting.clear();
        }
        SHUTDOWNS.fetch_add(1, Ordering::AcqRel);
    });
}
static PLUGIN: PluginV1 = PluginV1 {
    struct_size: std::mem::size_of::<PluginV1>() as u32,
    api_version: ABI_VERSION,
    initialize: Some(initialize),
    settings_changed: Some(settings_changed),
    shutdown: Some(shutdown),
};
#[unsafe(no_mangle)]
pub extern "C" fn embercord_plugin_v1() -> *const PluginV1 {
    &PLUGIN
}
/// Test diagnostics expose counts/length only, never settings content.
#[unsafe(no_mangle)]
pub extern "C" fn embercord_example_counter(counter: u32) -> usize {
    match counter {
        0 => ACTIVE.load(Ordering::Acquire),
        1 => INITIALIZATIONS.load(Ordering::Acquire),
        2 => CHANGES.load(Ordering::Acquire),
        3 => SHUTDOWNS.load(Ordering::Acquire),
        4 => GREETING.lock().map(|s| s.len()).unwrap_or(0),
        _ => 0,
    }
}

// Test-only synthetic records. There is no transport or automatic reporting in
// this plugin. The test host provides a local receiver for numeric markers.
#[unsafe(no_mangle)]
pub extern "C" fn embercord_example_reports(receiver: extern "C" fn(u32) -> u32) -> u32 {
    std::panic::catch_unwind(|| {
        use OptionalReport::*;
        use std::cell::Cell;
        struct Marker<'a>(OptionalReport, &'a Cell<u32>);
        impl PendingReport for Marker<'_> {
            fn kind(&self) -> OptionalReport {
                self.0
            }
            fn cancel(self) {
                self.1.set(self.1.get() + 1);
            }
        }
        let host = HOST.load(Ordering::Acquire);
        if host.is_null() || ACTIVE.load(Ordering::Acquire) != 1 {
            return u32::MAX;
        }
        let cancelled = Cell::new(0);
        // SAFETY: the example uses the original pinned pointer only while active.
        let mut sender = unsafe { ReportSender::new(host, 9) };
        for kind in [
            Analytics,
            GameLaunch,
            GameHeartbeat,
            OutgoingStreamJoin,
            OutgoingStreamStart,
            OutgoingStreamEnd,
            Metrics,
            Crash,
            Sentry,
        ] {
            let _ = sender.enqueue(Marker(kind, &cancelled));
        }
        let deliver = |marker: &Marker<'_>| {
            if receiver(marker.kind() as u32) == 1 {
                Ok(())
            } else {
                Err(())
            }
        };
        // One explicit retry, with the current policy.
        if sender.flush(deliver).is_err() && sender.flush(deliver).is_err() {
            return u32::MAX;
        }
        cancelled.get()
    })
    .unwrap_or(u32::MAX)
}
