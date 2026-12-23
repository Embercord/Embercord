//! Development-only producer filtering, using the existing native rejection and destruction.
//! Queued/replayed, alternate, immediate/in-flight, metrics and crash coverage remain open.
use crate::{
    config,
    privacy_science_locators::{self, EventFields, ScienceProducer},
    privacy_science_properties::{self as properties, BadgeFacts, Layout},
    reference_scan::ReferenceScan,
};
use embercord_features::no_track::{Options, delivery::Submission};
use phoenix_hook::{image::Image, x86};
use serde::{Deserialize, Serialize};
use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::OnceLock,
};

type Precheck = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> u8;
/// 2.0.101989 producer: out, owner, flag, name, name length, moved map, then seven borrowed
/// or plain stack words ([RSP+30h]..[RSP+60h]) forwarded unchanged.
type Produce = unsafe extern "C" fn(
    *mut u64,
    usize,
    usize,
    *const u8,
    usize,
    *mut c_void,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
) -> *mut u64;
type MapDrop = unsafe extern "C" fn(*mut c_void);
/// Both direct analytics body owners: out, owner, two words and one stack word, all borrowed.
type SideBody = unsafe extern "C" fn(*mut u64, usize, usize, usize, usize) -> *mut u64;
/// Moves one owned 0x48-byte JSON value into the persisted pending network-stats store.
type Push = unsafe extern "C" fn(usize, *mut c_void);

struct InlineSymbols {
    original: Produce,
    map_drop: MapDrop,
    options: Options,
    layout: Layout,
    telemetry: SideBody,
    net_stats: SideBody,
    push: Push,
    value_drop: MapDrop,
}

static INLINE: OnceLock<InlineSymbols> = OnceLock::new();

struct Symbols {
    original: Precheck,
    options: Options,
    layout: Layout,
}

static SYMBOLS: OnceLock<Symbols> = OnceLock::new();

#[cfg(feature = "native-development-hooks")]
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
#[cfg(feature = "native-development-hooks")]
static NATIVE_ALLOWED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static NATIVE_REJECTED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static ALLOWED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static REJECTED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static READ_ERRORS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "native-development-hooks")]
static SIDE_REJECTED: AtomicU64 = AtomicU64::new(0);

/// Coarse process-lifetime totals; concurrent loads are deliberately not a transaction.
#[cfg(feature = "native-development-hooks")]
#[derive(Clone, Copy)]
pub(crate) struct Counters {
    pub native_allowed: u64,
    pub native_rejected: u64,
    pub allowed: u64,
    pub rejected: u64,
    pub read_errors: u64,
    pub side_rejected: u64,
}
#[cfg(feature = "native-development-hooks")]
pub(crate) fn snapshot_counters() -> Counters {
    Counters {
        native_allowed: NATIVE_ALLOWED.load(Relaxed),
        native_rejected: NATIVE_REJECTED.load(Relaxed),
        allowed: ALLOWED.load(Relaxed),
        rejected: REJECTED.load(Relaxed),
        read_errors: READ_ERRORS.load(Relaxed),
        side_rejected: SIDE_REJECTED.load(Relaxed),
    }
}

pub(crate) fn requested() -> bool {
    crate::privacy_startup::trial_gate("EMBERCORD_SCIENCE_FILTER")
        && crate::privacy_startup::analytics_choice()
}

/// Owned immutable evidence and startup policy only. Drop the ReferenceScan before attachment.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    delivery: Delivery,
    options: Options,
    layout: Layout,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Delivery {
    /// Older builds: scoped precheck inside a separate producer; batches need their own stage.
    Separate(ScienceProducer),
    /// 2.0.101989: every producer call decided before anything is built, queued or sent.
    Inline(privacy_science_locators::event_schema::InlineProducer),
}
impl Prepared {
    pub(crate) fn options(self) -> Options {
        self.options
    }
    /// Inputs for the separate batch stage. None when the producer already decides each
    /// event with its properties before any record reaches the queue or a sink.
    pub(crate) fn batch_inputs(self) -> Option<(ScienceProducer, Options, Layout)> {
        match self.delivery {
            Delivery::Separate(found) => Some((found, self.options, self.layout)),
            Delivery::Inline(_) => None,
        }
    }
    pub(crate) fn covers_batch(self) -> bool {
        matches!(self.delivery, Delivery::Inline(_))
    }
}

pub(crate) fn startup_options() -> Result<Options, String> {
    if !crate::privacy_startup::development() {
        // Normal builds never turn blocking off because a profile is unreadable or an imported
        // value is malformed: those fields fall back to full blocking. Never an error, so no
        // failed plan is cached from a transient read failure.
        return Ok(config::policy_snapshot()
            .map(|profile| options_or_blocking(&profile))
            .unwrap_or(BLOCKING));
    }
    let profile = config::policy_snapshot()
        .map_err(|_| "science filter: saved analytics policy is unavailable")?;
    saved_options(&profile)
}

/// Full blocking: no badge exception.
pub(crate) const BLOCKING: Options = Options {
    disable_analytics: true,
    allow_badge_tracking: false,
};

/// Per-field reading for normal builds and the Privacy card: a valid Boolean is honoured,
/// missing/null keeps the default, anything else falls back to the blocking value.
pub(crate) fn options_or_blocking(profile: &embercord_core::Profile) -> Options {
    let preference = profile.plugins.get("NoTrack");
    let defaults = Options::default();
    let read = |name: &str, default: bool, blocking: bool| {
        match preference.and_then(|value| value.settings.get(name)) {
            None | Some(serde_json::Value::Null) => default,
            Some(serde_json::Value::Bool(value)) => *value,
            Some(_) => blocking,
        }
    };
    Options {
        disable_analytics: read("disableAnalytics", defaults.disable_analytics, true),
        allow_badge_tracking: read("allowBadgeTracking", defaults.allow_badge_tracking, false),
    }
}

pub(crate) fn saved_options(profile: &embercord_core::Profile) -> Result<Options, String> {
    let preference = profile.plugins.get("NoTrack");
    let defaults = Options::default();
    let boolean =
        |name: &str, default: bool| match preference.and_then(|value| value.settings.get(name)) {
            None | Some(serde_json::Value::Null) => Ok(default),
            Some(serde_json::Value::Bool(value)) => Ok(*value),
            Some(_) => Err("science filter: invalid analytics policy setting".to_owned()),
        };
    Ok(Options {
        disable_analytics: boolean("disableAnalytics", defaults.disable_analytics)?,
        allow_badge_tracking: boolean("allowBadgeTracking", defaults.allow_badge_tracking)?,
    })
}

/// Identify the event format independently from the delivery mechanism. The inlined
/// producer is a different contract and cannot be called through the older ABI.
pub(crate) enum EventSource {
    Separate(ScienceProducer),
    Inline101989(privacy_science_locators::event_schema::EventSchema),
}

pub(crate) fn event_source(scan: &ReferenceScan<'_, '_>) -> Result<EventSource, String> {
    match privacy_science_locators::event_schema::phoenix_101989(scan) {
        Ok(schema) => Ok(EventSource::Inline101989(schema)),
        Err(schema_error) => privacy_science_locators::locate_scanned(scan)
            .map(EventSource::Separate)
            .map_err(|other| format!("{schema_error} | {other}")),
    }
}

impl EventSource {
    pub(crate) fn layout(&self) -> Result<Layout, String> {
        let properties = match self {
            Self::Separate(found) => found.properties,
            Self::Inline101989(schema) if schema.queue == EventFields::INLINE => schema.properties,
            Self::Inline101989(_) => return Err("science filter: queue format changed".into()),
        };
        Layout::from_evidence(properties)
            .map_err(|_| "science filter: unsupported property layout".to_owned())
    }
}

pub(crate) fn prepare_scanned(scan: &ReferenceScan<'_, '_>) -> Result<Prepared, String> {
    if !requested() {
        return Err("science filter: development opt-in is absent".into());
    }
    // Snapshot saved explicit choices once, including both source defaults. Source settings
    // require restart; the callback never obtains a profile snapshot or settings lock.
    let options = startup_options()?;
    let source = event_source(scan)?;
    let layout = source.layout()?;
    let delivery = match source {
        EventSource::Separate(found) => {
            check_call(scan, found)?;
            Delivery::Separate(found)
        }
        EventSource::Inline101989(schema) => {
            let found = privacy_science_locators::event_schema::inline_producer(scan, &schema)?;
            check_inline(scan, &found)?;
            Delivery::Inline(found)
        }
    };
    Ok(Prepared {
        delivery,
        options,
        layout,
    })
}

fn check_inline(
    image: &Image<'_>,
    found: &privacy_science_locators::event_schema::InlineProducer,
) -> Result<(), String> {
    use privacy_science_locators::event_schema::MAX_PRODUCER_SITES;
    if image.pointer_width != 8
        || found.site_count == 0
        || found.site_count > MAX_PRODUCER_SITES
        || !image.is_function(found.producer)
        || !image.is_function(found.map_drop)
        || image.function_bounds(found.native_reject) != Some((found.producer, found.producer_end))
        || found.sites[found.site_count..].iter().any(|&s| s != 0)
        || !image.is_function(found.value_drop)
    {
        return Err("science filter: 101989 producer metadata changed".into());
    }
    for side in [found.telemetry, found.net_stats, found.net_stats_push] {
        if !image.is_function(side.target)
            || image.read(side.site, 5) != Some(side.bytes.as_slice())
            || x86::call_target(image, &side.bytes, side.site).map(|(_, t)| t) != Some(side.target)
        {
            return Err("science filter: 101989 side analytics call changed".into());
        }
    }
    for (&site, bytes) in found.sites[..found.site_count]
        .iter()
        .zip(&found.site_bytes[..found.site_count])
    {
        if image.read(site, 5) != Some(bytes.as_slice())
            || x86::call_target(image, bytes, site).map(|(_, t)| t) != Some(found.producer)
        {
            return Err("science filter: 101989 producer call changed".into());
        }
    }
    Ok(())
}

fn check_call(image: &Image<'_>, found: ScienceProducer) -> Result<(), String> {
    let gate = found.gate;
    if image.pointer_width != 8
        || !image.is_function(found.precheck)
        || found.producer >= found.producer_end
        || image.function_bounds(gate.site) != Some((found.producer, found.producer_end))
        || gate
            .site
            .checked_add(5)
            .is_none_or(|end| end >= found.producer_end || end > found.decision_branch)
        || gate.properties_frame <= 0
        || gate.prefix[..3] != [0x4c, 0x8b, 0x8d]
        || gate.prefix[3..] != gate.properties_frame.to_le_bytes()
        || !image.is_code(gate.r9_definition)
        || image.read(found.decision_branch, 2) != Some(found.expected_branch.as_slice())
    {
        return Err("science filter: producer call/frame metadata changed".into());
    }
    let current = image
        .read(gate.site, gate.expected.len())
        .ok_or("science filter: producer precheck call is unmapped")?;
    if current != gate.expected
        || x86::call_target(image, current, gate.site).map(|(_, target)| target)
            != Some(found.precheck)
    {
        return Err("science filter: producer precheck call changed".into());
    }
    Ok(())
}

/// Attach only during the existing suspended, pre-host-entry startup phase.
///
/// # Safety
/// `image` must describe the same live mapped module used for preparation and remain mapped.
/// Every reference scan must have been dropped. All executors, readers and other writers of
/// the patched code/pages must be excluded until this operation and any recovery complete.
/// The original host entry must not have run. This is not a runtime toggle or queue-drain gate.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) unsafe fn attach_prepared(
    image: &Image<'static>,
    prepared: Prepared,
) -> Result<(), String> {
    if !requested() {
        return Err("science filter: development opt-in is absent".into());
    }
    let Prepared {
        delivery,
        options,
        layout,
    } = prepared;
    let found = match delivery {
        Delivery::Separate(found) => found,
        Delivery::Inline(found) => {
            // SAFETY: forwarded from this function's own contract.
            return unsafe { attach_inline(image, found, options, layout) };
        }
    };
    check_call(image, found)?;
    if SYMBOLS.get().is_some() {
        return Err("science filter: already prepared for attachment".into());
    }
    // SAFETY: immutable discovery validated the original precheck's complete AL-return ABI.
    let original = unsafe { std::mem::transmute::<usize, Precheck>(found.precheck) };
    SYMBOLS
        .set(Symbols {
            original,
            options,
            layout,
        })
        .map_err(|_| "science filter: already prepared for attachment")?;
    // Reject an on-disk image whose preferred VAs are not its actual backing memory. Recheck the
    // exact live bytes/target immediately before the shared writer, after storing callback state.
    check_call(image, found)?;
    let current = image
        .read(found.gate.site, found.gate.expected.len())
        .ok_or("science filter: mapped precheck call is unavailable")?;
    if current.as_ptr() as usize != found.gate.site {
        return Err("science filter: precheck call is not mapped live code".into());
    }
    // SAFETY: caller excludes execution during patching. The validated leaf prefix supplies
    // unused R9 from the producer's established properties frame slot. A normal callback returns
    // to the original test/branch; native ownership, output sentinel and destruction are unchanged.
    let original_target = unsafe {
        image.hook_call(
            found.gate.site,
            &found.gate.prefix,
            scoped_precheck as *const () as usize,
        )
    }
    .map_err(|_| "science filter: scoped call attachment failed")?;
    if original_target != found.precheck {
        return Err("science filter: attached precheck target changed".into());
    }
    Ok(())
}

/// # Safety
/// Same contract as `attach_prepared`.
#[cfg(all(windows, target_arch = "x86_64"))]
unsafe fn attach_inline(
    image: &Image<'static>,
    found: privacy_science_locators::event_schema::InlineProducer,
    options: Options,
    layout: Layout,
) -> Result<(), String> {
    check_inline(image, &found)?;
    if SYMBOLS.get().is_some() || INLINE.get().is_some() {
        return Err("science filter: already prepared for attachment".into());
    }
    let sides = [found.telemetry, found.net_stats, found.net_stats_push];
    for site in found.sites[..found.site_count]
        .iter()
        .copied()
        .chain(sides.iter().map(|s| s.site))
    {
        if image
            .read(site, 5)
            .is_none_or(|b| b.as_ptr() as usize != site)
        {
            return Err("science filter: producer call is not mapped live code".into());
        }
    }
    // SAFETY: discovery proved the complete producer frame, its native reject path and the
    // destructor it applies to the moved map.
    let symbols = unsafe {
        InlineSymbols {
            original: std::mem::transmute::<usize, Produce>(found.producer),
            map_drop: std::mem::transmute::<usize, MapDrop>(found.map_drop),
            options,
            layout,
            telemetry: std::mem::transmute::<usize, SideBody>(found.telemetry.target),
            net_stats: std::mem::transmute::<usize, SideBody>(found.net_stats.target),
            push: std::mem::transmute::<usize, Push>(found.net_stats_push.target),
            value_drop: std::mem::transmute::<usize, MapDrop>(found.value_drop),
        }
    };
    INLINE
        .set(symbols)
        .map_err(|_| "science filter: already prepared for attachment")?;
    check_inline(image, &found)?;
    for &site in &found.sites[..found.site_count] {
        // SAFETY: caller excludes execution during patching; the callback has the producer's
        // exact ABI and either forwards every argument once or takes its native reject path.
        let previous = unsafe { image.hook_call(site, &[], scoped_produce as *const () as usize) }
            .map_err(|_| "science filter: scoped producer attachment failed")?;
        if previous != found.producer {
            return Err("science filter: attached producer target changed".into());
        }
    }
    for (side, detour) in [
        (found.telemetry, scoped_telemetry as *const () as usize),
        (found.net_stats, scoped_net_stats as *const () as usize),
        (found.net_stats_push, scoped_push as *const () as usize),
    ] {
        // SAFETY: as above; each callback either forwards once or takes the native empty path.
        let previous = unsafe { image.hook_call(side.site, &[], detour) }
            .map_err(|_| "science filter: scoped side analytics attachment failed")?;
        if previous != side.target {
            return Err("science filter: attached side analytics target changed".into());
        }
    }
    Ok(())
}

/// Not badge events: blocked whenever analytics blocking is on. The native empty exit writes
/// only the absent output word; every argument is borrowed.
#[cfg(windows)]
unsafe extern "C" fn scoped_telemetry(out: *mut u64, a: usize, b: usize, c: usize, d: usize) -> *mut u64 {
    let Some(s) = INLINE.get() else { std::process::abort() };
    if !s.options.disable_analytics {
        return unsafe { (s.telemetry)(out, a, b, c, d) };
    }
    side_reject(out)
}
#[cfg(windows)]
unsafe extern "C" fn scoped_net_stats(out: *mut u64, a: usize, b: usize, c: usize, d: usize) -> *mut u64 {
    let Some(s) = INLINE.get() else { std::process::abort() };
    if !s.options.disable_analytics {
        return unsafe { (s.net_stats)(out, a, b, c, d) };
    }
    side_reject(out)
}
#[cfg(windows)]
fn side_reject(out: *mut u64) -> *mut u64 {
    if out.is_null() {
        std::process::abort()
    }
    #[cfg(feature = "native-development-hooks")]
    SIDE_REJECTED.fetch_add(1, Relaxed);
    // SAFETY: the caller's own output slot; the native empty path writes exactly this word.
    unsafe { out.write_unaligned(u64::MAX) };
    out
}
/// The push takes ownership of the moved value. Refusing drops it exactly once with the
/// destructor its caller would otherwise use, so the persisted store never grows.
#[cfg(windows)]
unsafe extern "C" fn scoped_push(store: usize, value: *mut c_void) {
    let Some(s) = INLINE.get() else { std::process::abort() };
    if !s.options.disable_analytics {
        return unsafe { (s.push)(store, value) };
    }
    if value.is_null() {
        std::process::abort()
    }
    #[cfg(feature = "native-development-hooks")]
    SIDE_REJECTED.fetch_add(1, Relaxed);
    unsafe { (s.value_drop)(value) };
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn scoped_produce(
    out: *mut u64,
    owner: usize,
    flag: usize,
    name: *const u8,
    name_length: usize,
    map: *mut c_void,
    a6: usize,
    a7: usize,
    a8: usize,
    a9: usize,
    a10: usize,
    a11: usize,
    a12: usize,
) -> *mut u64 {
    // Attachment publishes these before any call is redirected.
    let Some(symbols) = INLINE.get() else {
        std::process::abort()
    };
    let decision = catch_unwind(AssertUnwindSafe(|| {
        allows_event(
            symbols.options,
            symbols.layout,
            name,
            name_length,
            map.cast_const().cast(),
        )
    }));
    if matches!(decision, Ok(Ok(true))) {
        #[cfg(feature = "native-development-hooks")]
        ALLOWED.fetch_add(1, Relaxed);
        // SAFETY: the original producer, called exactly once with every original argument.
        return unsafe {
            (symbols.original)(
                out,
                owner,
                flag,
                name,
                name_length,
                map,
                a6,
                a7,
                a8,
                a9,
                a10,
                a11,
                a12,
            )
        };
    }
    #[cfg(feature = "native-development-hooks")]
    {
        REJECTED.fetch_add(1, Relaxed);
        if matches!(decision, Ok(Err(_))) {
            READ_ERRORS.fetch_add(1, Relaxed);
        }
    }
    if out.is_null() || map.is_null() {
        std::process::abort()
    }
    // SAFETY: the producer's own reject: absent output word, the moved map dropped exactly once
    // by its native destructor, every borrowed argument untouched. Callers test only out[0].
    unsafe {
        out.write_unaligned(u64::MAX);
        (symbols.map_drop)(map);
    }
    out
}

#[cfg(windows)]
pub(crate) fn allows_event(
    options: Options,
    layout: Layout,
    name: *const u8,
    name_length: usize,
    properties: *const u8,
) -> Result<bool, properties::ReadError> {
    if !options.disable_analytics {
        return Ok(true);
    }
    if !options.allow_badge_tracking {
        return Ok(false);
    }
    Ok(options.permits(analytics_view(layout, name, name_length, properties)?))
}

/// A decoded view contains only canonical, static policy values. No payload, source
/// pointer, lifetime or authorization is retained between delivery attempts.
#[cfg(windows)]
pub(crate) fn analytics_view(
    layout: Layout,
    name: *const u8,
    name_length: usize,
    properties: *const u8,
) -> Result<Submission<'static>, properties::ReadError> {
    let mut memory = properties::CurrentProcess;
    let event = properties::read_event_type(&mut memory, name as usize, name_length)?;
    let facts = if event.needs_properties() {
        properties::read_badge_fields(&mut memory, properties as usize, layout)?
    } else {
        BadgeFacts::default()
    };
    Ok(Submission::Analytics {
        name: event.policy_name(),
        properties: facts.policy(),
    })
}

#[cfg(windows)]
unsafe extern "C" fn scoped_precheck(
    owner: *mut c_void,
    name: *const u8,
    name_length: usize,
    properties: *const u8,
) -> u8 {
    // Attachment publishes the immutable original/policy before redirecting this call. No
    // callback is reachable without it; fail closed if that invariant is unexpectedly violated.
    let Some(symbols) = SYMBOLS.get() else {
        return 1;
    };
    // SAFETY: preserve the original precheck exactly once with its three original arguments.
    // This native call is deliberately outside catch_unwind. Nonzero AL already means reject.
    let native = unsafe { (symbols.original)(owner, name, name_length) };
    if native != 0 {
        #[cfg(feature = "native-development-hooks")]
        NATIVE_REJECTED.fetch_add(1, Relaxed);
        return native;
    }
    #[cfg(feature = "native-development-hooks")]
    NATIVE_ALLOWED.fetch_add(1, Relaxed);
    // Only our borrowed reads and shared pure predicate are caught. Error/panic becomes native
    // rejection 1 after the original returned zero; none of them is treated as missing properties.
    match catch_unwind(AssertUnwindSafe(|| {
        allows_event(
            symbols.options,
            symbols.layout,
            name,
            name_length,
            properties,
        )
    })) {
        Ok(Ok(true)) => {
            #[cfg(feature = "native-development-hooks")]
            ALLOWED.fetch_add(1, Relaxed);
            0
        }
        result => {
            #[cfg(feature = "native-development-hooks")]
            {
                REJECTED.fetch_add(1, Relaxed);
                if matches!(result, Ok(Err(_))) {
                    READ_ERRORS.fetch_add(1, Relaxed);
                }
            }
            #[cfg(not(feature = "native-development-hooks"))]
            let _ = result;
            1
        }
    }
}

#[cfg(test)]
mod saved_policy_tests {
    use super::*;
    use embercord_core::Profile;

    #[test]
    fn fresh_and_null_values_follow_the_settings_defaults_without_a_write() {
        let mut profile = Profile::default();
        assert_eq!(saved_options(&profile).unwrap(), Options::default());
        let pref = profile.preference_or_insert("NoTrack", true);
        for key in ["disableAnalytics", "allowBadgeTracking"] {
            pref.settings.insert(key.into(), serde_json::Value::Null);
        }
        let before = profile.clone();
        assert_eq!(saved_options(&profile).unwrap(), Options::default());
        assert_eq!(profile, before);
    }

    #[test]
    fn saved_explicit_choices_survive_and_malformed_values_are_rejected() {
        for disable_analytics in [false, true] {
            for allow_badge_tracking in [false, true] {
                let mut profile = Profile::default();
                let pref = profile.preference_or_insert("NoTrack", true);
                pref.settings
                    .insert("disableAnalytics".into(), disable_analytics.into());
                pref.settings
                    .insert("allowBadgeTracking".into(), allow_badge_tracking.into());
                assert_eq!(
                    saved_options(&profile).unwrap(),
                    Options {
                        disable_analytics,
                        allow_badge_tracking
                    }
                );
                for key in ["disableAnalytics", "allowBadgeTracking"] {
                    let mut bad = profile.clone();
                    bad.preference_or_insert("NoTrack", true)
                        .settings
                        .insert(key.into(), "false".into());
                    assert!(saved_options(&bad).is_err());
                }
            }
        }
    }
}
