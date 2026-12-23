//! Offline preparation only. A new process per sample avoids reusing globals
//! or preloaded file buffers. This does not measure live service readiness.
use super::*;
use std::{process::Command, time::Instant};

#[test]
#[ignore = "requires EMBERCORD_OFFLINE_PHOENIX and an optimized test binary"]
fn startup_cache_fresh_processes() {
    let host = std::env::var("EMBERCORD_OFFLINE_PHOENIX").expect("explicit Phoenix fixture");
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root =
        std::env::temp_dir().join(format!("embercord-bench-{}-{suffix}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let test = format!(
        "{}::measure_offline_sample",
        module_path!().split_once("::").unwrap().1
    );
    for mode in ["cold", "warm", "warm", "warm", "warm", "warm"] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                &test,
                "--nocapture",
                "--test-threads=1",
            ])
            .env("APPDATA", &root)
            .env("LOCALAPPDATA", &root)
            .env_remove("EMBERCORD_OFFLINE_PHOENIX")
            .env("EC_BENCH_HOST", &host)
            .env("EC_BENCH_MODE", mode)
            .output()
            .unwrap();
        let report = String::from_utf8_lossy(&output.stderr);
        eprint!("{report}");
        assert!(
            output.status.success() && report.contains("offline sample "),
            "{test} did not complete"
        );
    }
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
#[ignore = "child of startup_cache_fresh_processes only"]
fn measure_offline_sample() {
    let Ok(path) = std::env::var("EC_BENCH_HOST") else {
        return;
    };
    let mode = std::env::var("EC_BENCH_MODE").unwrap();
    let root = std::path::PathBuf::from(std::env::var_os("APPDATA").unwrap());
    assert_eq!(root.parent(), Some(std::env::temp_dir().as_path()));
    assert!(
        root.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("embercord-bench-")
    );
    let record = root.join("offline-all.bin");
    assert!(matches!(mode.as_str(), "cold" | "warm"));
    assert_eq!(record.exists(), mode == "warm");
    let started = Instant::now();
    let bytes = std::fs::read(&path).unwrap();
    let file = phoenix_sigs::file::BinaryFile::parse(&path, &bytes).unwrap();
    let image = file.image();
    let read = started.elapsed();
    let cached = cached_ui(image);
    assert_eq!(cached.is_some(), mode == "warm", "UI cache result");
    let (section, base, layout) = cached.unwrap_or_else(|| {
        let section = desktop::settings_section(image).unwrap();
        let base = desktop::gpui(image).unwrap();
        let layout = desktop::gpui_layouts(image, &base).unwrap();
        assert!(store_ui(image, &section, &base, &layout));
        (section, base, layout)
    });
    assert!(selected(section.navigation, true).unwrap());
    let ui = started.elapsed();
    // Mirror the optional UI discovery in gpui::locate, without publishing
    // symbols, attaching anything, or making native calls.
    if let Ok(button) = crate::button_locators::compact(image, &base, &layout.button) {
        let _ = crate::button_locators::glyphs(image, &base, &layout.button, &button);
    }
    let buttons = started.elapsed();
    let _ = crate::switch_locators::state(image, &base, &layout.switch);
    let _ = crate::switch_locators::compact_control(image, &base, &layout.switch);
    let controls = started.elapsed();
    let variant = prepared_variant("offline-all");
    let plan = if mode == "cold" {
        let scan = ReferenceScan::new(image);
        let plan = prepare_native(
            &scan,
            &section,
            &base,
            &layout,
            crate::config::StartupChecks::All,
        )
        .expect("all-service preparation");
        let payload = serde_json::to_value(&plan).unwrap();
        let points = validation_points(image, &payload, image.pdata.unwrap().0);
        assert!(!points.is_empty());
        assert!(prepared_record::store(
            image, &record, &variant, &plan, &points
        ));
        plan
    } else {
        prepared_record::load::<Prepared>(image, &record, &variant)
            .expect("fresh process must revalidate the cold record")
            .value
    };
    let prepared = started.elapsed();
    desktop::release_call_index();
    let total = started.elapsed();
    let ms = |d: std::time::Duration| d.as_secs_f64() * 1e3;
    eprintln!(
        "offline sample {mode}: file={:.2} ui={:.2} buttons={:.2} switches={:.2} plan={:.2} cleanup={:.2} total={:.2} ms",
        ms(read),
        ms(ui - read),
        ms(buttons - ui),
        ms(controls - buttons),
        ms(prepared - controls),
        ms(total - prepared),
        ms(total)
    );
    // Verify fresh processes get the same data without publishing the payload.
    let snapshot = serde_json::to_vec(&(section, base, layout, plan)).unwrap();
    let digest = Sha256::digest(&snapshot);
    let expected = root.join("expected.digest");
    if mode == "cold" {
        std::fs::write(&expected, digest).unwrap();
    } else {
        assert_eq!(std::fs::read(expected).unwrap(), digest.as_slice());
    }
}
