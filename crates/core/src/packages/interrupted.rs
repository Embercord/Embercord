//! Process-exit fixtures for the real package writer. No plugin code is loaded.
use super::{
    discover, import, prepare_import, read_bounded, read_manifest, remove_package,
    tests::{cleanup, fixture, package, recovery_folder},
};
use crate::{OptionSchema, Preference, Profile};
use std::{
    cell::Cell,
    fs,
    path::{Path, PathBuf},
    process::{self, Command},
    time::Duration,
};

const ID: &str = "example-native";
const ROOT_ENV: &str = "EMBERCORD_PACKAGE_INTERRUPT_ROOT";
const BOUNDARY_ENV: &str = "EMBERCORD_PACKAGE_INTERRUPT_BOUNDARY";
const MARKER: &str = ".interrupted-import-case";
const TIMEOUT_EXIT: i32 = 74;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Boundary {
    Archived = 71,
    Disabled = 72,
    Published = 73,
}

impl Boundary {
    const ALL: [Self; 3] = [Self::Archived, Self::Disabled, Self::Published];

    fn name(self) -> &'static str {
        match self {
            Self::Archived => "archived",
            Self::Disabled => "disabled",
            Self::Published => "published",
        }
    }
}

thread_local! {
    static EXIT_AT: Cell<Option<Boundary>> = const { Cell::new(None) };
}

/// Only the positively identified test child can arm the boundary for its own writer.
pub(super) fn at(checkpoint: &str) {
    EXIT_AT.with(|armed| {
        if let Some(selected) = armed.get()
            && selected.name() == checkpoint
        {
            process::exit(selected as i32);
        }
    });
}

#[test]
#[ignore = "run only as an exactly filtered package interruption child"]
fn plugin_import_interruption_child() {
    let Some(root) = std::env::var_os(ROOT_ENV).map(PathBuf::from) else {
        return;
    };
    let requested = std::env::var(BOUNDARY_ENV).unwrap();
    let boundary = Boundary::ALL
        .into_iter()
        .find(|boundary| boundary.name() == requested)
        .unwrap();
    assert_eq!(root.parent(), Some(std::env::temp_dir().as_path()));
    let nonce = root
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix("embercord-package-"))
        .unwrap();
    let (parent, timestamp) = nonce.split_once('-').unwrap();
    assert_eq!(parent.parse::<u32>().unwrap().to_string(), parent);
    assert_eq!(timestamp.parse::<u128>().unwrap().to_string(), timestamp);

    // Time out only this child if the transaction fails to reach a checkpoint.
    // The parent never needs to signal, terminate or otherwise control a process.
    let _watchdog = std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(20));
        process::exit(TIMEOUT_EXIT);
    });
    let marker = read_bounded(&root.join(MARKER), 16).unwrap();
    assert_eq!(marker, boundary.name().as_bytes());
    let plan = prepare_import(&root.join("source"), &root.join("Embercord")).unwrap();
    let (old, new) = plan.replacement().unwrap();
    assert_eq!(old.version, "1");
    assert_eq!(new.version, "2");
    EXIT_AT.set(Some(boundary));
    let result = plan.commit();
    EXIT_AT.set(None);
    panic!("the child missed the {boundary:?} checkpoint: {result:?}");
}

fn assert_package(path: &Path, manifest: &[u8], dll: &[u8]) {
    assert_eq!(
        read_bounded(&path.join("plugin.json"), manifest.len() as u64).unwrap(),
        manifest,
    );
    assert_eq!(
        read_bounded(&path.join("plugin.dll"), dll.len() as u64).unwrap(),
        dll,
    );
}

#[test]
fn plugin_import_interruption_recovers_after_each_replacement_boundary() {
    for boundary in Boundary::ALL {
        let (source, data) = fixture();
        let root = source.parent().unwrap();
        crate::install::safe_path(root).unwrap();
        fs::create_dir(root).unwrap();
        fs::write(root.join(MARKER), boundary.name()).unwrap();

        package(&source);
        let mut candidate = read_manifest(&source).unwrap();
        candidate.options.push(OptionSchema {
            key: "size".into(),
            kind: "string".into(),
            ..Default::default()
        });
        let old_manifest = serde_json::to_vec(&candidate).unwrap();
        let old_dll = fs::read(source.join("plugin.dll")).unwrap();
        fs::write(source.join("plugin.json"), &old_manifest).unwrap();
        let installed = import(&source, &data).unwrap();
        let profile_path = data.join("profile.json");
        let mut profile = Profile::load_existing(&profile_path).unwrap();
        let preference = profile.plugins.get_mut(ID).unwrap();
        preference.requested_enabled = true;
        preference.settings.insert("size".into(), "older".into());
        preference.extra.insert("extension".into(), true.into());
        let saved = preference.clone();
        let unrelated = profile.preference_or_insert("unrelated", true).clone();
        profile.save(&profile_path).unwrap();
        let original_profile = fs::read(&profile_path).unwrap();

        candidate.version = "2".into();
        candidate.options[0].kind = "number".into();
        candidate.defaults.insert("size".into(), 7.into());
        let mut new_dll = old_dll.clone();
        new_dll.push(1);
        candidate.sha256 = crate::install::sha256(&new_dll);
        let new_manifest = serde_json::to_vec(&candidate).unwrap();
        fs::write(source.join("plugin.dll"), &new_dll).unwrap();
        fs::write(source.join("plugin.json"), &new_manifest).unwrap();

        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "packages::interrupted::plugin_import_interruption_child",
                "--ignored",
            ])
            .env(ROOT_ENV, root)
            .env(BOUNDARY_ENV, boundary.name())
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(boundary as i32),
            "child missed {boundary:?}; status {}, stdout {}, stderr {}",
            child.status,
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        crate::backups::with_profile_write_lock(&profile_path, || Ok(())).unwrap();

        let original_archive = recovery_folder(&data);
        crate::install::safe_path(&original_archive).unwrap();
        let archive_root = original_archive.parent().unwrap();
        let archived_package = original_archive.join("package");
        let old_preference = serde_json::to_vec(&saved).unwrap();
        assert_package(&archived_package, &old_manifest, &old_dll);
        assert_eq!(
            fs::read(original_archive.join("preference.json")).unwrap(),
            old_preference,
        );
        let serial = original_archive.file_name().unwrap().to_str().unwrap();
        let abandoned = data.join("plugins").join(format!(".import-{serial}"));
        let visible = discover(&data).unwrap();
        if boundary == Boundary::Published {
            assert_eq!(visible.len(), 1);
            assert_eq!(visible[0].version, "2");
            assert_package(&installed, &new_manifest, &new_dll);
            assert!(!abandoned.exists());
        } else {
            assert!(!installed.exists());
            assert_package(&abandoned, &new_manifest, &new_dll);
            assert!(visible.is_empty());
        }

        let interrupted = Profile::load_existing(&profile_path).unwrap();
        assert_eq!(interrupted.plugins["unrelated"], unrelated);
        let current = &interrupted.plugins[ID];
        if boundary == Boundary::Archived {
            assert_eq!(fs::read(&profile_path).unwrap(), original_profile);
            assert_eq!(current, &saved);
        } else {
            assert!(!current.requested_enabled);
            assert_eq!(current.settings["size"], 7);
        }

        let plan = prepare_import(&archived_package, &data).unwrap();
        assert_eq!(
            plan.replacement().is_some(),
            boundary == Boundary::Published
        );
        assert_eq!(
            plan.use_saved_settings().unwrap().commit().unwrap(),
            installed
        );
        assert_package(&installed, &old_manifest, &old_dll);
        let restored = Profile::load_existing(&profile_path).unwrap();
        let expected = Preference {
            requested_enabled: false,
            ..saved
        };
        assert_eq!(restored.plugins[ID], expected);
        assert_eq!(restored.plugins["unrelated"], unrelated);
        assert_eq!(discover(&data).unwrap().len(), 1);

        // A recovery keeps the selected archive and separately saves the values it replaced.
        assert_package(&archived_package, &old_manifest, &old_dll);
        assert_eq!(
            fs::read(original_archive.join("preference.json")).unwrap(),
            old_preference,
        );
        let entries = fs::read_dir(archive_root)
            .unwrap()
            .take(3)
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(entries.len(), 2);
        let replaced = entries
            .iter()
            .find(|path| path.as_path() != original_archive.as_path())
            .unwrap();
        crate::install::safe_path(replaced).unwrap();
        assert_eq!(
            fs::read(replaced.join("preference.json")).unwrap(),
            serde_json::to_vec(current).unwrap(),
        );
        if boundary == Boundary::Published {
            assert_package(&replaced.join("package"), &new_manifest, &new_dll);
            remove_package(&replaced.join("package")).unwrap();
        } else {
            assert!(!replaced.join("package").exists());
            remove_package(&abandoned).unwrap();
        }

        remove_package(&archived_package).unwrap();
        for archive in [&original_archive, replaced] {
            fs::remove_file(archive.join("preference.json")).unwrap();
            fs::remove_dir(archive).unwrap();
        }
        fs::remove_dir(archive_root).unwrap();
        fs::remove_dir(archive_root.parent().unwrap()).unwrap();
        fs::remove_file(root.join(MARKER)).unwrap();
        cleanup(&source, &data);
    }
}
