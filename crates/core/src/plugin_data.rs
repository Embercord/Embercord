//! Private plugin records, separate from settings exports and distributable packages.
//! This service owns no worker. Native adapters call it from asynchronous jobs, then publish
//! their results on the UI thread. Whole-value replacement never merges records or namespaces.

use serde::{Serialize, de::DeserializeOwned};
use std::{io, path::PathBuf};

#[derive(Clone, Debug)]
pub struct PluginData {
    root: PathBuf,
}

impl PluginData {
    /// Require the same marked disposable owner that requested this task.
    /// A missing opt-in or a changed tag must never select the personal store.
    #[cfg(all(windows, feature = "official-ui-fixture"))]
    pub fn open_fixture(tag: &str) -> io::Result<Self> {
        let directory = crate::data_directory()?;
        if directory.file_name() != Some(std::ffi::OsStr::new(&format!("guarded-ui-{tag}"))) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid guarded UI fixture",
            ));
        }
        Ok(Self {
            root: directory.join("plugin-data"),
        })
    }

    pub fn open() -> io::Result<Self> {
        Ok(Self {
            root: crate::data_directory()?.join("plugin-data"),
        })
    }

    fn path(&self, key: &str) -> io::Result<PathBuf> {
        // Stable source keys are identifiers, never caller-supplied filesystem paths.
        if key.is_empty()
            || key.len() > 128
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid plugin data key",
            ));
        }
        Ok(self.root.join(format!("{key}.json")))
    }

    /// Missing data is distinct from an empty value; the plugin applies its own default.
    pub fn get<T: DeserializeOwned>(&self, key: &str) -> io::Result<Option<T>> {
        let file = match std::fs::File::open(self.path(key)?) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        serde_json::from_reader(io::BufReader::new(file))
            .map(Some)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    /// Read one committed snapshot without creating the directory, a lock or a
    /// temporary file. Consumers decode the original JSON escapes themselves.
    pub fn get_bytes_bounded(&self, key: &str, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
        crate::backups::private_data_snapshot(&self.path(key)?, max_bytes)
    }

    /// Use the existing atomic replacement and OS lock. Failed writes preserve committed data.
    pub fn set<T: Serialize + ?Sized>(&self, key: &str, value: &T) -> io::Result<()> {
        let path = self.path(key)?;
        let bytes = serde_json::to_vec(value)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        crate::backups::save_plugin_data_bytes(&path, &bytes)
    }

    /// Read, transform and atomically replace one private key under the same process and OS
    /// locks as `set`. The callback receives exact committed bytes, including JSON escapes
    /// for lone UTF-16 surrogates, without a value-decoder roundtrip; missing data is `None`.
    /// It owns payload validation and must return an error rather than overwrite bad input.
    ///
    /// The callback must perform storage/domain work only: no native/UI calls, and no reentry
    /// into this store. Its result is returned only after the new bytes are committed. A
    /// callback or commit failure leaves the previous value intact.
    pub fn update_bytes<T>(
        &self,
        key: &str,
        update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
    ) -> io::Result<T> {
        self.update_bytes_bounded(key, usize::MAX, update)
    }

    /// Limit both the snapshot and its replacement under the same writer
    /// lock. An oversized prior record is refused before allocating a buffer.
    pub fn update_bytes_bounded<T>(
        &self,
        key: &str,
        max_bytes: usize,
        update: impl FnOnce(Option<&[u8]>) -> io::Result<(Vec<u8>, T)>,
    ) -> io::Result<T> {
        crate::backups::update_plugin_data_bytes(&self.path(key)?, max_bytes, update)
    }

    /// Create a private key only when it does not already exist. Existing records are never
    /// replaced or merged; the staged destination is installed with an atomic no-clobber commit.
    pub fn initialize_if_absent<T: Serialize + ?Sized>(
        &self,
        key: &str,
        value: &T,
    ) -> io::Result<()> {
        let path = self.path(key)?;
        let bytes = serde_json::to_vec(value)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        crate::backups::initialize_plugin_data_bytes_if_absent(&path, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_snapshot_is_read_only_and_preserves_exact_utf16_escapes() {
        use std::{
            fs,
            time::{SystemTime, UNIX_EPOCH},
        };
        let root = std::env::temp_dir().join(format!(
            "embercord-read-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = PluginData { root };
        let key = "notification-log";
        assert_eq!(store.get_bytes_bounded(key, 1024).unwrap(), None);
        assert!(!store.root.exists());
        fs::create_dir(&store.root).unwrap();
        let original = br#"[{"body":"\ud83d"}]"#;
        fs::write(store.path(key).unwrap(), original).unwrap();
        fs::write(store.path("other").unwrap(), b"private").unwrap();
        assert_eq!(
            store
                .get_bytes_bounded(key, original.len())
                .unwrap()
                .unwrap(),
            original
        );
        assert_eq!(
            store
                .get_bytes_bounded(key, original.len() - 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            store
                .get_bytes_bounded("../other", 1024)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(fs::read(store.path(key).unwrap()).unwrap(), original);
        assert_eq!(fs::read(store.path("other").unwrap()).unwrap(), b"private");
        assert_eq!(fs::read_dir(&store.root).unwrap().count(), 2);
        fs::remove_dir_all(store.root).unwrap();
    }

    #[test]
    fn raw_updates_serialize_appenders_preserve_utf16_and_keep_failed_commits_private() {
        use std::{
            fs,
            sync::{Arc, Barrier},
        };
        let fixture = std::env::temp_dir().join(format!(
            "embercord-plugin-data-raw-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&fixture).unwrap();
        let store = PluginData {
            root: fixture.join("plugin-data"),
        };
        let key = "notification-log";
        let original = br#"[{"body":"\ud83d","id":"original"}]"#;
        assert_eq!(
            store
                .update_bytes(key, |current| {
                    assert!(current.is_none());
                    Ok((original.to_vec(), "committed"))
                })
                .unwrap(),
            "committed"
        );
        let settings = fixture.join("profile.json");
        fs::write(&settings, b"unrelated profile fixture").unwrap();
        store.set("UnrelatedPlugin_history", &["retain"]).unwrap();
        let other_path = store.path("UnrelatedPlugin_history").unwrap();
        let other = fs::read(&other_path).unwrap();
        let barrier = Arc::new(Barrier::new(4));
        std::thread::scope(|scope| {
            for worker in 0..4 {
                let store = store.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    for step in 0..4 {
                        let id = worker * 4 + step;
                        let receipt = store
                            .update_bytes(key, |current| {
                                let mut bytes = current.unwrap().to_vec();
                                assert!(bytes.starts_with(&original[..original.len() - 1]));
                                assert_eq!(bytes.pop(), Some(b']'));
                                bytes.push(b',');
                                bytes.extend_from_slice(
                                    format!(r#"{{"id":{id},"body":"\udc00"}}"#).as_bytes(),
                                );
                                bytes.push(b']');
                                Ok((bytes, id))
                            })
                            .unwrap();
                        assert_eq!(receipt, id);
                    }
                });
            }
        });
        let path = store.path(key).unwrap();
        let committed = fs::read(&path).unwrap();
        let text = std::str::from_utf8(&committed).unwrap();
        assert!(committed.starts_with(&original[..original.len() - 1]));
        for id in 0..16 {
            let needle = format!(r#""id":{id},"body""#);
            assert_eq!(text.matches(needle.as_str()).count(), 1);
        }
        assert_eq!(text.matches(r#"\udc00"#).count(), 16);
        assert!(
            store
                .update_bytes::<()>(key, |current| {
                    assert_eq!(current.unwrap(), committed);
                    Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "fixture codec refusal",
                    ))
                })
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), committed);
        #[cfg(windows)]
        {
            use std::{
                os::windows::fs::OpenOptionsExt,
                sync::atomic::{AtomicBool, Ordering},
            };
            // Deny replacement, while allowing the locked transaction to read the old value.
            // The callback runs, but a failed atomic commit must not publish its receipt/bytes.
            let held = fs::OpenOptions::new()
                .read(true)
                .share_mode(3)
                .open(&path)
                .unwrap();
            let called = AtomicBool::new(false);
            let result = store.update_bytes(key, |current| {
                assert_eq!(current.unwrap(), committed);
                called.store(true, Ordering::SeqCst);
                Ok((b"[]".to_vec(), "must not be published"))
            });
            assert!(called.load(Ordering::SeqCst));
            assert!(result.is_err());
            assert_eq!(fs::read(&path).unwrap(), committed);
            drop(held);
        }
        assert_eq!(fs::read(settings).unwrap(), b"unrelated profile fixture");
        assert_eq!(fs::read(other_path).unwrap(), other);
        assert!(fs::read_dir(&store.root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")
        }));
        let called = std::cell::Cell::new(false);
        assert!(
            store
                .update_bytes("../profile", |_| {
                    called.set(true);
                    Ok((b"[]".to_vec(), ()))
                })
                .is_err()
        );
        assert!(!called.get());
        let resolved = fixture.canonicalize().unwrap();
        let temp = std::env::temp_dir().canonicalize().unwrap();
        assert_eq!(resolved.parent(), Some(temp.as_path()));
        fs::remove_dir_all(resolved).unwrap();
    }

    #[test]
    fn private_values_survive_reopen_and_replace_without_touching_settings() {
        let fixture = std::env::temp_dir().join(format!(
            "embercord-plugin-data-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&fixture).unwrap();
        let store = PluginData {
            root: fixture.join("plugin-data"),
        };
        let settings = fixture.join("profile.json");
        std::fs::write(&settings, b"unchanged settings fixture").unwrap();
        let key = "CustomDraftWorkspace_drafts";
        assert_eq!(store.get::<Vec<String>>(key).unwrap(), None);
        store.set(key, &[" exact\ntext "]).unwrap();
        let reopened = PluginData {
            root: store.root.clone(),
        };
        assert_eq!(
            reopened.get::<Vec<String>>(key).unwrap(),
            Some(vec![" exact\ntext ".to_owned()])
        );
        reopened.set(key, &Vec::<String>::new()).unwrap();
        assert_eq!(store.get::<Vec<String>>(key).unwrap(), Some(Vec::new()));
        assert_eq!(
            std::fs::read(settings).unwrap(),
            b"unchanged settings fixture"
        );
        assert!(store.path("../profile").is_err());
        assert!(store.path("C:alternate").is_err());
        // Remove only this unique fixture, after validating its resolved parent.
        let resolved = fixture.canonicalize().unwrap();
        let temp = std::env::temp_dir().canonicalize().unwrap();
        assert_eq!(resolved.parent(), Some(temp.as_path()));
        std::fs::remove_dir_all(resolved).unwrap();
    }

    #[test]
    fn initialize_if_absent_preserves_an_existing_private_value() {
        let fixture = std::env::temp_dir().join(format!(
            "embercord-plugin-data-init-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&fixture).unwrap();
        let store = PluginData {
            root: fixture.join("plugin-data"),
        };
        let key = "CustomDraftWorkspace_drafts";
        let original = serde_json::json!([{
            "id": "fixture-id",
            "name": "Keep this",
            "content": " exact\ntext ",
            "updatedAt": 123.5,
            "unknown": {"retain": [1, true, null]}
        }]);
        store.initialize_if_absent(key, &original).unwrap();
        let replacement = serde_json::json!([]);
        let error = store.initialize_if_absent(key, &replacement).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(store.get::<serde_json::Value>(key).unwrap(), Some(original));
        let resolved = fixture.canonicalize().unwrap();
        let temp = std::env::temp_dir().canonicalize().unwrap();
        assert_eq!(resolved.parent(), Some(temp.as_path()));
        std::fs::remove_dir_all(resolved).unwrap();
    }
}
