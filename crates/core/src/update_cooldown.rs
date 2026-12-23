//! Restart-spanning cooldowns in private account directories.

use sha2::{Digest, Sha256};
use std::{
    io,
    num::NonZeroU64,
    path::{Component, Path, PathBuf},
    time::Duration,
};

pub const CADENCE: Duration = Duration::from_secs(6 * 60 * 60);
const RECORD_BYTES: usize = 10;
const MAX_FAILURES: u8 = 5;
const NAMESPACE_BYTES: usize = 16;

/// Local directory derivation installed by the owner after authenticating the running release.
/// Only the random private seed persists independently of the cooldowns. Account IDs never
/// appear in file names or contents, and no part of this namespace belongs in update traffic.
pub struct AccountDirectories {
    directory: PathBuf,
    installation: Sha256,
}

impl AccountDirectories {
    /// Open on the initialization thread, with the private data directory and an authenticated,
    /// canonical release root. The same records survive upgrades within that release root.
    pub fn open(
        private_data: &Path,
        canonical_root: &Path,
        random: impl FnOnce() -> io::Result<[u8; NAMESPACE_BYTES]>,
    ) -> io::Result<Self> {
        if !private_data.is_absolute() || !canonical_root.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid private updater namespace",
            ));
        }
        let directory = private_data.join("update-accounts");
        let seed_path = directory.join("namespace");
        let parse = |bytes: &[u8]| {
            <[u8; NAMESPACE_BYTES]>::try_from(bytes).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid private updater namespace",
                )
            })
        };
        let seed = match crate::backups::private_data_snapshot(&seed_path, NAMESPACE_BYTES)? {
            Some(bytes) => parse(&bytes)?,
            None => {
                crate::backups::update_private_record(&seed_path, NAMESPACE_BYTES, |current| {
                    if let Some(current) = current {
                        return Ok((None, parse(current)?));
                    }
                    let seed = random()?;
                    Ok((Some(seed.to_vec()), seed))
                })?
            }
        };
        let mut installation = Sha256::new();
        installation.update(b"Embercord updater account directory v1\0");
        installation.update(seed);
        installation.update(canonical_root.as_os_str().as_encoded_bytes());
        Ok(Self {
            directory,
            installation,
        })
    }

    /// Derive the owner's path in memory. Directory creation belongs to the existing private
    /// record writer on the update worker and happens only when a background check is admitted.
    pub fn directory_for(&self, account: NonZeroU64) -> PathBuf {
        let mut hash = self.installation.clone();
        hash.update(account.get().to_le_bytes());
        self.directory.join(format!("{:x}", hash.finalize()))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Store {
    path: PathBuf,
}

pub enum Admission<'a> {
    Wait(Duration),
    Due(Attempt<'a>),
}

pub struct Attempt<'a> {
    store: &'a Store,
    reserved: Record,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Record {
    not_before: u64,
    failures: u8,
}

impl Record {
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        match bytes {
            [1, failures, deadline @ ..] if *failures <= MAX_FAILURES => {
                let deadline = deadline.try_into().map_err(|_| invalid_record())?;
                Ok(Self {
                    not_before: u64::from_le_bytes(deadline),
                    failures: *failures,
                })
            }
            _ => Err(invalid_record()),
        }
    }

    fn encode(self) -> Vec<u8> {
        let mut bytes = vec![1, self.failures];
        bytes.extend(self.not_before.to_le_bytes());
        bytes
    }

    fn delay(self, now: u64) -> Duration {
        Duration::from_secs(self.not_before.saturating_sub(now)).min(CADENCE)
    }
}

fn invalid_record() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid updater cooldown")
}

impl Store {
    /// The caller supplies the installation's existing local namespace for one account. Its
    /// path must come from the trusted owner, never a request, raw Discord ID or shared fallback.
    /// No account key, installation ID or path is serialized by this module.
    pub fn for_account_directory(directory: PathBuf) -> io::Result<Self> {
        if !directory.is_absolute()
            || directory.file_name().is_none()
            || directory
                .components()
                .any(|part| part == Component::ParentDir)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid private account directory",
            ));
        }
        Ok(Self {
            path: directory.join("update-cooldown"),
        })
    }

    /// Check and reserve the next background attempt under the existing private-data locks.
    /// Reserving before a request means exiting during an attempt still keeps a cooldown.
    pub fn reserve(&self, now: u64) -> io::Result<Admission<'_>> {
        self.update(|record| {
            let latest = now.saturating_add(CADENCE.as_secs());
            if let Some(record) = record.filter(|record| record.not_before > now) {
                // A backwards wall-clock change cannot extend the wait beyond one cadence.
                let bounded = Record {
                    not_before: record.not_before.min(latest),
                    ..record
                };
                return (
                    (bounded != record).then_some(bounded),
                    Admission::Wait(bounded.delay(now)),
                );
            }
            let reserved = Record {
                not_before: latest,
                failures: record.map_or(1, |record| (record.failures + 1).min(MAX_FAILURES)),
            };
            (
                Some(reserved),
                Admission::Due(Attempt {
                    store: self,
                    reserved,
                }),
            )
        })
    }

    fn update<T>(
        &self,
        update: impl FnOnce(Option<Record>) -> (Option<Record>, T),
    ) -> io::Result<T> {
        crate::backups::update_private_record(&self.path, RECORD_BYTES, |current| {
            let (record, result) = update(current.map(Record::decode).transpose()?);
            Ok((record.map(Record::encode), result))
        })
    }
}

impl Attempt<'_> {
    /// Update only the reservation this task owns. Another process can already have replaced it
    /// if the wall clock moved or this operation outlived its reservation.
    pub fn finish(self, now: u64, succeeded: bool) -> io::Result<Duration> {
        self.store.update(|record| {
            if record != Some(self.reserved) {
                return (None, record.map_or(CADENCE, |record| record.delay(now)));
            }
            let (failures, delay) = if succeeded {
                (0, CADENCE)
            } else {
                let failures = self.reserved.failures;
                (
                    failures,
                    Duration::from_secs(30 * 60 * (1 << (failures - 1))).min(CADENCE),
                )
            };
            let next = Record {
                not_before: now.saturating_add(delay.as_secs()),
                failures,
            };
            (Some(next), delay)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn namespace_reopens_for_one_installation_and_separates_accounts_and_copies() {
        let root = std::env::temp_dir().join(format!(
            "embercord-update-namespace-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let installation = root.join("installation-one");
        let other_installation = root.join("installation-two");
        let data = root.join("fixture-profile");
        let account = NonZeroU64::MIN;
        let other_account = NonZeroU64::new(2).unwrap();
        let first = AccountDirectories::open(&data, &installation, || Ok([42; 16])).unwrap();
        let open = |installation: &Path| {
            AccountDirectories::open(&data, installation, || panic!("seed already exists")).unwrap()
        };
        let path = first.directory_for(account);
        assert_eq!(path, open(&installation).directory_for(account));
        assert_ne!(path, first.directory_for(other_account));
        assert_ne!(path, open(&other_installation).directory_for(account));
        assert_eq!(path.file_name().unwrap().len(), 64);
        assert!(!path.exists());

        let seed_path = data.join("update-accounts").join("namespace");
        fs::write(&seed_path, b"damaged").unwrap();
        assert!(AccountDirectories::open(&data, &installation, || panic!("invalid seed")).is_err());
        assert_eq!(fs::read(seed_path).unwrap(), b"damaged");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reservations_survive_reopen_and_backoff_resets_after_success() {
        let root = std::env::temp_dir().join(format!(
            "embercord-cooldown-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let account = root.join("installation-one").join("local-account-one");
        let store = Store::for_account_directory(account.clone()).unwrap();
        let reopen = || Store::for_account_directory(account.clone()).unwrap();
        fn due(store: &Store, now: u64) -> Attempt<'_> {
            match store.reserve(now).unwrap() {
                Admission::Due(attempt) => attempt,
                Admission::Wait(_) => panic!("expected an available update attempt"),
            }
        }
        let mut now = 100_000;
        for seconds in [1800, 3600, 7200, 14400, 21600, 21600] {
            let attempt = due(&store, now);
            assert!(
                matches!(reopen().reserve(now).unwrap(), Admission::Wait(delay) if delay == CADENCE)
            );
            assert_eq!(
                attempt.finish(now, false).unwrap(),
                Duration::from_secs(seconds)
            );
            assert!(
                matches!(reopen().reserve(now + seconds - 1).unwrap(), Admission::Wait(delay) if delay == Duration::from_secs(1))
            );
            now += seconds;
        }
        let old_attempt = due(&store, now);
        let busy = reopen();
        let new_attempt = due(&busy, now + CADENCE.as_secs());
        assert_eq!(
            old_attempt.finish(now + CADENCE.as_secs(), false).unwrap(),
            CADENCE
        );
        now += CADENCE.as_secs();
        assert_eq!(new_attempt.finish(now, true).unwrap(), CADENCE);
        // Roll the test clock backwards; subsequent starts observe one bounded deadline.
        assert!(
            matches!(reopen().reserve(1000).unwrap(), Admission::Wait(delay) if delay == CADENCE)
        );
        assert!(
            matches!(reopen().reserve(1001).unwrap(), Admission::Wait(delay) if delay == CADENCE - Duration::from_secs(1))
        );
        for other in [
            root.join("installation-one").join("local-account-two"),
            root.join("installation-two").join("local-account-one"),
        ] {
            let other = Store::for_account_directory(other).unwrap();
            let attempt = due(&other, now);
            assert_eq!(
                attempt.finish(now, false).unwrap(),
                Duration::from_secs(1800)
            );
        }
        let attempt = due(&store, 1000 + CADENCE.as_secs());
        assert_eq!(
            attempt.finish(1000 + CADENCE.as_secs(), false).unwrap(),
            Duration::from_secs(1800)
        );
        assert_eq!(
            fs::metadata(&store.path).unwrap().len(),
            RECORD_BYTES as u64
        );
        fs::write(&store.path, [1; RECORD_BYTES + 1]).unwrap();
        assert!(
            matches!(reopen().reserve(now), Err(error) if error.kind() == io::ErrorKind::InvalidData)
        );
        fs::remove_dir_all(root).unwrap();
    }
}
