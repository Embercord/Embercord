//! Synchronous copied reads for the development science producer filter.
//! Native properties remain owned by the producer; no native pointer or payload is retained.
use serde::{Deserialize, Serialize};
use crate::privacy_science_locators::PropertyLayout;
use embercord_features::no_track::BadgeProperties;

const VALUE_BYTES: usize = 0x48;
const ENTRY_BYTES: usize = 0x68;
const MAX_ENTRIES: usize = 4096;
const MAX_STRING_BYTES: usize = 64 * 1024;
const MAX_READ_BYTES: usize = 1024 * 1024;
const NEGATIVE: u64 = 1 << 63;

/// Static failure classes only. Never include native addresses, event names or property bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReadError {
    Unreadable,
    UnsupportedRepresentation,
    InvalidLayout,
    LimitExceeded,
}

/// The caller supplies an exact-copy primitive; short successful reads are still failures.
pub(crate) trait ReadMemory {
    fn read_exact(&mut self, address: usize, out: &mut [u8]) -> Result<(), ReadError>;
}

#[cfg(windows)]
pub(crate) struct CurrentProcess;

#[cfg(windows)]
impl ReadMemory for CurrentProcess {
    fn read_exact(&mut self, address: usize, out: &mut [u8]) -> Result<(), ReadError> {
        if out.is_empty() {
            return Ok(());
        }
        address
            .checked_add(out.len())
            .ok_or(ReadError::InvalidLayout)?;
        let mut copied = 0usize;
        // SAFETY: the destination is a live stack slice. ReadProcessMemory checks source pages
        // rather than dereferencing an arbitrary native pointer in Rust. No process is opened.
        let ok = unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                address as *const std::ffi::c_void,
                out.as_mut_ptr().cast(),
                out.len(),
                &raw mut copied,
            )
        };
        if ok == 0 || copied != out.len() {
            return Err(ReadError::Unreadable);
        }
        Ok(())
    }
}

/// Only the positively located inline JSON/map/string layout is supported.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Layout;

impl Layout {
    pub(crate) fn from_evidence(found: PropertyLayout) -> Result<Self, ReadError> {
        if found.map_bytes != VALUE_BYTES
            || found.entries_pointer != 8
            || found.entries_length != 0x10
            || found.entry_stride != ENTRY_BYTES
            || found.key_pointer != 8
            || found.key_length != 0x10
            || found.value != 0x18
            || found.null_tag != NEGATIVE
            || found.string_tag != (NEGATIVE | 3)
            || found.string_pointer != 0x10
            || found.string_length != 0x18
        {
            return Err(ReadError::UnsupportedRepresentation);
        }
        Ok(Self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EventType {
    LaunchGame,
    RunningGameHeartbeat,
    MediaSessionJoined,
    VideoStreamStarted,
    VideoStreamEnded,
    Other,
}

impl EventType {
    /// Canonical source bytes only; an arbitrary native name never escapes the local stack copy.
    pub(crate) fn policy_name(self) -> &'static [u8] {
        match self {
            Self::LaunchGame => b"launch_game",
            Self::RunningGameHeartbeat => b"running_game_heartbeat",
            Self::MediaSessionJoined => b"media_session_joined",
            Self::VideoStreamStarted => b"video_stream_started",
            Self::VideoStreamEnded => b"video_stream_ended",
            Self::Other => b"",
        }
    }

    pub(crate) fn needs_properties(self) -> bool {
        matches!(
            self,
            Self::MediaSessionJoined | Self::VideoStreamStarted | Self::VideoStreamEnded
        )
    }
}

pub(crate) fn read_event_type(
    memory: &mut impl ReadMemory,
    address: usize,
    length: usize,
) -> Result<EventType, ReadError> {
    // Other lengths cannot match any allowed event. They grant no exception and need no read.
    if !matches!(length, 11 | 18 | 20 | 22) {
        return Ok(EventType::Other);
    }
    readable_range(address, length, 1)?;
    let mut name = [0u8; 22];
    memory.read_exact(address, &mut name[..length])?;
    std::str::from_utf8(&name[..length]).map_err(|_| ReadError::InvalidLayout)?;
    Ok(match &name[..length] {
        b"launch_game" => EventType::LaunchGame,
        b"running_game_heartbeat" => EventType::RunningGameHeartbeat,
        b"media_session_joined" => EventType::MediaSessionJoined,
        b"video_stream_started" => EventType::VideoStreamStarted,
        b"video_stream_ended" => EventType::VideoStreamEnded,
        _ => EventType::Other,
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum Field {
    #[default]
    Missing,
    NonString,
    Literal,
    OtherString,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct BadgeFacts {
    context: Field,
    participant_type: Field,
}

impl BadgeFacts {
    pub(crate) fn policy(self) -> BadgeProperties<'static> {
        let string = |field, literal| match field {
            Field::Literal => Some(literal),
            // This static nonmatching string preserves strict string comparison; native bytes
            // were read successfully but are never returned or retained.
            Field::OtherString => Some(b"".as_slice()),
            Field::Missing | Field::NonString => None,
        };
        BadgeProperties {
            context: string(self.context, b"stream"),
            participant_type: string(self.participant_type, b"receiver"),
        }
    }
}

struct Reader<'a, M> {
    memory: &'a mut M,
    remaining: usize,
}

/// UTF-8 validation across fixed-size stack reads. Only an incomplete character (at most three
/// bytes) survives a chunk; malformed complete sequences and an incomplete final tail are errors.
#[derive(Default)]
struct Utf8 {
    tail: [u8; 3],
    length: usize,
}

impl Utf8 {
    fn chunk(&mut self, bytes: &[u8]) -> Result<(), ReadError> {
        if bytes.len() > 256 {
            return Err(ReadError::InvalidLayout);
        }
        let mut joined = [0u8; 259];
        joined[..self.length].copy_from_slice(&self.tail[..self.length]);
        joined[self.length..self.length + bytes.len()].copy_from_slice(bytes);
        let joined = &joined[..self.length + bytes.len()];
        match std::str::from_utf8(joined) {
            Ok(_) => self.length = 0,
            Err(error) if error.error_len().is_none() => {
                let tail = &joined[error.valid_up_to()..];
                if tail.len() > self.tail.len() {
                    return Err(ReadError::InvalidLayout);
                }
                self.tail[..tail.len()].copy_from_slice(tail);
                self.length = tail.len();
            }
            Err(_) => return Err(ReadError::InvalidLayout),
        }
        Ok(())
    }

    fn finish(self) -> Result<(), ReadError> {
        if self.length == 0 {
            Ok(())
        } else {
            Err(ReadError::InvalidLayout)
        }
    }
}

impl<M: ReadMemory> Reader<'_, M> {
    fn copy(&mut self, address: usize, out: &mut [u8]) -> Result<(), ReadError> {
        readable_range(address, out.len(), 1)?;
        self.remaining = self
            .remaining
            .checked_sub(out.len())
            .ok_or(ReadError::LimitExceeded)?;
        self.memory.read_exact(address, out)
    }

    fn string_field(&mut self, value: &[u8], literal: &[u8]) -> Result<Field, ReadError> {
        let tag = word(value, 0)? as u64;
        if tag & NEGATIVE == 0 {
            map_vector(value)?;
            return Ok(Field::NonString);
        }
        match tag ^ NEGATIVE {
            0 | 2 => Ok(Field::NonString),
            1 => {
                if value[8] > 1 {
                    return Err(ReadError::InvalidLayout);
                }
                Ok(Field::NonString)
            }
            3 => {
                let capacity = word(value, 8)?;
                let pointer = word(value, 0x10)?;
                let length = word(value, 0x18)?;
                vector(capacity, pointer, length, 1, 1)?;
                if length > MAX_STRING_BYTES {
                    return Err(ReadError::LimitExceeded);
                }
                let mut equal = length == literal.len();
                let mut offset = 0usize;
                let mut buffer = [0u8; 256];
                let mut utf8 = Utf8::default();
                // Read the complete selected string even when its length cannot match. An
                // unreadable participant must never become an allowed non-receiver value.
                while offset < length {
                    let count = buffer.len().min(length - offset);
                    self.copy(add(pointer, offset)?, &mut buffer[..count])?;
                    utf8.chunk(&buffer[..count])?;
                    if equal && buffer[..count] != literal[offset..offset + count] {
                        equal = false;
                    }
                    offset += count;
                }
                utf8.finish()?;
                Ok(if equal {
                    Field::Literal
                } else {
                    Field::OtherString
                })
            }
            4 => {
                vector(
                    word(value, 8)?,
                    word(value, 0x10)?,
                    word(value, 0x18)?,
                    VALUE_BYTES,
                    8,
                )?;
                Ok(Field::NonString)
            }
            _ => Err(ReadError::UnsupportedRepresentation),
        }
    }
}

fn word(bytes: &[u8], offset: usize) -> Result<usize, ReadError> {
    let bytes = bytes
        .get(offset..add(offset, 8)?)
        .ok_or(ReadError::InvalidLayout)?;
    Ok(u64::from_le_bytes(bytes.try_into().map_err(|_| ReadError::InvalidLayout)?) as usize)
}

fn add(address: usize, offset: usize) -> Result<usize, ReadError> {
    address.checked_add(offset).ok_or(ReadError::InvalidLayout)
}

fn readable_range(address: usize, bytes: usize, alignment: usize) -> Result<(), ReadError> {
    if bytes > isize::MAX as usize || (bytes != 0 && (address == 0 || address % alignment != 0)) {
        return Err(ReadError::InvalidLayout);
    }
    add(address, bytes)?;
    Ok(())
}

fn vector(
    capacity: usize,
    pointer: usize,
    length: usize,
    stride: usize,
    alignment: usize,
) -> Result<(), ReadError> {
    if length > capacity || capacity > isize::MAX as usize / stride {
        return Err(ReadError::InvalidLayout);
    }
    let bytes = length.checked_mul(stride).ok_or(ReadError::InvalidLayout)?;
    readable_range(pointer, bytes, alignment)
}

fn map_vector(value: &[u8]) -> Result<(usize, usize), ReadError> {
    let capacity = word(value, 0)?;
    let pointer = word(value, 8)?;
    let length = word(value, 0x10)?;
    vector(capacity, pointer, length, ENTRY_BYTES, 8)?;
    Ok((pointer, length))
}

pub(crate) fn read_badge_fields(
    memory: &mut impl ReadMemory,
    address: usize,
    _layout: Layout,
) -> Result<BadgeFacts, ReadError> {
    let mut reader = Reader {
        memory,
        remaining: MAX_READ_BYTES,
    };
    // Only the three-word map header is relevant. Never copy a complete
    // native value or a sibling property's payload to decide badge eligibility.
    const HEADER: usize = 3 * size_of::<u64>();
    let mut root = [0u8; HEADER];
    reader.copy(address, &mut root)?;
    let tag = word(&root, 0)? as u64;
    if tag & NEGATIVE != 0 {
        return match tag ^ NEGATIVE {
            // The validated producer creates an empty map for these nonobject inputs. It does
            // not reinterpret or parse their payload. Unknown/sentinel tags remain errors.
            0..=4 => Ok(BadgeFacts::default()),
            _ => Err(ReadError::UnsupportedRepresentation),
        };
    }
    let (entries, count) = map_vector(&root)?;
    if count > MAX_ENTRIES {
        return Err(ReadError::LimitExceeded);
    }
    let mut facts = BadgeFacts::default();
    let mut selected = [false; 2];
    let mut entry = [0u8; HEADER];
    let mut key = [0u8; 16];
    for index in 0..count {
        let offset = index
            .checked_mul(ENTRY_BYTES)
            .ok_or(ReadError::InvalidLayout)?;
        let address = add(entries, offset)?;
        reader.copy(address, &mut entry)?;
        let key_length = word(&entry, 0x10)?;
        let key_pointer = word(&entry, 8)?;
        vector(word(&entry, 0)?, key_pointer, key_length, 1, 1)?;
        // Other lengths cannot encode either selected key; their unrelated payload is not read.
        if key_length != 7 && key_length != 16 {
            continue;
        }
        reader.copy(key_pointer, &mut key[..key_length])?;
        std::str::from_utf8(&key[..key_length]).map_err(|_| ReadError::InvalidLayout)?;
        let slot = match &key[..key_length] {
            b"context" => 0,
            b"participant_type" => 1,
            _ => continue,
        };
        if selected[slot] {
            return Err(ReadError::InvalidLayout);
        }
        selected[slot] = true;
        let literal = if slot == 0 {
            b"stream".as_slice()
        } else {
            b"receiver".as_slice()
        };
        // The selected value needs its tag and, at most, its three-word
        // string/vector header. Its backing text is checked by string_field.
        let mut value = [0u8; size_of::<u64>() + HEADER];
        reader.copy(add(address, HEADER)?, &mut value)?;
        let field = reader.string_field(&value, literal)?;
        if slot == 0 {
            facts.context = field;
        } else {
            facts.participant_type = field;
        }
    }
    // Absence is established only after the complete successful scan, never after a failed read.
    Ok(facts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use embercord_features::no_track::Options;

    const BASE: usize = 0x1000;

    struct Memory {
        bytes: Vec<u8>,
        unreadable: Option<usize>,
    }

    impl ReadMemory for Memory {
        fn read_exact(&mut self, address: usize, out: &mut [u8]) -> Result<(), ReadError> {
            let end = add(address, out.len())?;
            if self.unreadable.is_some_and(|at| address <= at && at < end) {
                return Err(ReadError::Unreadable);
            }
            let start = address.checked_sub(BASE).ok_or(ReadError::Unreadable)?;
            let source = self
                .bytes
                .get(start..add(start, out.len())?)
                .ok_or(ReadError::Unreadable)?;
            out.copy_from_slice(source);
            Ok(())
        }
    }

    fn put(memory: &mut Memory, at: usize, value: usize) {
        memory.bytes[at..at + 8].copy_from_slice(&(value as u64).to_le_bytes());
    }

    fn fixture(participant: bool) -> Memory {
        let mut memory = Memory {
            bytes: vec![0u8; 0x500],
            unreadable: None,
        };
        let count = if participant { 2 } else { 1 };
        put(&mut memory, 0, count);
        put(&mut memory, 8, BASE + 0x100);
        put(&mut memory, 0x10, count);
        for (entry, key, key_at, text, text_at) in [
            (
                0x100,
                b"context".as_slice(),
                0x300,
                b"stream".as_slice(),
                0x380,
            ),
            (
                0x168,
                b"participant_type".as_slice(),
                0x320,
                b"receiver".as_slice(),
                0x3a0,
            ),
        ] {
            put(&mut memory, entry, key.len());
            put(&mut memory, entry + 8, BASE + key_at);
            put(&mut memory, entry + 0x10, key.len());
            put(&mut memory, entry + 0x18, (NEGATIVE | 3) as usize);
            put(&mut memory, entry + 0x20, text.len());
            put(&mut memory, entry + 0x28, BASE + text_at);
            put(&mut memory, entry + 0x30, text.len());
            memory.bytes[key_at..key_at + key.len()].copy_from_slice(key);
            memory.bytes[text_at..text_at + text.len()].copy_from_slice(text);
        }
        memory
    }

    #[test]
    fn unrelated_values_are_never_copied_and_failed_selected_reads_stay_errors() {
        let mut memory = fixture(true);
        // Same length as participant_type, different key. The value is private.
        memory.bytes[0x320..0x330].copy_from_slice(b"unrelated_field_");
        memory.unreadable = Some(BASE + 0x168 + 0x18);
        let facts = read_badge_fields(&mut memory, BASE, Layout).unwrap();
        assert_eq!(facts.context, Field::Literal);
        assert_eq!(facts.participant_type, Field::Missing);
        memory.bytes[0x320..0x330].copy_from_slice(b"participant_type");
        assert_eq!(
            read_badge_fields(&mut memory, BASE, Layout),
            Err(ReadError::Unreadable)
        );
        memory.unreadable = Some(BASE + 0x100 + 0x18 + 0x20);
        let facts = read_badge_fields(&mut memory, BASE, Layout).unwrap();
        assert_eq!(facts.participant_type, Field::Literal);
    }

    #[test]
    fn stream_missing_receiver_and_failed_reads_remain_distinct() {
        let allowed = |facts: BadgeFacts| {
            Options::default().allows_analytics(b"video_stream_started", || facts.policy())
        };
        let mut memory = fixture(false);
        let facts = read_badge_fields(&mut memory, BASE, Layout).unwrap();
        assert_eq!(facts.participant_type, Field::Missing);
        assert!(allowed(facts));

        memory = fixture(true);
        let facts = read_badge_fields(&mut memory, BASE, Layout).unwrap();
        assert_eq!(facts.participant_type, Field::Literal);
        assert!(!allowed(facts));

        put(&mut memory, 0x168 + 0x18, NEGATIVE as usize);
        let facts = read_badge_fields(&mut memory, BASE, Layout).unwrap();
        assert_eq!(facts.participant_type, Field::NonString);
        assert!(allowed(facts));

        memory = fixture(true);
        memory.bytes[0x3a0] = 0xff;
        assert_eq!(
            read_badge_fields(&mut memory, BASE, Layout),
            Err(ReadError::InvalidLayout)
        );

        // A four-byte character begins in the last byte of the first 256-byte read.
        memory = fixture(true);
        let text_at = 0x3a0;
        let length = 260;
        memory.bytes[text_at..text_at + length].fill(b'a');
        memory.bytes[text_at + 255..text_at + 259].copy_from_slice("💡".as_bytes());
        put(&mut memory, 0x168 + 0x20, length);
        put(&mut memory, 0x168 + 0x30, length);
        let facts = read_badge_fields(&mut memory, BASE, Layout).unwrap();
        assert_eq!(facts.participant_type, Field::OtherString);
        assert!(allowed(facts));

        memory = fixture(true);
        memory.unreadable = Some(BASE + 0x3a0);
        assert_eq!(
            read_badge_fields(&mut memory, BASE, Layout),
            Err(ReadError::Unreadable)
        );
        memory.unreadable = None;
        put(&mut memory, 0x168 + 0x18, (NEGATIVE | 7) as usize);
        assert_eq!(
            read_badge_fields(&mut memory, BASE, Layout),
            Err(ReadError::UnsupportedRepresentation)
        );
        put(&mut memory, 0, (NEGATIVE | 7) as usize);
        assert_eq!(
            read_badge_fields(&mut memory, BASE, Layout),
            Err(ReadError::UnsupportedRepresentation)
        );
    }
}
