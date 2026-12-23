//! Optional analytics already owned by a cooperating Rust sender. This API has no
//! access to connections, request headers, account state or other client traffic.
//! Each call consumes exactly one decision. Recheck persisted batches on every retry.

use super::{BadgeProperties, Options, delivery::Dispatch};
use serde::Deserialize;
use serde_json::{Value, value::RawValue};
use std::borrow::Cow;

/// The sender selects the expected format. A broken batch cannot fall back to a
/// single event just because another field happens to contain a badge name.
pub enum AnalyticsJson<'a> {
    Event(&'a str),
    Batch(&'a str),
}

#[derive(Deserialize)]
struct Batch<'a> {
    #[serde(borrow)]
    events: &'a RawValue,
}

#[derive(Deserialize)]
struct Event<'a> {
    #[serde(borrow, rename = "type")]
    name: Cow<'a, str>,
    #[serde(borrow)]
    properties: Option<&'a RawValue>,
    // Do not accept an event carrying a second batch of records.
    #[serde(borrow)]
    events: Option<&'a RawValue>,
}

// Struct decoding rejects repeated matching keys, including escaped spellings.
// Other fields need no decoding into an owned object.
#[derive(Deserialize)]
struct Fields {
    context: Option<Value>,
    participant_type: Option<Value>,
}

fn object<'a, T: Deserialize<'a>>(text: &'a str) -> Option<T> {
    // Serde also accepts positional arrays for some structs.
    if !text.trim_ascii_start().starts_with('{') {
        return None;
    }
    serde_json::from_str(text).ok()
}

fn allowed(options: Options, text: &str) -> bool {
    let Some(event) = object::<Event<'_>>(text) else {
        return false;
    };
    if event.events.is_some() {
        return false;
    }
    // Only the three conditional stream events need their properties decoded.
    let fields = std::cell::OnceCell::new();
    options.allows_analytics(event.name.as_bytes(), || {
        let Some(facts) =
            fields.get_or_init(|| event.properties.and_then(|raw| object::<Fields>(raw.get())))
        else {
            return BadgeProperties::default();
        };
        fn string(v: &Option<Value>) -> Option<&[u8]> {
            v.as_ref().and_then(Value::as_str).map(str::as_bytes)
        }
        BadgeProperties {
            context: string(&facts.context),
            participant_type: string(&facts.participant_type),
        }
    })
}

fn filtered_batch(options: Options, text: &str) -> Option<Cow<'_, str>> {
    let raw = object::<Batch<'_>>(text)?.events.get();
    let mut events: Vec<&RawValue> = serde_json::from_str(raw).ok()?;
    let count = events.len();
    events.retain(|event| allowed(options, event.get()));
    if events.is_empty() {
        return None;
    }
    if events.len() == count {
        return Some(Cow::Borrowed(text));
    }
    // The RawValue is a borrowed subslice of the input. Preserve the exact outer
    // envelope and each surviving record, including large integer literals and
    // escapes. A text search could replace an unrelated, identical nested array.
    let start = (raw.as_ptr() as usize).checked_sub(text.as_ptr() as usize)?;
    let end = start.checked_add(raw.len())?;
    if text.get(start..end)? != raw {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..start]);
    out.push('[');
    for (index, event) in events.iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        out.push_str(event.get());
    }
    out.push(']');
    out.push_str(&text[end..]);
    Some(Cow::Owned(out))
}

impl Options {
    /// Apply to a known optional analytics payload before constructing a request.
    /// The sender receives only the surviving JSON. No response is fabricated.
    /// Metrics, crash reports and Sentry use the separate typed reporting policy.
    pub fn dispatch_analytics_json<'a, R>(
        self,
        input: AnalyticsJson<'a>,
        send: impl FnOnce(Cow<'a, str>) -> R,
    ) -> Dispatch<R> {
        use AnalyticsJson::{Batch, Event};
        let body = match input {
            Event(text) | Batch(text) if !self.disable_analytics => Cow::Borrowed(text),
            _ if self.blocks_all_analytics() => return Dispatch::Suppressed,
            Event(text) if allowed(self, text) => Cow::Borrowed(text),
            Event(_) => return Dispatch::Suppressed,
            Batch(text) => match filtered_batch(self, text) {
                Some(body) => body,
                None => return Dispatch::Suppressed,
            },
        };
        Dispatch::Forwarded(send(body))
    }
}
