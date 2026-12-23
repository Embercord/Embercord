//! Ordinary composer pre-send stage for synchronous content transforms.
//! Nothing in this module can construct a host request or submit a draft.
use embercord_core::Profile;
#[cfg(test)]
use std::num::NonZeroU64;

/// The caller has already parsed the draft and built the options. Keep the
/// remaining message fields, options and send props together under their
/// original owner. Content-only listeners cannot write any of those fields.
#[cfg(test)]
pub(crate) struct ParsedSend<Rest> {
    pub channel: NonZeroU64,
    pub content: String,
    pub rest: Rest,
}

pub(crate) struct Listener(pub fn(&Profile, &str) -> Option<String>);

/// Published with effective plugin enablement. This narrow listener type cannot
/// suspend, register another listener, cancel or request native delivery.
#[derive(Default)]
pub(crate) struct ContentListeners {
    entries: Vec<&'static Listener>,
}

impl ContentListeners {
    pub fn add(&mut self, listener: &'static Listener) {
        if !self
            .entries
            .iter()
            .any(|entry| std::ptr::eq(*entry, listener))
        {
            self.entries.push(listener);
        }
    }

    pub fn remove(&mut self, listener: &'static Listener) -> bool {
        let Some(index) = self
            .entries
            .iter()
            .position(|entry| std::ptr::eq(*entry, listener))
        else {
            return false;
        };
        self.entries.remove(index);
        true
    }

    fn transform(&self, committed: &Profile, content: &str) -> Option<String> {
        let mut next = None;
        for listener in &self.entries {
            if let Some(value) = (listener.0)(committed, next.as_deref().unwrap_or(content)) {
                next = Some(value);
            }
        }
        next.filter(|text| text != content)
    }

    #[cfg(test)]
    pub fn apply<T>(&self, committed: &Profile, mut parsed: ParsedSend<T>) -> ParsedSend<T> {
        if let Some(next) = self.transform(committed, &parsed.content) {
            parsed.content = next;
        }
        parsed
    }
}

/// The host owns the original. Only hand a new value back for a real change.
/// No listener ever sees a draft, the pending operation or its other fields.
pub(super) fn replacement_for<'a>(read: impl FnOnce() -> Option<&'a str>) -> Option<String> {
    let (committed, listeners) = crate::config::parsed_listeners()?;
    if listeners.entries.is_empty() {
        return None;
    }
    listeners.transform(&committed, read()?)
}

#[cfg(test)]
pub(crate) fn replacement(content: &str) -> Option<String> {
    replacement_for(|| Some(content))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_identity_is_ignored_and_readding_moves_it_after_the_other_listener() {
        static A: Listener = Listener(|_, text| Some(format!("{text}A")));
        static B: Listener = Listener(|_, text| Some(format!("{text}B")));
        let mut listeners = ContentListeners::default();
        let record = |listeners: &ContentListeners| {
            listeners
                .apply(
                    &Profile::default(),
                    ParsedSend {
                        channel: NonZeroU64::MIN,
                        content: "parsed".into(),
                        rest: (),
                    },
                )
                .content
        };
        listeners.add(&A);
        listeners.add(&B);
        listeners.add(&A);
        assert_eq!(record(&listeners), "parsedAB");
        assert!(listeners.remove(&A));
        assert!(!listeners.remove(&A));
        listeners.add(&A);
        assert_eq!(record(&listeners), "parsedBA");
    }
}
