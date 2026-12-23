//! BetterSearch rules at the host editor and query handoff. The caller owns
//! the verified editor scope, stock tokens, and the disconnected recorder.

use crate::{
    composer_lifecycle::{self, Evidence, ModelEvidence, mounted},
    native_entities::RawEntity,
};
use embercord_features::better_search::{
    FILTERS, Filter, ID, QueryField, match_filter, project_custom,
};
use std::{ffi::c_void, num::NonZeroU64, sync::OnceLock};

mod editor;
mod items;

struct HeaderRead {
    rules: Handoff,
    metadata: crate::composer_insertion_locators::Metadata,
}
static OBSERVATION: OnceLock<HeaderRead> = OnceLock::new();

/// The core profile loader checks the trial flags and the owned directory
/// marker. A failed load cannot admit a default-enabled plugin.
pub(crate) fn observation_requested() -> bool {
    crate::settings_official::no_send_trial_requested()
        && std::env::var_os("EMBERCORD_OFFICIAL_DISPOSABLE_PROFILE").is_some()
        && Handoff::at_startup().enabled_at_startup
}

/// Join the existing bounded observer only after the actual guard is live.
pub(crate) fn prepare_observation(metadata: crate::composer_insertion_locators::Metadata) {
    if observation_requested() && crate::command_runtime::no_send_guard_status().0 {
        let _ = OBSERVATION.set(HeaderRead {
            rules: Handoff::at_startup(),
            metadata,
        });
    }
}

fn header_owner(
    window: u64,
    epoch: u64,
    model: &RawEntity,
    evidence: ModelEvidence,
) -> Option<EditorOwner> {
    if !evidence.healthy
        || !evidence.header_search
        || evidence.class != Evidence::KnownSearch
        || model.lo == 0
        || model.rest[0] == 0
        || window == 0
    {
        return None;
    }
    Some(EditorOwner {
        window,
        editor: u64::from(model.lo) | (u64::from(model.hi) << 32),
        map: usize::try_from(model.rest[0]).ok()?,
        generation: NonZeroU64::new(epoch)?,
    })
}

pub(crate) fn can_read_header() -> bool {
    OBSERVATION
        .get()
        .is_some_and(|read| read.rules.enabled_at_startup)
        && crate::command_runtime::no_send_guard_status().0
        && composer_lifecycle::official::observation::demand()
}

/// # Safety
/// Called only on the current completed draw with its live Window, App and
/// independently upgraded HeaderSearch model. A frame scopes a synchronous
/// read, never a later suggestion click. Only static labels leave the read.
pub(crate) unsafe fn retained_candidates(
    window: *mut c_void,
    app: *mut c_void,
    owned: &crate::native_entities::OwnedStrong,
    scanned: ModelEvidence,
) -> Option<Vec<&'static str>> {
    let read = OBSERVATION.get()?;
    let model = owned.as_raw();
    let current = || {
        header_owner(
            composer_lifecycle::window_key(window)?,
            mounted::current_frame(window, app)?,
            model,
            composer_lifecycle::model_evidence(model),
        )
    };
    let owner = header_owner(
        composer_lifecycle::window_key(window)?,
        mounted::current_frame(window, app)?,
        model,
        scanned,
    )?;
    if !can_read_header() || current() != Some(owner) {
        return None;
    }
    // Never enter native code from the text borrow. All tokenization
    // completes inside the lease and the actual owner is checked again
    // immediately after the borrow ends.
    let items = unsafe {
        editor::with_caret(&read.metadata, owned, app, |text, caret| {
            items::candidates(&read.rules, owner, text, caret, || Some(owner))
        })
    }?;
    (can_read_header() && current() == Some(owner)).then_some(items)
}

/// Compare-only identity. A draw generation scopes synchronous candidates.
/// Applying a choice later also requires a fresh editor revision and caret.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct EditorOwner {
    pub(crate) window: u64,
    pub(crate) editor: u64,
    pub(crate) map: usize,
    pub(crate) generation: NonZeroU64,
}

#[derive(Clone, Copy)]
pub(crate) struct FilterToken<'a> {
    owner: EditorOwner,
    rule: &'static Filter,
    text: &'a str,
    after: &'a str,
}

impl<'a> FilterToken<'a> {
    pub(crate) fn rule(self) -> &'static Filter {
        self.rule
    }

    pub(crate) fn text(self) -> &'a str {
        self.text
    }
}

#[derive(Clone, Copy)]
pub(crate) struct AnswerToken<'a> {
    owner: EditorOwner,
    filter: &'static Filter,
    text: &'a str,
}

impl<'a> AnswerToken<'a> {
    pub(crate) fn answer_type(self) -> &'static str {
        self.filter.answer_type
    }

    pub(crate) fn text(self) -> &'a str {
        self.text
    }
}

pub(crate) enum EditorToken<'a, Stock> {
    Stock(Stock),
    Custom(AnswerToken<'a>),
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum QueryTerm<'a, Stock> {
    Stock(Stock),
    Custom(QueryField<'a>),
}

pub(crate) struct Handoff {
    enabled_at_startup: bool,
}

impl Handoff {
    /// BetterSearch installs its source rules only at startup.
    pub(crate) fn at_startup() -> Self {
        Self {
            enabled_at_startup: crate::config::active_profile(ID).is_some(),
        }
    }

    /// Match only at the host tokenizer's current cursor. The suffix stays
    /// with the editor and can contain stock tokens or free text.
    pub(crate) fn filter_at<'a>(
        &self,
        expected: EditorOwner,
        input: &'a str,
        current_owner: impl FnOnce() -> Option<EditorOwner>,
    ) -> Option<(FilterToken<'a>, &'a str)> {
        if !self.enabled_at_startup {
            return None;
        }
        let (rule, rest) = match_filter(input)?;
        (current_owner() == Some(expected)).then_some((
            FilterToken {
                owner: expected,
                rule,
                text: &input[..input.len() - rest.len()],
                after: rest,
            },
            rest,
        ))
    }

    /// Only the matching filter supplies its answer tokenizer.
    pub(crate) fn answer_at<'a>(
        &self,
        filter: FilterToken<'a>,
        current_owner: impl FnOnce() -> Option<EditorOwner>,
    ) -> Option<(AnswerToken<'a>, &'a str)> {
        if !self.enabled_at_startup || current_owner() != Some(filter.owner) {
            return None;
        }
        let text = filter.rule().match_answer(filter.after)?;
        Some((
            AnswerToken {
                owner: filter.owner,
                filter: filter.rule(),
                text,
            },
            &filter.after[text.len()..],
        ))
    }

    /// The caller merges these eligible contributions beside stock entries.
    pub(crate) fn filter_suggestions(
        &self,
        expected: EditorOwner,
        current_owner: impl FnOnce() -> Option<EditorOwner>,
    ) -> &'static [Filter] {
        if self.enabled_at_startup && current_owner() == Some(expected) {
            FILTERS
        } else {
            &[]
        }
    }

    pub(crate) fn answer_suggestions(
        &self,
        filter: FilterToken<'_>,
        query: &str,
        limit: isize,
        current_owner: impl FnOnce() -> Option<EditorOwner>,
    ) -> Vec<&'static str> {
        if self.enabled_at_startup && current_owner() == Some(filter.owner) {
            filter.rule().completions(query, limit)
        } else {
            Vec::new()
        }
    }

    /// Hand off one scoped batch to a local recorder. Stock data moves
    /// through unchanged and in order. Collection and deduplication are host policy.
    pub(crate) fn record_query<'a, Stock>(
        &self,
        expected: EditorOwner,
        tokens: impl IntoIterator<Item = EditorToken<'a, Stock>>,
        current_owner: impl FnOnce() -> Option<EditorOwner>,
        record: impl FnOnce(Vec<QueryTerm<'a, Stock>>),
    ) -> bool {
        let mut terms = Vec::new();
        for token in tokens {
            match token {
                EditorToken::Stock(stock) => terms.push(QueryTerm::Stock(stock)),
                EditorToken::Custom(_) if !self.enabled_at_startup => {}
                EditorToken::Custom(answer) => {
                    if answer.owner != expected {
                        return false;
                    }
                    let Some(field) = project_custom(true, answer.answer_type(), answer.text())
                    else {
                        return false;
                    };
                    terms.push(QueryTerm::Custom(field));
                }
            }
        }
        if current_owner() != Some(expected) {
            return false;
        }
        record(terms);
        true
    }
}

#[cfg(test)]
#[path = "better_search/tests.rs"]
mod tests;
