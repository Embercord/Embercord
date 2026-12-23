//! Shared authorization for retained local history and the current sent message.
use super::{OperationError, OperationResult};
use crate::message_click_diagnostics::{Stage, record};
use embercord_features::message_logger::{OptionalSnowflake, UpdateMetadata};
use std::num::NonZeroU64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Row {
    pub channel: u64,
    pub id: u64,
    pub author: u64,
}

#[derive(Clone, Copy)]
pub(super) enum Permission {
    Author,
    Moderator,
    UserInstall(NonZeroU64),
}

/// Run at both the click and the queued clear. An omitted guild may be
/// supplied by the live channel, but a conflicting cached scope is stale.
pub(super) fn authorize_retained(
    account: NonZeroU64,
    guild: Option<u64>,
    metadata: UpdateMetadata,
    manage: impl FnOnce(u64) -> Option<bool>,
) -> bool {
    if guild == Some(0)
        || match metadata.guild {
            OptionalSnowflake::Missing => false,
            OptionalSnowflake::Null => guild.is_some(),
            OptionalSnowflake::Id(id) => guild != Some(id.get()),
        }
    {
        return false;
    }
    let author = match metadata.author {
        OptionalSnowflake::Id(id) => Some(id.get()),
        _ => None,
    };
    authorize(
        account.get(),
        author,
        || guild.and_then(manage),
        || metadata.user_app_owner,
    )
    .is_some()
}

/// Only current, positive Manage Messages evidence qualifies. An unavailable
/// permission cache still permits an independently proven user installation.
pub(super) fn authorize(
    account: u64,
    author: Option<u64>,
    manage: impl FnOnce() -> Option<bool>,
    owner: impl FnOnce() -> Option<NonZeroU64>,
) -> Option<Permission> {
    let account = NonZeroU64::new(account)?;
    if author == Some(account.get()) {
        Some(Permission::Author)
    } else if manage() == Some(true) {
        Some(Permission::Moderator)
    } else {
        owner()
            .filter(|id| *id == account)
            .map(Permission::UserInstall)
    }
}

impl Permission {
    pub(super) fn finish(
        self,
        canonical: Row,
        rendered: Row,
        visible_owner: impl FnOnce() -> Option<NonZeroU64>,
        guarded: bool,
        request: impl FnOnce(u64, u64) -> Result<OperationResult, OperationError>,
    ) -> Result<OperationResult, OperationError> {
        if canonical != rendered
            || canonical.channel == 0
            || canonical.id == 0
            || canonical.author == 0
            || matches!(self, Self::UserInstall(id) if visible_owner() != Some(id))
        {
            return Err(OperationError::RenderedMessageChanged);
        }
        record(Stage::RenderedSnapshotFound);
        if guarded {
            #[cfg(feature = "native-development-hooks")]
            if crate::message_click_diagnostics::review_requested() {
                record(match self {
                    Self::Author => Stage::ReviewedAuthor,
                    Self::Moderator => Stage::ReviewedModerator,
                    Self::UserInstall(_) => Stage::ReviewedUserInstall,
                });
            } else {
                record(Stage::DeleteFixtureAccepted);
            }
            return Ok(OperationResult::Ignored);
        }
        request(canonical.channel, canonical.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{input, message_click_runtime};
    use embercord_features::message_click_actions::{Action, Click, Options, State};

    #[test]
    fn retained_moderation_rechecks_the_current_guild_and_permission() {
        let account = NonZeroU64::new(17).unwrap();
        let other = UpdateMetadata {
            guild: OptionalSnowflake::Id(NonZeroU64::new(51).unwrap()),
            author: OptionalSnowflake::Id(NonZeroU64::new(23).unwrap()),
            ..Default::default()
        };
        let check = |permission| {
            authorize_retained(account, Some(51), other, |guild| {
                assert_eq!(guild, 51);
                permission
            })
        };
        assert!(check(Some(true)));
        assert!(!check(Some(false)));
        assert!(!check(None));
        for selected in [None, Some(0), Some(52)] {
            assert!(!authorize_retained(account, selected, other, |_| {
                panic!("stale guild consulted")
            }));
        }
        let dm = UpdateMetadata {
            guild: OptionalSnowflake::Null,
            ..other
        };
        assert!(!authorize_retained(account, None, dm, |_| panic!(
            "DM moderation"
        )));
        assert!(!authorize_retained(account, Some(51), dm, |_| Some(true)));
        let omitted = UpdateMetadata {
            guild: OptionalSnowflake::Missing,
            ..other
        };
        assert!(authorize_retained(account, Some(51), omitted, |id| Some(
            id == 51
        )));
    }

    #[test]
    fn retained_author_and_install_require_consistent_channel_evidence() {
        let account = NonZeroU64::new(17).unwrap();
        for metadata in [
            UpdateMetadata {
                author: OptionalSnowflake::Id(account),
                ..Default::default()
            },
            UpdateMetadata {
                user_app_owner: Some(account),
                ..Default::default()
            },
        ] {
            assert!(authorize_retained(account, None, metadata, |_| panic!(
                "DM moderation"
            )));
            let stale = UpdateMetadata {
                guild: OptionalSnowflake::Id(NonZeroU64::MIN),
                ..metadata
            };
            assert!(!authorize_retained(account, None, stale, |_| None));
            assert!(!authorize_retained(account, Some(2), stale, |_| Some(true)));
        }
    }

    #[test]
    fn held_completed_click_checks_current_authority_and_only_calls_a_local_recorder() {
        let mut state = State::default();
        let options = Options::default();
        let click = Click {
            count: 1,
            ctrl: false,
            shift: false,
        };
        assert!(!state.may_handle_click(options, click));
        message_click_runtime::apply_key(&mut state, input::Event::BackspaceDown);
        assert!(state.may_handle_click(options, click));
        assert!(!state.may_handle_reply_edit(options, Click { count: 2, ..click }));
        let me = NonZeroU64::new(17);
        let row = Row {
            channel: 71,
            id: 101,
            author: 23,
        };
        let mut calls = Vec::new();
        for (author, manage, owner) in [(17, None, None), (23, Some(true), None), (23, None, me)] {
            let row = Row { author, ..row };
            let grant = authorize(17, Some(author), || manage, || owner).unwrap();
            let result = grant
                .finish(
                    row,
                    row,
                    || owner,
                    false,
                    |channel, id| {
                        calls.push((channel, id));
                        Ok(OperationResult::Requested(Action::Delete))
                    },
                )
                .unwrap();
            assert!(result.prevents_default());
            let guarded = grant
                .finish(row, row, || owner, true, |_, _| panic!("guarded dispatch"))
                .unwrap();
            assert_eq!(guarded, OperationResult::Ignored);
            assert!(!guarded.prevents_default());
        }
        assert_eq!(calls, [(71, 101); 3]);
        message_click_runtime::apply_key(&mut state, input::Event::BackspaceUp);
        assert!(!state.may_handle_click(options, click));
        message_click_runtime::apply_key(&mut state, input::Event::BackspaceDown);
        message_click_runtime::apply_key(&mut state, input::Event::FocusLost);
        assert!(!state.may_handle_click(options, click));
    }

    #[test]
    fn projected_moderator_and_app_grants_reach_only_the_selected_recording_service() {
        use crate::{
            message::official_policy_projection_tests::projected_owner,
            message_actions::operations::tests::with_delete_recorder,
            message_policy_official::tests::recorded_manage,
        };
        let account = 23; // The fixture's guild installation also has this ID.
        let selected = Row {
            channel: 17,
            id: 41,
            author: 51,
        };
        let mut keys = State::default();
        let options = Options::default();
        let click = Click {
            count: 1,
            ctrl: false,
            shift: false,
        };
        message_click_runtime::apply_key(&mut keys, input::Event::BackspaceDown);
        let calls = with_delete_recorder(|request| {
            let run = |keys: &State,
                       grant,
                       stale,
                       user,
                       visible_user,
                       visible: Row,
                       guarded,
                       request: &mut dyn FnMut(
                u64,
                u64,
            )
                -> Result<OperationResult, OperationError>| {
                if !keys.may_handle_click(options, click) {
                    return Ok(OperationResult::Ignored);
                }
                let canonical = projected_owner(user, true);
                let OptionalSnowflake::Id(author) = canonical.author else {
                    panic!("fixture must project its canonical author")
                };
                assert_eq!(author.get(), selected.author);
                let Some(permission) = authorize(
                    account,
                    Some(author.get()),
                    || recorded_manage(selected.channel, grant, stale),
                    || canonical.user_app_owner,
                ) else {
                    return Ok(OperationResult::Ignored);
                };
                permission.finish(
                    selected,
                    visible,
                    || projected_owner(visible_user, true).user_app_owner,
                    guarded,
                    request,
                )
            };
            let own = Some(account);
            let other = Some(42);
            let accepted = Ok(OperationResult::Requested(Action::Delete));
            let ignored = Ok(OperationResult::Ignored);
            let changed = Err(OperationError::RenderedMessageChanged);
            assert_eq!(
                run(&keys, true, false, other, other, selected, false, request),
                accepted
            );
            assert_eq!(
                run(&keys, false, false, own, own, selected, false, request),
                accepted
            );
            assert_eq!(
                run(&keys, true, true, other, other, selected, false, request),
                ignored
            );
            assert_eq!(
                run(&keys, false, false, other, other, selected, false, request),
                ignored
            );
            assert_eq!(
                run(&keys, false, false, own, other, selected, false, request),
                changed
            );
            let neighbor = Row {
                id: selected.id + 1,
                ..selected
            };
            assert_eq!(
                run(&keys, true, false, None, None, neighbor, false, request),
                changed
            );
            assert_eq!(
                run(&keys, true, false, None, None, selected, true, request),
                ignored
            );
            message_click_runtime::apply_key(&mut keys, input::Event::BackspaceUp);
            assert_eq!(
                run(&keys, true, false, None, None, selected, false, request),
                ignored
            );
            message_click_runtime::apply_key(&mut keys, input::Event::BackspaceDown);
            message_click_runtime::apply_key(&mut keys, input::Event::FocusLost);
            assert_eq!(
                run(&keys, false, false, own, own, selected, false, request),
                ignored
            );
        });
        assert_eq!(calls, [(17, 41, true); 2]);
    }

    #[test]
    fn unavailable_or_changed_evidence_denies_dispatch() {
        let me = NonZeroU64::new(17);
        assert!(authorize(0, Some(0), || Some(true), || me).is_none());
        for manage in [None, Some(false)] {
            assert!(authorize(17, Some(23), || manage, || NonZeroU64::new(23)).is_none());
        }
        let grant = authorize(17, Some(23), || None, || me).unwrap();
        let row = Row {
            channel: 71,
            id: 101,
            author: 23,
        };
        for (visible, owner) in [
            (Row { channel: 72, ..row }, me),
            (Row { id: 102, ..row }, me),
            (Row { author: 17, ..row }, me),
            (row, NonZeroU64::new(23)),
            (row, None),
        ] {
            assert_eq!(
                grant.finish(
                    row,
                    visible,
                    || owner,
                    false,
                    |_, _| panic!("stale dispatch")
                ),
                Err(OperationError::RenderedMessageChanged)
            );
        }
    }
}
