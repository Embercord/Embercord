//! Behavior port of Vencord's MessageClickActions, copyright (c) 2023 Vendicated and contributors.
//! GPL-3.0-or-later. Native input, permissions and composer dispatch remain the adapter's job.

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub enable_delete_on_click: bool,
    pub enable_double_click_to_edit: bool,
    pub enable_double_click_to_reply: bool,
    pub require_modifier: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            enable_delete_on_click: true,
            enable_double_click_to_edit: true,
            enable_double_click_to_reply: true,
            require_modifier: false,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Message {
    pub is_me: bool,
    pub is_self_invoked_user_app: bool,
    pub deleted: bool,
    pub sent: bool,
    pub editing: bool,
    pub replyable: bool,
    pub ephemeral: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Channel {
    pub is_guild: bool,
    pub can_send_messages: bool,
    pub can_manage_messages: bool,
}

/// Inputs for the ordinary reply/edit branch. A native adapter need not invent deleted-message
/// or user-install ownership facts when it does not expose the separate delete branch.
#[derive(Clone, Copy, Debug)]
pub enum ReplyEditTarget {
    Own { sent: bool, editing: bool },
    Other { replyable: bool, ephemeral: bool },
}
#[derive(Clone, Copy, Debug)]
pub struct ReplyEditChannel {
    pub is_guild: bool,
    pub can_send_messages: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct Click {
    pub count: u32,
    pub ctrl: bool,
    pub shift: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Edit,
    Reply {
        should_mention: bool,
        show_mention_toggle: bool,
    },
    Delete,
    DeleteLoggedMessage,
}

impl Action {
    /// The original plugin prevents the click's default action for edits and deletes, not replies.
    pub const fn prevents_default(self) -> bool {
        !matches!(self, Self::Reply { .. })
    }
}

#[derive(Clone, Copy, Default)]
pub struct State {
    delete_pressed: bool,
}

impl State {
    /// Reject clicks that cannot request any action before a native adapter reads message state.
    /// Held Backspace still owns the whole click when its delete option is disabled.
    pub fn may_handle_click(&self, options: Options, event: Click) -> bool {
        if self.delete_pressed {
            return self.wants_delete(options.enable_delete_on_click);
        }
        event.count >= 2
            && (!options.require_modifier || event.ctrl || event.shift)
            && (options.enable_double_click_to_edit || options.enable_double_click_to_reply)
    }

    pub fn may_handle_reply_edit(&self, options: Options, event: Click) -> bool {
        !self.delete_pressed && self.may_handle_click(options, event)
    }

    pub fn wants_delete(&self, enabled: bool) -> bool {
        self.delete_pressed && enabled
    }

    pub fn backspace_down(&mut self) {
        self.delete_pressed = true;
    }
    pub fn backspace_up(&mut self) {
        self.delete_pressed = false;
    }
    pub fn focus_changed(&mut self, focused: bool) {
        if !focused {
            self.delete_pressed = false;
        }
    }

    /// `no_reply_mention` is supplied only while that separate plugin is enabled. It receives the
    /// same shift argument as Vencord's `NoReplyMention.shouldMention`.
    pub fn click(
        &self,
        options: Options,
        message: Message,
        channel: Channel,
        event: Click,
        no_reply_mention: Option<&dyn Fn(bool) -> bool>,
    ) -> Option<Action> {
        if !self.may_handle_click(options, event) {
            return None;
        }
        if self.delete_pressed {
            if may_delete(
                message.is_me,
                message.is_self_invoked_user_app,
                channel.can_manage_messages,
            ) {
                return Some(if message.deleted {
                    Action::DeleteLoggedMessage
                } else {
                    Action::Delete
                });
            }
            return None;
        }
        if message.deleted {
            return None;
        }
        let target = if message.is_me {
            ReplyEditTarget::Own {
                sent: message.sent,
                editing: message.editing,
            }
        } else {
            ReplyEditTarget::Other {
                replyable: message.replyable,
                ephemeral: message.ephemeral,
            }
        };
        self.reply_edit(
            options,
            target,
            ReplyEditChannel {
                is_guild: channel.is_guild,
                can_send_messages: channel.can_send_messages,
            },
            event,
            no_reply_mention,
        )
    }

    /// The caller has established canonical live membership. Held Backspace retains precedence
    /// even when this particular native adapter has no validated deletion operation.
    pub fn reply_edit(
        &self,
        options: Options,
        target: ReplyEditTarget,
        channel: ReplyEditChannel,
        event: Click,
        no_reply_mention: Option<&dyn Fn(bool) -> bool>,
    ) -> Option<Action> {
        if !self.may_handle_reply_edit(options, event)
            || (channel.is_guild && !channel.can_send_messages)
        {
            return None;
        }
        match target {
            ReplyEditTarget::Own { sent, editing } => {
                return (options.enable_double_click_to_edit && !editing && sent)
                    .then_some(Action::Edit);
            }
            ReplyEditTarget::Other {
                replyable,
                ephemeral,
            } if !options.enable_double_click_to_reply || !replyable || ephemeral => return None,
            ReplyEditTarget::Other { .. } => {}
        }
        let shifted = event.shift && !options.require_modifier;
        Some(Action::Reply {
            should_mention: no_reply_mention
                .map_or(!shifted, |should_mention| should_mention(shifted)),
            show_mention_toggle: channel.is_guild,
        })
    }
}

pub fn may_delete(is_me: bool, is_self_invoked_user_app: bool, can_manage_messages: bool) -> bool {
    is_me || is_self_invoked_user_app || can_manage_messages
}

#[cfg(test)]
mod tests {
    use super::*;
    const MESSAGE: Message = Message {
        is_me: false,
        is_self_invoked_user_app: false,
        deleted: false,
        sent: true,
        editing: false,
        replyable: true,
        ephemeral: false,
    };
    const GUILD: Channel = Channel {
        is_guild: true,
        can_send_messages: true,
        can_manage_messages: false,
    };
    const DOUBLE: Click = Click {
        count: 2,
        ctrl: false,
        shift: false,
    };

    #[test]
    fn replies_and_edits_have_the_original_default_action_semantics() {
        let state = State::default();
        let reply = state
            .click(Options::default(), MESSAGE, GUILD, DOUBLE, None)
            .unwrap();
        assert_eq!(
            reply,
            Action::Reply {
                should_mention: true,
                show_mention_toggle: true
            }
        );
        assert!(!reply.prevents_default());
        let edit = state
            .click(
                Options::default(),
                Message {
                    is_me: true,
                    ..MESSAGE
                },
                GUILD,
                DOUBLE,
                None,
            )
            .unwrap();
        assert_eq!(edit, Action::Edit);
        assert!(edit.prevents_default());
    }

    #[test]
    fn held_backspace_takes_precedence_even_when_delete_is_disabled() {
        let mut state = State::default();
        state.backspace_down();
        assert_eq!(
            state.click(
                Options {
                    enable_delete_on_click: false,
                    ..Options::default()
                },
                MESSAGE,
                GUILD,
                DOUBLE,
                None
            ),
            None
        );
        state.backspace_up();
        assert!(matches!(
            state.click(Options::default(), MESSAGE, GUILD, DOUBLE, None),
            Some(Action::Reply { .. })
        ));
    }

    #[test]
    fn narrow_reply_edit_keeps_delete_precedence_and_guild_permission_for_own_edit() {
        let mut state = State::default();
        let own = ReplyEditTarget::Own {
            sent: true,
            editing: false,
        };
        let dm = ReplyEditChannel {
            is_guild: false,
            can_send_messages: false,
        };
        assert_eq!(
            state.reply_edit(Options::default(), own, dm, DOUBLE, None),
            Some(Action::Edit)
        );
        let guild = ReplyEditChannel {
            is_guild: true,
            can_send_messages: false,
        };
        assert_eq!(
            state.reply_edit(Options::default(), own, guild, DOUBLE, None),
            None
        );
        state.backspace_down();
        assert!(!state.may_handle_reply_edit(Options::default(), DOUBLE));
        assert_eq!(
            state.reply_edit(Options::default(), own, dm, DOUBLE, None),
            None
        );
        state.backspace_up();
        assert_eq!(
            state.reply_edit(Options::default(), own, dm, DOUBLE, None),
            Some(Action::Edit)
        );
    }

    #[test]
    fn focus_loss_resets_held_delete_state() {
        let mut state = State::default();
        state.backspace_down();
        state.focus_changed(false);
        state.focus_changed(true);
        assert!(matches!(
            state.click(
                Options::default(),
                Message {
                    is_me: true,
                    ..MESSAGE
                },
                GUILD,
                DOUBLE,
                None
            ),
            Some(Action::Edit)
        ));
    }

    #[test]
    fn delete_checks_authorship_permissions_and_self_invoked_user_apps() {
        let mut state = State::default();
        state.backspace_down();
        assert_eq!(
            state.click(Options::default(), MESSAGE, GUILD, DOUBLE, None),
            None
        );
        for (message, channel) in [
            (
                Message {
                    is_me: true,
                    ..MESSAGE
                },
                GUILD,
            ),
            (
                MESSAGE,
                Channel {
                    can_manage_messages: true,
                    ..GUILD
                },
            ),
            (
                Message {
                    is_self_invoked_user_app: true,
                    ..MESSAGE
                },
                GUILD,
            ),
        ] {
            assert_eq!(
                state.click(
                    Options::default(),
                    message,
                    channel,
                    Click { count: 1, ..DOUBLE },
                    None
                ),
                Some(Action::Delete)
            );
            assert_eq!(
                state.click(
                    Options::default(),
                    Message {
                        deleted: true,
                        ..message
                    },
                    channel,
                    DOUBLE,
                    None
                ),
                Some(Action::DeleteLoggedMessage)
            );
        }
        assert!(Action::Delete.prevents_default());
        assert!(Action::DeleteLoggedMessage.prevents_default());
    }

    #[test]
    fn single_click_and_missing_guild_send_permission_do_nothing() {
        let state = State::default();
        assert_eq!(
            state.click(
                Options::default(),
                MESSAGE,
                GUILD,
                Click { count: 1, ..DOUBLE },
                None
            ),
            None
        );
        assert_eq!(
            state.click(
                Options::default(),
                MESSAGE,
                Channel {
                    can_send_messages: false,
                    ..GUILD
                },
                DOUBLE,
                None
            ),
            None
        );
        assert_eq!(
            state.click(
                Options::default(),
                MESSAGE,
                Channel {
                    is_guild: false,
                    can_send_messages: false,
                    ..GUILD
                },
                DOUBLE,
                None
            ),
            Some(Action::Reply {
                should_mention: true,
                show_mention_toggle: false
            })
        );
    }

    #[test]
    fn refuses_deleted_nonreplyable_ephemeral_or_disabled_replies() {
        let state = State::default();
        for message in [
            Message {
                deleted: true,
                ..MESSAGE
            },
            Message {
                replyable: false,
                ..MESSAGE
            },
            Message {
                ephemeral: true,
                ..MESSAGE
            },
        ] {
            assert_eq!(
                state.click(Options::default(), message, GUILD, DOUBLE, None),
                None
            );
        }
        assert_eq!(
            state.click(
                Options {
                    enable_double_click_to_reply: false,
                    ..Options::default()
                },
                MESSAGE,
                GUILD,
                DOUBLE,
                None
            ),
            None
        );
    }

    #[test]
    fn edits_require_an_own_sent_message_that_is_not_already_being_edited() {
        let state = State::default();
        let own = Message {
            is_me: true,
            ..MESSAGE
        };
        for message in [
            Message { sent: false, ..own },
            Message {
                editing: true,
                ..own
            },
            Message {
                deleted: true,
                ..own
            },
        ] {
            assert_eq!(
                state.click(Options::default(), message, GUILD, DOUBLE, None),
                None
            );
        }
        assert_eq!(
            state.click(
                Options {
                    enable_double_click_to_edit: false,
                    ..Options::default()
                },
                own,
                GUILD,
                DOUBLE,
                None
            ),
            None
        );
    }

    #[test]
    fn shift_suppresses_mentions_unless_it_is_the_required_modifier() {
        let state = State::default();
        let shift = Click {
            shift: true,
            ..DOUBLE
        };
        assert_eq!(
            state.click(Options::default(), MESSAGE, GUILD, shift, None),
            Some(Action::Reply {
                should_mention: false,
                show_mention_toggle: true
            })
        );
        let options = Options {
            require_modifier: true,
            ..Options::default()
        };
        assert_eq!(state.click(options, MESSAGE, GUILD, DOUBLE, None), None);
        assert_eq!(
            state.click(options, MESSAGE, GUILD, shift, None),
            Some(Action::Reply {
                should_mention: true,
                show_mention_toggle: true
            })
        );
        assert!(
            state
                .click(
                    options,
                    MESSAGE,
                    GUILD,
                    Click {
                        ctrl: true,
                        ..DOUBLE
                    },
                    None
                )
                .is_some()
        );
    }

    #[test]
    fn delegates_mention_behavior_only_for_eligible_replies() {
        let state = State::default();
        let calls = std::cell::RefCell::new(Vec::new());
        let mention = |shift: bool| {
            calls.borrow_mut().push(shift);
            false
        };
        assert_eq!(
            state.click(Options::default(), MESSAGE, GUILD, DOUBLE, Some(&mention)),
            Some(Action::Reply {
                should_mention: false,
                show_mention_toggle: true
            })
        );
        state.click(
            Options::default(),
            MESSAGE,
            GUILD,
            Click {
                shift: true,
                ..DOUBLE
            },
            Some(&mention),
        );
        state.click(
            Options {
                require_modifier: true,
                ..Options::default()
            },
            MESSAGE,
            GUILD,
            Click {
                shift: true,
                ..DOUBLE
            },
            Some(&mention),
        );
        state.click(
            Options::default(),
            Message {
                is_me: true,
                ..MESSAGE
            },
            GUILD,
            DOUBLE,
            Some(&mention),
        );
        state.click(
            Options::default(),
            Message {
                ephemeral: true,
                ..MESSAGE
            },
            GUILD,
            DOUBLE,
            Some(&mention),
        );
        assert_eq!(*calls.borrow(), [false, true, false]);
    }
}
