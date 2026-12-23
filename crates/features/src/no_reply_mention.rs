//! Behavior port of Vencord NoReplyMention (2022, Vendicated and contributors, GPL-3.0-or-later).
//! The native adapter supplies live guild roles; this module does not access Discord or the disk.

#[derive(Clone, Copy, Debug)]
pub struct Options<'a> {
    pub user_list: &'a str,
    pub role_list: &'a str,
    pub should_ping_listed: bool,
    pub inverse_shift_reply: bool,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Self {
            user_list: "1234567890123445,1234567890123445",
            role_list: "1234567890123445,1234567890123445",
            should_ping_listed: true,
            inverse_shift_reply: false,
        }
    }
}

/// Preserve the source's String.includes semantics, including substring matches. Tokenizing the
/// displayed comma/space lists would change existing behavior. Fetch roles only when needed.
pub fn should_mention<'a, I: IntoIterator<Item = &'a str>>(
    options: Options<'_>,
    author_id: &str,
    is_guild: bool,
    holding_shift: bool,
    author_roles: impl FnOnce() -> I,
) -> bool {
    let listed = options.user_list.contains(author_id)
        || (is_guild
            && author_roles()
                .into_iter()
                .any(|role| options.role_list.contains(role)));
    let exempt = if options.should_ping_listed {
        listed
    } else {
        !listed
    };
    if options.inverse_shift_reply {
        holding_shift != exempt
    } else {
        !holding_shift && exempt
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_all_behavior_and_shift_combinations() {
        // Rows: ping-listed, inverse-shift, listed, shift, expected.
        let cases = [
            (true, false, false, false, false),
            (true, false, false, true, false),
            (true, false, true, false, true),
            (true, false, true, true, false),
            (false, false, false, false, true),
            (false, false, false, true, false),
            (false, false, true, false, false),
            (false, false, true, true, false),
            (true, true, false, false, false),
            (true, true, false, true, true),
            (true, true, true, false, true),
            (true, true, true, true, false),
            (false, true, false, false, true),
            (false, true, false, true, false),
            (false, true, true, false, false),
            (false, true, true, true, true),
        ];
        for (should_ping_listed, inverse_shift_reply, listed, shift, expected) in cases {
            let options = Options {
                user_list: if listed { "alice" } else { "" },
                role_list: "",
                should_ping_listed,
                inverse_shift_reply,
            };
            assert_eq!(
                should_mention(options, "alice", false, shift, || []),
                expected,
                "{cases:?}"
            );
        }
    }

    #[test]
    fn skips_role_lookup_for_direct_messages_and_listed_users() {
        let options = Options {
            user_list: "alice",
            ..Default::default()
        };
        assert!(should_mention(options, "alice", true, false, || {
            panic!("listed user must not trigger a guild-role lookup");
            #[expect(unreachable_code)]
            []
        }));
        assert!(!should_mention(options, "bob", false, false, || {
            panic!("direct message must not trigger a guild-role lookup");
            #[expect(unreachable_code)]
            []
        }));
    }

    #[test]
    fn guild_roles_and_substring_membership_match_original_behavior() {
        let options = Options {
            user_list: "prefix-123-suffix",
            role_list: " 777,888 ",
            ..Default::default()
        };
        assert!(should_mention(options, "123", false, false, || []));
        assert!(should_mention(options, "456", true, false, || [
            "no-match", "77"
        ]));
        assert!(!should_mention(options, "456", false, false, || ["777"]));
    }
}
