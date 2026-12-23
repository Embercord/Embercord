#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Badge {
    pub id: &'static str,
    pub description: &'static str,
    pub icon: &'static str,
    pub link: Option<&'static str>,
}

const STAFF: Badge = Badge {
    id: "staff",
    description: "Discord Staff",
    icon: "5e74e9b61934fc1f67c65515d1f7e60d",
    link: Some("https://discord.com/company"),
};

const PREMIUM: Badge = Badge {
    id: "premium",
    description: "Subscriber",
    icon: "2ba85e8026a8614b640c2837bcdfe21b",
    link: Some("https://discord.com/settings/premium"),
};

const BADGES: &[(&str, Badge)] = &[
    (
        "active_developer",
        Badge {
            id: "active_developer",
            description: "Active Developer",
            icon: "6bdc42827a38498929a4920da12695d9",
            link: Some("https://support-dev.discord.com/hc/en-us/articles/10113997751447"),
        },
    ),
    (
        "bug_hunter_level_1",
        Badge {
            id: "bug_hunter_level_1",
            description: "Discord Bug Hunter",
            icon: "2717692c7dca7289b35297368a940dd0",
            link: Some("https://support.discord.com/hc/en-us/articles/360046057772-Discord-Bugs"),
        },
    ),
    (
        "bug_hunter_level_2",
        Badge {
            id: "bug_hunter_level_2",
            description: "Discord Bug Hunter",
            icon: "848f79194d4be5ff5f81505cbd0ce1e6",
            link: Some("https://support.discord.com/hc/en-us/articles/360046057772-Discord-Bugs"),
        },
    ),
    (
        "certified_moderator",
        Badge {
            id: "certified_moderator",
            description: "Moderator Programs Alumni",
            icon: "fee1624003e2fee35cb398e125dc479b",
            link: Some("https://discord.com/safety"),
        },
    ),
    ("discord_employee", STAFF),
    ("staff", STAFF),
    (
        "hypesquad",
        Badge {
            id: "hypesquad",
            description: "HypeSquad Events",
            icon: "bf01d1073931f921909045f3a39fd264",
            link: Some("https://discord.com/settings/hypesquad-online"),
        },
    ),
    (
        "hypesquad_online_house_1",
        Badge {
            id: "hypesquad_house_1",
            description: "HypeSquad Bravery",
            icon: "8a88d63823d8a71cd5e390baa45efa02",
            link: Some("https://discord.com/settings/hypesquad-online"),
        },
    ),
    (
        "hypesquad_online_house_2",
        Badge {
            id: "hypesquad_house_2",
            description: "HypeSquad Brilliance",
            icon: "011940fd013da3f7fb926e4a1cd2e618",
            link: Some("https://discord.com/settings/hypesquad-online"),
        },
    ),
    (
        "hypesquad_online_house_3",
        Badge {
            id: "hypesquad_house_3",
            description: "HypeSquad Balance",
            icon: "3aa41de486fa12454c3761e8e223442e",
            link: Some("https://discord.com/settings/hypesquad-online"),
        },
    ),
    (
        "partner",
        Badge {
            id: "partner",
            description: "Partnered Server Owner",
            icon: "3f9748e53446a137a052f3454e2de41e",
            link: Some("https://discord.com/partners"),
        },
    ),
    ("premium", PREMIUM),
    (
        "premium_early_supporter",
        Badge {
            id: "early_supporter",
            description: "Early Supporter",
            icon: "7060786766c9c840eb3019e725d2b358",
            link: Some("https://discord.com/settings/premium"),
        },
    ),
    (
        "verified_developer",
        Badge {
            id: "verified_developer",
            description: "Early Verified Bot Developer",
            icon: "6df5892e0f35b051f8b61eace34f4967",
            link: None,
        },
    ),
];

#[derive(Default, Debug, Eq, PartialEq)]
pub struct ProfileFields {
    pub accent_color: Option<u32>,
    pub banner: Option<String>,
    pub premium_type: Option<u8>,
}

#[derive(Default)]
pub struct RawProfile {
    pub fields: ProfileFields,
    pub bot: bool,
    pub avatar: Option<String>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Projection {
    pub fields: ProfileFields,
    pub badges: Vec<Badge>,
}

/// Exposed response fields and set numeric host flags are display data.
pub fn project_profile<'a>(
    profile: RawProfile,
    set_numeric_flags: impl IntoIterator<Item = &'a str>,
) -> Projection {
    let mut badges: Vec<_> = set_numeric_flags
        .into_iter()
        .filter_map(|flag| {
            BADGES
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(flag))
                .map(|(_, badge)| *badge)
        })
        .collect();
    let premium = profile.fields.premium_type.is_some_and(|kind| kind != 0);
    let has_banner = profile
        .fields
        .banner
        .as_ref()
        .is_some_and(|banner| !banner.is_empty());
    let animated_avatar = profile
        .avatar
        .as_ref()
        .is_some_and(|avatar| avatar.starts_with("a_"));
    if premium || (!profile.bot && (has_banner || animated_avatar)) {
        badges.push(PREMIUM);
    }
    Projection {
        fields: profile.fields,
        badges,
    }
}
