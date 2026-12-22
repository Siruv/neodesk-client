//! Two kinds of caller name the server gives, kept apart (#673).
//!
//! - A vouched caller ([`super::Helper`]): the server confirmed the caller
//!   before it got in (quick support A271, unattended access A279), and
//!   the app acts on that. The caller may be let in by click or without
//!   Allow, the scam warning stays away, and privacy mode and blocking
//!   input keep their defaults ([`super::scam_guard`]).
//! - A named caller ([`NamedCaller`]): the caller got in with the device
//!   password, and the server only says afterwards who it is
//!   (`POST /api/nd/session/caller`, [`super::password_caller`]). The
//!   connection window shows that name instead of "Someone unknown", and
//!   nothing else changes: for everything that asks whether the server
//!   vouched, a named caller counts as nobody vouched.
//!
//! The connection keeps the two in different fields of different types, and
//! [`shown`] is the one place that turns either into what the window
//! shows.
//!
//! This file uses nothing but std, so its tests also run on their own:
//! `rustc --edition 2021 --test src/onboard/named_caller.rs`.

/// How the named caller connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// The browser viewer of the web console.
    Console,
    /// NeoDesk Desktop signed in to NeoDesk.
    Desktop,
}

impl Via {
    /// The server's `via`; anything but "desktop" is the web console, as
    /// for a vouched caller.
    pub fn of(via: &str) -> Self {
        if via == "desktop" {
            Via::Desktop
        } else {
            Via::Console
        }
    }

    pub fn wire(self) -> &'static str {
        match self {
            Via::Console => "console",
            Via::Desktop => "desktop",
        }
    }
}

/// A caller let in with the device password whom the server named
/// afterwards. Never a vouched caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedCaller {
    pub name: String,
    /// The console account's picture as a data URL, when it has one.
    pub avatar: Option<String>,
    pub via: Via,
}

/// What the connection window gets about a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub name: String,
    pub avatar: String,
    /// The server vouched for the caller.
    pub vouched: bool,
    /// How a named caller connected ("console" or "desktop"); empty for any
    /// other caller.
    pub named_via: String,
}

/// Whether a login that waits for the person's Allow, without a password,
/// asks the server who the caller is (the full client under ask_always,
/// the Companion's click only login). No when the server vouched already
/// (the vouched name is the one shown), when this connection asked
/// already, in a Get help session (the one-time password names the
/// supporter) and when the API address is not HTTPS. The answer is only
/// ever a [`NamedCaller`]: the login still waits for the click.
pub fn may_name_before_allow(
    vouched: bool,
    asked_already: bool,
    support_session: bool,
    api_https: bool,
) -> bool {
    !vouched && !asked_already && !support_session && api_https
}

/// What the window shows: the vouched caller's name and picture when the
/// server vouched (`vouched`), else a named caller's, else the caller's
/// own. Only `vouched` makes the result vouched.
pub fn shown(
    vouched: Option<(String, String)>,
    named: Option<&NamedCaller>,
    own_name: String,
    own_avatar: String,
) -> Shown {
    if let Some((name, avatar)) = vouched {
        return Shown {
            name,
            avatar,
            vouched: true,
            named_via: String::new(),
        };
    }
    match named.filter(|n| !n.name.trim().is_empty()) {
        Some(named) => Shown {
            name: named.name.clone(),
            avatar: named.avatar.clone().unwrap_or_default(),
            vouched: false,
            named_via: named.via.wire().to_owned(),
        },
        None => Shown {
            name: own_name,
            avatar: own_avatar,
            vouched: false,
            named_via: String::new(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn olga(via: Via) -> NamedCaller {
        NamedCaller {
            name: "Olga Operator".to_owned(),
            avatar: Some("data:image/png;base64,iVBORw0K".to_owned()),
            via,
        }
    }

    #[test]
    fn a_named_caller_is_shown_by_name_and_never_counts_as_vouched() {
        let shown = shown(
            None,
            Some(&olga(Via::Console)),
            "neodesk-web".to_owned(),
            String::new(),
        );
        assert_eq!(shown.name, "Olga Operator");
        assert_eq!(shown.avatar, "data:image/png;base64,iVBORw0K");
        assert_eq!(shown.named_via, "console");
        assert!(!shown.vouched, "a name the server gave after a password login is not a vouch");
    }

    #[test]
    fn a_vouched_caller_wins_over_a_named_one() {
        let shown = shown(
            Some(("Mara Jensen".to_owned(), String::new())),
            Some(&olga(Via::Desktop)),
            "x".to_owned(),
            String::new(),
        );
        assert_eq!(
            shown,
            Shown {
                name: "Mara Jensen".to_owned(),
                avatar: String::new(),
                vouched: true,
                named_via: String::new(),
            }
        );
    }

    #[test]
    fn without_a_name_the_window_says_what_it_says_today() {
        let own = |named: Option<&NamedCaller>| {
            shown(None, named, "Laptop".to_owned(), "own.png".to_owned())
        };
        let today = Shown {
            name: "Laptop".to_owned(),
            avatar: "own.png".to_owned(),
            vouched: false,
            named_via: String::new(),
        };
        assert_eq!(own(None), today);
        let blank = NamedCaller {
            name: " ".to_owned(),
            ..olga(Via::Console)
        };
        assert_eq!(own(Some(&blank)), today);
        assert_eq!(shown(None, Some(&olga(Via::Desktop)), String::new(), String::new()).named_via, "desktop");
    }

    #[test]
    fn a_login_waiting_for_allow_asks_for_a_name_only_when_nothing_else_names_it() {
        assert!(may_name_before_allow(false, false, false, true));
        assert!(!may_name_before_allow(true, false, false, true), "vouched already");
        assert!(!may_name_before_allow(false, true, false, true), "once per connection");
        assert!(!may_name_before_allow(false, false, true, true), "Get help session");
        assert!(!may_name_before_allow(false, false, false, false), "API address not HTTPS");
    }

    #[test]
    fn the_name_of_a_caller_waiting_for_allow_is_shown_and_vouches_for_nothing() {
        let waiting = shown(None, Some(&olga(Via::Console)), "x".to_owned(), String::new());
        assert_eq!(waiting.name, "Olga Operator");
        assert!(!waiting.vouched, "a name opens no way past Allow and changes no scam rule");
    }

    #[test]
    fn a_silent_server_or_an_empty_name_leaves_the_prompt_as_it_was() {
        let before = shown(None, None, "Laptop".to_owned(), "own.png".to_owned());
        let blank = NamedCaller { name: "\t ".to_owned(), ..olga(Via::Desktop) };
        let after = shown(None, Some(&blank), "Laptop".to_owned(), "own.png".to_owned());
        assert_eq!(before, after);
        assert_eq!(before.name, "Laptop");
        assert!(before.named_via.is_empty() && !before.vouched);
    }

    #[test]
    fn via_is_the_web_console_unless_it_says_desktop() {
        assert_eq!(Via::of("desktop"), Via::Desktop);
        assert_eq!(Via::of("console"), Via::Console);
        assert_eq!(Via::of(""), Via::Console);
    }
}
