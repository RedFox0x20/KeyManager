//! The account for which a login is, and the question for its password.

use crate::session::{Client, SessionError, effective_settings};

/// An account on a server, as OpenSSH names it when it asks for the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginName {
    /// The user name there.
    pub user: String,
    /// The name or address of the server, or its alias for host keys.
    pub host: String,
}

/// How much of both names OpenSSH shows in its own question.
const SHOWN: (usize, usize) = (30, 128);

fn start(text: &str, length: usize) -> String {
    text.chars().take(length).collect()
}

impl LoginName {
    /// Understands the settings that `ssh -G` prints.
    fn parse(settings: &str) -> Option<Self> {
        let get = |name: &str| {
            let mut lines = settings.lines();
            lines.find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        };
        Some(Self {
            user: get("user")?.to_owned(),
            host: get("hostkeyalias").or_else(|| get("hostname"))?.to_owned(),
        })
    }

    /// Whether OpenSSH asks for the password of exactly this account. Questions of servers
    /// on the way, and for anything else such as a second factor or a new password, are not
    /// that.
    #[must_use]
    pub fn is_asked_for_password(&self, question: &str) -> bool {
        let Self { user, host } = self;
        let question = question.trim();
        let (shown_user, shown_host) = (start(user, SHOWN.0), start(host, SHOWN.1));
        if question == format!("{shown_user}@{shown_host}'s password:") {
            return true;
        }
        // Here the words after the account are those of the server.
        let asked = question.strip_prefix(&format!("({user}@{host}) "));
        asked.is_some_and(|asked| {
            let asked = asked.trim().to_lowercase();
            asked == "password:" || asked.starts_with("password for ") && asked.ends_with(':')
        })
    }
}

impl Client {
    /// Finds out to which account OpenSSH would log in. Connects nowhere, but `Match exec` in
    /// the configuration runs its program, as for every connection.
    ///
    /// # Errors
    /// Fails when a name is not usable or OpenSSH refuses its configuration.
    pub fn login_name(&self, host: &str) -> Result<LoginName, SessionError> {
        let settings = effective_settings(self.arguments(host)?).map_err(SessionError::Settings)?;
        LoginName::parse(&settings)
            .ok_or_else(|| SessionError::Settings("`ssh -G` did not name the account".to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_question_for_the_password_of_the_account_counts() {
        let login = LoginName {
            user: "me".to_owned(),
            host: "web.example.org".to_owned(),
        };
        for (question, expected) in [
            ("me@web.example.org's password: ", true),
            ("(me@web.example.org) Password: ", true),
            ("(me@web.example.org) Password for me@web:", true),
            // A server on the way, or another account.
            ("me@jump.example.org's password: ", false),
            ("(me@jump.example.org) Password: ", false),
            ("root@web.example.org's password: ", false),
            // Not the password that the user typed.
            ("(me@web.example.org) Verification code: ", false),
            ("(me@web.example.org) New password: ", false),
            ("Enter me@web.example.org's new password: ", false),
            ("Enter passphrase for key '/home/me/.ssh/id_web': ", false),
            ("Password:", false),
        ] {
            assert_eq!(
                login.is_asked_for_password(question),
                expected,
                "{question}"
            );
        }
    }

    #[test]
    fn long_names_are_recognised_as_openssh_shortens_them() {
        let login = LoginName {
            user: "u".repeat(40),
            host: "web".to_owned(),
        };
        let question = format!("{}@web's password: ", "u".repeat(30));
        assert!(login.is_asked_for_password(&question));
    }

    #[test]
    fn account_comes_from_the_configuration_unless_a_user_is_given() {
        if !km_testkit::have_tools(&["ssh"]) {
            return;
        }
        let sandbox = km_testkit::Sandbox::new();
        let text = "Host web\n  HostName web.example.org\n  User me\nHost b\n  HostKeyAlias c\n";
        let client = Client::with_config(sandbox.write("config", text));
        let name = |client: &Client, host: &str| {
            let login = client.login_name(host).unwrap();
            format!("{}@{}", login.user, login.host)
        };
        assert_eq!(name(&client, "web"), "me@web.example.org");
        let other = client.with_user(Some("root".to_owned()));
        assert_eq!(name(&other, "web"), "root@web.example.org");
        assert_eq!(name(&other, "you@web"), "root@web.example.org");
        assert_eq!(name(&other, "b"), "root@c");
    }

    #[test]
    fn user_that_looks_like_an_option_is_refused() {
        for user in ["", "-oProxyCommand=x", "a\nb"] {
            let client = Client::new().with_user(Some(user.to_owned()));
            assert!(client.connect("web").is_err(), "{user:?}");
        }
    }
}
