//! Notices when the user leaves the computer: the screen is locked, or the
//! computer goes to sleep.

#[cfg(target_os = "linux")]
pub use linux::Watch;
#[cfg(not(target_os = "linux"))]
pub use other::Watch;

#[cfg(target_os = "linux")]
mod linux {
    use futures_util::StreamExt as _;
    use std::collections::HashMap;
    use zbus::fdo::{DBusProxy, PropertiesProxy};
    use zbus::message::Type;
    use zbus::names::{BusName, InterfaceName, MemberName};
    use zbus::zvariant::{ObjectPath, OwnedFd, OwnedObjectPath, Value};
    use zbus::{Connection, MatchRule, Message, MessageStream};

    const LOGIND: &str = "org.freedesktop.login1";
    const SESSION: &str = "org.freedesktop.login1.Session";
    const SESSIONS: &str = "/org/freedesktop/login1/session";
    const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

    #[zbus::proxy(
        interface = "org.freedesktop.login1.Manager",
        default_service = "org.freedesktop.login1",
        default_path = "/org/freedesktop/login1",
        gen_blocking = false
    )]
    trait Manager {
        fn inhibit(&self, what: &str, who: &str, why: &str, mode: &str) -> zbus::Result<OwnedFd>;

        #[zbus(signal)]
        fn prepare_for_sleep(&self, start: bool) -> zbus::Result<()>;
    }

    /// Listens to logind, which knows about the sessions of all users.
    pub struct Watch {
        connection: Connection,
        manager: ManagerProxy<'static>,
        sleep: PrepareForSleepStream,
        sessions: MessageStream,
        /// Whose sessions matter.
        user: u32,
        /// While this is open, the computer waits a moment before it sleeps.
        delay: Option<OwnedFd>,
        /// Whether the computer waits for us now.
        sleeping: bool,
    }

    impl Watch {
        /// Returns `None` when there is no logind to listen to.
        pub async fn open(user: u32) -> Option<Self> {
            Self::try_open(user).await.ok().flatten()
        }

        async fn try_open(user: u32) -> zbus::Result<Option<Self>> {
            let connection = Connection::system().await?;
            let bus = DBusProxy::new(&connection).await?;
            if !bus.name_has_owner(BusName::try_from(LOGIND)?).await? {
                return Ok(None);
            }
            let manager = ManagerProxy::new(&connection).await?;
            let sleep = manager.receive_prepare_for_sleep().await?;
            let rule = MatchRule::builder()
                .msg_type(Type::Signal)
                .sender(LOGIND)?
                .path_namespace(SESSIONS)?
                .build();
            let sessions = MessageStream::for_match_rule(rule, &connection, None).await?;
            let mut watch = Self {
                connection,
                manager,
                sleep,
                sessions,
                user,
                delay: None,
                sleeping: false,
            };
            watch.delay_sleep().await;
            Ok(Some(watch))
        }

        /// Asks for time to act before the computer sleeps. Without it, the
        /// news may come only after waking up, which is late but not lost.
        async fn delay_sleep(&mut self) {
            let why = "Forgets unlocked keys";
            let delay = self.manager.inhibit("sleep", "Key Manager", why, "delay");
            self.delay = delay.await.ok();
        }

        /// Waits until the user leaves. Returns `None` when the connection is
        /// lost. The computer goes to sleep only after the next call.
        pub async fn left(&mut self) -> Option<()> {
            if std::mem::take(&mut self.sleeping) {
                self.delay = None;
            }
            loop {
                tokio::select! {
                    signal = self.sleep.next() => {
                        if signal?.args().is_ok_and(|args| args.start) {
                            self.sleeping = true;
                            return Some(());
                        }
                        self.delay_sleep().await;
                    }
                    message = self.sessions.next() => {
                        let message = message?.ok()?;
                        if is_lock(&message) && !self.is_of_another_user(&message).await {
                            return Some(());
                        }
                    }
                }
            }
        }

        /// In doubt, the answer is no, since a key forgotten too early does less
        /// harm than one kept too long.
        async fn is_of_another_user(&self, message: &Message) -> bool {
            let header = message.header();
            let Some(path) = header.path() else {
                return false;
            };
            self.owner(path).await.is_ok_and(|user| user != self.user)
        }

        async fn owner(&self, session: &ObjectPath<'_>) -> zbus::Result<u32> {
            let properties = PropertiesProxy::builder(&self.connection)
                .destination(LOGIND)?
                .path(session)?
                .build()
                .await?;
            let interface = InterfaceName::try_from(SESSION)?;
            let user = properties.get(interface, "User").await?;
            let (user, _): (u32, OwnedObjectPath) = user.try_into()?;
            Ok(user)
        }
    }

    /// Whether a session is being locked. Some desktops wait for the signal
    /// `Lock`, others lock by themselves and then say so with `LockedHint`.
    fn is_lock(message: &Message) -> bool {
        let header = message.header();
        let interface = header.interface().map(InterfaceName::as_str);
        let member = header.member().map(MemberName::as_str);
        match (interface, member) {
            (Some(SESSION), Some("Lock")) => true,
            (Some(PROPERTIES), Some("PropertiesChanged")) => {
                let body = message.body();
                let changed: zbus::Result<(&str, HashMap<&str, Value<'_>>, Vec<&str>)> =
                    body.deserialize();
                changed.is_ok_and(|(interface, values, _)| {
                    interface == SESSION && values.get("LockedHint") == Some(&Value::Bool(true))
                })
            }
            _ => false,
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod other {
    use super::state::{self, Screen};
    use km_platform::command::Logged as _;
    use km_platform::tools::background_command;
    use std::process::Stdio;
    use std::time::{Duration, SystemTime};

    /// Time between two looks at the screen.
    const PAUSE: Duration = Duration::from_secs(10);
    /// Wait before a look is repeated that failed.
    const BREAK: Duration = Duration::from_secs(1);

    /// Looks again and again, since these systems tell only programs with a
    /// window when the screen is locked.
    pub struct Watch {
        user: u32,
        screen: Screen,
    }

    impl Watch {
        /// Returns `None` when the state of the screen cannot be found out.
        pub async fn open(user: u32) -> Option<Self> {
            // The first call of `left` looks again, and tells it if the screen is
            // locked already.
            is_locked(user).await?;
            let screen = Screen::default();
            Some(Self { user, screen })
        }

        /// Waits until the user leaves. Returns `None` when that can no longer
        /// be noticed.
        pub async fn left(&mut self) -> Option<()> {
            loop {
                if self.screen.is_known() {
                    tokio::time::sleep(PAUSE).await;
                }
                let mut locked = is_locked(self.user).await;
                if locked.is_none() {
                    tokio::time::sleep(BREAK).await;
                    locked = is_locked(self.user).await;
                }
                if self.screen.look(locked?, SystemTime::now()) {
                    return Some(());
                }
            }
        }
    }

    async fn output(program: std::path::PathBuf, arguments: Vec<String>) -> Option<String> {
        let run = move || {
            let mut command = background_command(program);
            command.args(arguments).stdin(Stdio::null());
            command.logged().discovery().repeated().output()
        };
        let output = tokio::task::spawn_blocking(run).await.ok()?.ok()?;
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        output.status.success().then_some(text)
    }

    #[cfg(target_os = "macos")]
    async fn is_locked(user: u32) -> Option<bool> {
        let arguments = ["-n", "Root", "-d1", "-a"].map(str::to_owned);
        let text = output("/usr/sbin/ioreg".into(), arguments.into()).await?;
        state::in_registry(&text, user)
    }

    #[cfg(windows)]
    async fn is_locked(_: u32) -> Option<bool> {
        let system = std::env::var_os("SystemRoot")?;
        let program = std::path::Path::new(&system).join("System32\\tasklist.exe");
        let list = |filter: String| {
            let options = ["/FO", "CSV", "/NH", "/FI"].map(str::to_owned);
            output(
                program.clone(),
                options.into_iter().chain([filter]).collect(),
            )
        };
        let own = list(format!("PID eq {}", std::process::id())).await?;
        let session = state::session(&own)?;
        // This program shows the lock screen, and ends with it.
        let screens = list("IMAGENAME eq LogonUI.exe".to_owned()).await?;
        Some(state::has_lock_screen(&screens, session))
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    async fn is_locked(_: u32) -> Option<bool> {
        None
    }
}

/// Reads what the tools of the systems print.
#[cfg_attr(
    all(target_os = "linux", not(test)),
    expect(dead_code, reason = "logind tells it on Linux")
)]
mod state {
    use std::time::{Duration, SystemTime};

    /// A longer time between two looks means that the computer slept.
    const SLEPT: Duration = Duration::from_secs(60);

    /// What the looks at the screen have shown so far.
    #[derive(Debug, Default)]
    pub struct Screen {
        locked: bool,
        looked: Option<SystemTime>,
    }

    impl Screen {
        /// Whether anybody has looked yet.
        pub const fn is_known(&self) -> bool {
            self.looked.is_some()
        }

        /// Takes in what was seen `now`. Returns whether the user has left since
        /// the last look. A screen that is locked at the first look counts, since
        /// nobody has told of it.
        pub fn look(&mut self, locked: bool, now: SystemTime) -> bool {
            let was_locked = std::mem::replace(&mut self.locked, locked);
            // The clock goes on while the computer sleeps.
            let before = self.looked.replace(now);
            let time = before.and_then(|before| now.duration_since(before).ok());
            (locked && !was_locked) || time.is_some_and(|time| time > SLEPT)
        }
    }

    /// Whether the session of a user is locked, from the list that `ioreg` prints
    /// on macOS. `None` if the user has no session there.
    #[cfg(any(test, target_os = "macos"))]
    pub fn in_registry(text: &str, user: u32) -> Option<bool> {
        let (_, sessions) = text.split_once("<key>IOConsoleUsers</key>")?;
        let (sessions, _) = sessions.split_once("</array>")?;
        let value = |session: &str, name: &str| {
            let (_, rest) = session.split_once(&format!("<key>{name}</key>"))?;
            Some(rest.trim_start().to_owned())
        };
        let id = format!("<integer>{user}</integer>");
        let is_ours = |session: &&str| {
            value(session, "kCGSSessionUserIDKey").is_some_and(|value| value.starts_with(&id))
        };
        let session = sessions.split("<dict>").find(is_ours)?;
        // The entry is there only while the screen is locked.
        let locked = value(session, "CGSSessionScreenIsLocked");
        Some(locked.is_some_and(|value| value.starts_with("<true/>")))
    }

    /// The fields of a line of `tasklist`: name, process, session name, session
    /// number and memory.
    #[cfg(any(test, windows))]
    fn fields(line: &str) -> Option<Vec<&str>> {
        let line = line.trim().strip_prefix('"')?.strip_suffix('"')?;
        Some(line.split("\",\"").collect())
    }

    /// The session number of the first program that `tasklist` prints.
    #[cfg(any(test, windows))]
    pub fn session(text: &str) -> Option<u32> {
        fields(text.lines().find(|line| !line.trim().is_empty())?)?
            .get(3)?
            .parse()
            .ok()
    }

    /// Whether one of the programs that `tasklist` prints shows the lock screen of
    /// this session. Without any program it prints a sentence.
    #[cfg(any(test, windows))]
    pub fn has_lock_screen(text: &str, session: u32) -> bool {
        text.lines().filter_map(fields).any(|fields| {
            fields.first() == Some(&"LogonUI.exe")
                && fields.get(3).and_then(|number| number.parse().ok()) == Some(session)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::state::{Screen, has_lock_screen, in_registry, session};
    use std::time::{Duration, SystemTime};

    #[test]
    fn each_time_away_is_told_once() {
        let start = SystemTime::UNIX_EPOCH;
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut screen = Screen::default();
        assert!(!screen.is_known());
        // Locked before anybody looked.
        assert!(screen.look(true, at(0)));
        assert!(screen.is_known());
        assert!(!screen.look(true, at(10)));
        assert!(!screen.look(false, at(20)));
        assert!(screen.look(true, at(30)));
        assert!(!screen.look(false, at(40)));
        // Nobody could look while the computer slept.
        assert!(screen.look(false, at(400)));
        assert!(!screen.look(false, at(410)));
        // A clock that was set back proves nothing.
        assert!(!screen.look(false, at(5)));
    }

    fn registry(entry: &str) -> String {
        format!(
            "<dict><key>IOConsoleLocked</key><false/>
            <key>IOConsoleUsers</key>
            <array>
                <dict>
                    <key>CGSSessionScreenIsLocked</key>
                    <true/>
                    <key>kCGSSessionUserIDKey</key>
                    <integer>5</integer>
                </dict>
                <dict>
                    {entry}
                    <key>kCGSSessionUserIDKey</key>
                    <integer>501</integer>
                </dict>
            </array></dict>"
        )
    }

    #[test]
    fn registry_tells_whether_the_session_of_the_user_is_locked() {
        let locked = "<key>CGSSessionScreenIsLocked</key>\n<true/>";
        assert_eq!(in_registry(&registry(locked), 501), Some(true));
        assert_eq!(in_registry(&registry(""), 501), Some(false));
        assert_eq!(in_registry(&registry(locked), 50), None);
        assert_eq!(in_registry("", 501), None);
    }

    #[test]
    fn lock_screen_counts_only_in_the_same_session() {
        let own = "\r\n\"keymanager.exe\",\"812\",\"Console\",\"1\",\"9,120 K\"\r\n";
        assert_eq!(session(own), Some(1));
        let none = "INFO: No tasks are running which match the specified criteria.\r\n";
        assert_eq!(session(none), None);
        assert!(!has_lock_screen(none, 1));
        let shown = "\"LogonUI.exe\",\"900\",\"Console\",\"1\",\"60,000 K\"\r\n";
        assert!(has_lock_screen(shown, 1));
        assert!(!has_lock_screen(shown, 2));
    }
}
