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
    use zbus::names::{BusName, InterfaceName};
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
        let interface = header.interface().map(|name| name.as_str());
        let member = header.member().map(|name| name.as_str());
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
    /// Not possible on this system yet.
    pub enum Watch {}

    impl Watch {
        pub async fn open(_user: u32) -> Option<Self> {
            None
        }

        pub async fn left(&mut self) -> Option<()> {
            match *self {}
        }
    }
}
