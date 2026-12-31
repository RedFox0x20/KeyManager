//! Other SSH agents of the user, whose keys our agent offers as well.
//!
//! So a program that knows only our agent still finds the keys in the agent of
//! OpenSSH, GnuPG or the desktop. Those agents keep their keys and decide about
//! their use; our limits apply only to our own keys.

use crate::destination::MOST_BINDINGS;
use crate::protocol::{Command, OtherAgent, request};
use crate::wire::{self, Identity, Message, REQUEST_IDENTITIES, SUCCESS};
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

#[cfg(windows)]
type Stream = tokio::net::windows::named_pipe::NamedPipeClient;
#[cfg(unix)]
type Stream = tokio::net::UnixStream;

/// Time for an answer that needs nobody's approval. An agent that hangs must
/// not keep the keys of the others from being used.
const PATIENCE: Duration = Duration::from_secs(5);

/// Through how many of our agents a request may go. Each of them waits for the
/// others, so more would not answer in time.
const LONGEST_WAY: usize = 8;

/// A name for this agent that no other one has.
pub fn new_id() -> u64 {
    use std::hash::{BuildHasher as _, RandomState};
    // Each such state begins with other random numbers.
    RandomState::new().hash_one(std::process::id())
}

/// The message that names the agents on the way.
fn announce(way: &[u64]) -> io::Result<Vec<u8>> {
    Ok(request(&Command::Through(way.to_vec()))?.to_vec())
}

// The callers are the same on all systems and have to wait on the others.
#[cfg_attr(
    windows,
    expect(clippy::unused_async, reason = "other systems wait here")
)]
async fn open(socket: &Path) -> io::Result<Stream> {
    #[cfg(unix)]
    return Stream::connect(socket).await;
    #[cfg(windows)]
    {
        // By default, this tells the other end only who we are.
        let pipe = tokio::net::windows::named_pipe::ClientOptions::new().open(socket)?;
        km_platform::windows::check_owner(&pipe)?;
        Ok(pipe)
    }
}

async fn exchange(stream: &mut Stream, message: &[u8]) -> io::Result<Message> {
    wire::write(stream, message).await?;
    wire::read(stream, wire::LONGEST)
        .await?
        .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

/// Opens a connection to an agent.
pub type Reach =
    Box<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<Stream>> + Send>> + Send + Sync>;

/// An agent that runs behind ours, because ours has taken its place.
pub struct Behind {
    /// The socket at which it would listen otherwise. Nobody listens there now.
    pub name: PathBuf,
    pub open: Reach,
}

struct Other {
    socket: PathBuf,
    behind: Option<Arc<Behind>>,
    /// Tells it through which agents we were asked.
    announcement: Vec<u8>,
    /// Kept, since agents remember for whom a connection was opened.
    stream: Option<Stream>,
}

impl Other {
    async fn open(&self, bindings: &[Vec<u8>]) -> io::Result<Stream> {
        let mut stream = if let Some(behind) = &self.behind {
            (behind.open)().await?
        } else {
            let mut stream = open(&self.socket).await?;
            match exchange(&mut stream, &self.announcement).await {
                // Agents that are not ours refuse the message.
                Ok(_) => stream,
                // Or they hang up, although the protocol says otherwise.
                Err(_) => open(&self.socket).await?,
            }
        };
        for binding in bindings {
            // Agents that do not know this message refuse it. OpenSSH then
            // refuses keys that need it.
            exchange(&mut stream, binding).await?;
        }
        Ok(stream)
    }

    /// The answer, or `None` when the agent cannot be reached.
    async fn ask(&mut self, message: &[u8], bindings: &[Vec<u8>]) -> Option<Message> {
        // Out of its place until the answer is there. If we stop waiting, a late
        // answer cannot be taken for that to the next question.
        if let Some(mut stream) = self.stream.take()
            && let Ok(answer) = exchange(&mut stream, message).await
        {
            self.stream = Some(stream);
            return Some(answer);
        }
        // Not open yet, or the agent was started again.
        let mut stream = tokio::time::timeout(PATIENCE, self.open(bindings))
            .await
            .ok()?
            .ok()?;
        let answer = exchange(&mut stream, message).await.ok()?;
        self.stream = Some(stream);
        Some(answer)
    }

    async fn identities(&mut self, bindings: &[Vec<u8>]) -> Option<Vec<Identity>> {
        let answer = self.ask(&[REQUEST_IDENTITIES], bindings);
        let answer = tokio::time::timeout(PATIENCE, answer).await.ok()??;
        wire::decode_identities(&answer)
    }
}

/// Connections to the other agents, on behalf of one connection to ours.
pub struct Others {
    agents: Vec<Other>,
    /// Our agents through which the requests come, and this one as the last.
    way: Vec<u64>,
    /// Messages that tell for whom the connection was opened.
    bindings: Vec<Vec<u8>>,
    /// Whether nobody can be asked any more, because the other agents could not
    /// be told for whom the connection was opened, or because one of them asks
    /// through us.
    closed: bool,
}

impl Others {
    /// `id` names our agent.
    pub fn new(id: u64) -> Self {
        Self {
            agents: Vec::new(),
            way: vec![id],
            bindings: Vec::new(),
            closed: false,
        }
    }

    /// Learns through which agents the requests come. Whoever asks us through
    /// ourselves has the keys of the others already.
    pub fn come_through(&mut self, mut way: Vec<u64>) {
        self.closed |= way.len() >= LONGEST_WAY || way.iter().any(|id| self.way.contains(id));
        way.append(&mut self.way);
        self.way = way;
        // They were told another way.
        self.agents.clear();
    }

    /// Takes over a changed list.
    pub fn choose(&mut self, sockets: &[PathBuf], behind: Option<&Arc<Behind>>) {
        if self.closed {
            self.agents.clear();
        } else if !self.agents.iter().map(|a| &a.socket).eq(sockets) {
            let announcement = announce(&self.way).unwrap_or_default();
            self.agents = sockets
                .iter()
                .map(|socket| Other {
                    socket: socket.clone(),
                    behind: behind.filter(|behind| behind.name == *socket).cloned(),
                    announcement: announcement.clone(),
                    stream: None,
                })
                .collect();
        }
    }

    /// Passes on for whom the connection was opened. Otherwise, the other agents
    /// would take a request from another computer for one from here.
    pub async fn bind(&mut self, message: Vec<u8>) {
        if self.bindings.len() == MOST_BINDINGS {
            self.closed = true;
            return;
        }
        for agent in &mut self.agents {
            if let Some(stream) = &mut agent.stream {
                let answer = exchange(stream, &message);
                if !matches!(tokio::time::timeout(PATIENCE, answer).await, Ok(Ok(_))) {
                    agent.stream = None;
                }
            }
        }
        self.bindings.push(message);
    }

    pub async fn identities(&mut self) -> Vec<Identity> {
        let mut all = Vec::new();
        for agent in &mut self.agents {
            all.extend(agent.identities(&self.bindings).await.unwrap_or_default());
        }
        all
    }

    /// Asks the agent that has this key. It may in turn ask the user, so there
    /// is no limit to the time.
    pub async fn ask_holder(&mut self, blob: &[u8], message: &[u8]) -> Option<Message> {
        for agent in &mut self.agents {
            let held = agent.identities(&self.bindings).await.unwrap_or_default();
            if held.iter().any(|identity| identity.blob == blob) {
                return agent.ask(message, &self.bindings).await;
            }
        }
        None
    }

    /// Hands over a message with a PIN. It goes to the first agent that answers at
    /// all, and only once, since each attempt with a wrong PIN counts.
    pub async fn hand_over(&mut self, message: &[u8]) -> Option<Message> {
        for agent in &mut self.agents {
            // The agent of GnuPG uses no such tokens for SSH.
            if agent.behind.is_none() && agent.identities(&self.bindings).await.is_some() {
                // Open, since there was an answer just now.
                let mut stream = agent.stream.take()?;
                let answer = exchange(&mut stream, message).await.ok()?;
                agent.stream = Some(stream);
                return Some(answer);
            }
        }
        None
    }

    /// Asks one after the other until one of them agrees.
    pub async fn ask_any(&mut self, message: &[u8]) -> Option<Message> {
        for agent in &mut self.agents {
            let answer = agent.ask(message, &self.bindings).await;
            if answer.as_ref().is_some_and(|a| a.first() == Some(&SUCCESS)) {
                return answer;
            }
        }
        None
    }

    pub async fn tell_all(&mut self, message: &[u8]) {
        for agent in &mut self.agents {
            // One that does not answer has nothing to tell the user either.
            let answer = agent.ask(message, &self.bindings);
            let _ = tokio::time::timeout(PATIENCE, answer).await;
        }
    }

    pub async fn describe(&mut self) -> Vec<OtherAgent> {
        let mut all = Vec::new();
        for agent in &mut self.agents {
            let keys = agent.identities(&self.bindings).await;
            all.push(OtherAgent {
                socket: agent.socket.clone(),
                keys: keys.map(|keys| keys.len()),
            });
        }
        all
    }
}
