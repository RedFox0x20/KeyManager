//! Devices that Tailscale connects this computer with.
//!
//! Everything comes from the Tailscale service on this computer; nothing here
//! contacts a server. The names of devices are chosen by others, so only those
//! that are plain host names are passed on as addresses.

use km_platform::command::Logged as _;
use km_platform::tools::{background_command, find_program};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;

/// The devices could not be listed.
#[derive(Debug, thiserror::Error)]
pub enum TailscaleError {
    /// The program could not be started.
    #[error("cannot run tailscale: {0}")]
    Start(#[from] io::Error),
    /// The program reported an error, usually that its service does not run.
    #[error("Tailscale does not answer: {0}")]
    Failed(String),
    /// The answer has an unknown form.
    #[error("the answer of Tailscale cannot be read: {0}")]
    Format(#[from] serde_json::Error),
    /// This computer is not connected at the moment.
    #[error("{0}")]
    NotConnected(&'static str),
}

/// The Tailscale program on this computer.
#[derive(Debug, Clone)]
pub struct Tailscale {
    program: PathBuf,
}

impl Tailscale {
    /// Looks for Tailscale, also where its installers for macOS and Windows put
    /// it.
    #[must_use]
    pub fn find() -> Option<Self> {
        let usual = if cfg!(target_os = "macos") {
            Some(PathBuf::from(
                "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
            ))
        } else if cfg!(windows) {
            std::env::var_os("ProgramFiles").map(|folder| {
                PathBuf::from(folder)
                    .join("Tailscale")
                    .join("tailscale.exe")
            })
        } else {
            None
        };
        find_program("tailscale")
            .map(|program| Self { program })
            .or_else(|| Self::at(usual?))
    }

    /// Uses the given program, if there is such a file.
    pub fn at(program: impl Into<PathBuf>) -> Option<Self> {
        let program = program.into();
        program.is_file().then_some(Self { program })
    }

    /// Asks the service for the other devices.
    ///
    /// Waits for another program, so call it outside the user interface.
    ///
    /// # Errors
    /// Fails when the service does not run or is not connected.
    pub fn network(&self) -> Result<Network, TailscaleError> {
        let output = background_command(&self.program)
            .args(["status", "--json"])
            // The program in the application for macOS would open its window.
            .env("TAILSCALE_BE_CLI", "1")
            .stdin(Stdio::null())
            .logged()
            .discovery()
            .output()?;
        if !output.status.success() {
            let messages = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(TailscaleError::Failed(if messages.is_empty() {
                output.status.to_string()
            } else {
                messages
            }));
        }
        Network::parse(&output.stdout)
    }
}

/// The devices that this computer may see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// All of them, first those that can be reached.
    pub devices: Vec<Device>,
    /// Where the other devices reach this computer, if the network tells.
    pub own_address: Option<String>,
    /// Whether programs such as `ssh` reach the devices without help. They do
    /// not where Tailscale runs without a network interface.
    pub is_direct: bool,
}

/// Another device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Short name, for people. Not unique: shared devices keep their names.
    pub name: String,
    /// Where `ssh` reaches it: the full name, or an IP address if the network
    /// has no names.
    pub address: String,
    /// All names and addresses that mean this device.
    aliases: Vec<String>,
    /// Operating system, such as `linux`.
    pub os: String,
    /// Whether it is connected.
    pub is_online: bool,
    /// Whether Tailscale answers SSH there itself. Then the rules of the network
    /// decide who may log in, and keys have no part in it.
    pub has_tailscale_ssh: bool,
}

impl Device {
    /// Whether a host name or address means this device.
    #[must_use]
    pub fn is_called(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        self.aliases.iter().any(|a| a.eq_ignore_ascii_case(host))
    }

    /// Whether it is a phone or a television, which run no SSH server.
    #[must_use]
    pub fn is_mobile(&self) -> bool {
        ["ios", "ipados", "tvos", "android"]
            .iter()
            .any(|os| self.os.eq_ignore_ascii_case(os))
    }

    /// Whether logging in can work now.
    #[must_use]
    pub fn is_candidate(&self) -> bool {
        self.is_online && !self.is_mobile()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Status {
    backend_state: String,
    #[serde(rename = "TUN", default = "yes")]
    tun: bool,
    current_tailnet: Option<Tailnet>,
    #[serde(rename = "Self")]
    own: Option<Peer>,
    peer: Option<BTreeMap<String, Peer>>,
}

const fn yes() -> bool {
    true
}

#[derive(Deserialize)]
struct Tailnet {
    #[serde(rename = "MagicDNSEnabled", default)]
    has_names: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Peer {
    #[serde(default)]
    host_name: String,
    #[serde(rename = "DNSName", default)]
    dns_name: String,
    #[serde(rename = "OS", default)]
    os: String,
    #[serde(rename = "TailscaleIPs")]
    addresses: Option<Vec<IpAddr>>,
    #[serde(default)]
    online: bool,
    #[serde(default)]
    expired: bool,
    /// Somebody else's device that is only listed because they use one of ours.
    #[serde(default)]
    sharee_node: bool,
    #[serde(rename = "sshHostKeys")]
    ssh_host_keys: Option<Vec<String>>,
}

/// Whether a name can stand in a command and in the configuration.
fn is_plain(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(['-', '.'])
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

impl Peer {
    /// The device, or `None` for what is no place to log in.
    fn device(self, has_names: bool) -> Option<Device> {
        let full = self.dns_name.trim_end_matches('.');
        // Servers of a VPN provider, of which there are hundreds.
        if self.sharee_node || full.ends_with(".mullvad.ts.net") {
            return None;
        }
        let full = is_plain(full).then(|| full.to_owned());
        let addresses: Vec<_> = self
            .addresses
            .unwrap_or_default()
            .iter()
            .map(IpAddr::to_string)
            .collect();
        let address = full
            .clone()
            .filter(|_| has_names)
            .or_else(|| addresses.first().cloned())?;
        let short = full.as_deref().and_then(|name| name.split('.').next());
        let name = short
            .or_else(|| is_plain(&self.host_name).then_some(self.host_name.as_str()))
            .unwrap_or(&address)
            .to_owned();
        let mut aliases = addresses;
        aliases.extend(full);
        aliases.push(name.clone());
        Some(Device {
            name,
            address,
            aliases,
            os: self.os,
            is_online: self.online && !self.expired,
            has_tailscale_ssh: self.ssh_host_keys.is_some_and(|keys| !keys.is_empty()),
        })
    }
}

impl Network {
    fn parse(json: &[u8]) -> Result<Self, TailscaleError> {
        let status: Status = serde_json::from_slice(json)?;
        let problem = match status.backend_state.as_str() {
            "Running" => None,
            "Stopped" => Some("Tailscale is turned off"),
            "NeedsLogin" => Some("Tailscale needs you to log in"),
            "NeedsMachineAuth" => {
                Some("an administrator of the Tailscale network has to approve this computer")
            }
            _ => Some("Tailscale is not connected yet"),
        };
        if let Some(problem) = problem {
            return Err(TailscaleError::NotConnected(problem));
        }
        let has_names = status.current_tailnet.is_some_and(|t| t.has_names);
        let own = status.own.and_then(|own| own.device(has_names));
        let mut devices: Vec<_> = status
            .peer
            .unwrap_or_default()
            .into_values()
            .filter_map(|peer| peer.device(has_names))
            .collect();
        devices.sort_by(|a, b| {
            let key = |d: &Device| (!d.is_candidate(), d.name.to_ascii_lowercase());
            key(a).cmp(&key(b)).then_with(|| a.address.cmp(&b.address))
        });
        Ok(Self {
            devices,
            own_address: own.map(|own| own.address),
            is_direct: status.tun,
        })
    }

    /// The devices that a name or address means.
    #[must_use]
    pub fn find(&self, host: &str) -> Vec<&Device> {
        self.devices.iter().filter(|d| d.is_called(host)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(name: &str, more: &str) -> String {
        format!(
            r#""{name}": {{"HostName": "{name}", "DNSName": "{name}.example.ts.net.",
            "OS": "linux", "TailscaleIPs": ["100.64.0.1", "fd7a::1"], "Online": true{more}}}"#
        )
    }

    fn network(names: bool, peers: &[String]) -> Network {
        let json = format!(
            r#"{{"BackendState": "Running", "TUN": true,
            "CurrentTailnet": {{"MagicDNSEnabled": {names}}}, "Peer": {{{}}}}}"#,
            peers.join(",")
        );
        Network::parse(json.as_bytes()).unwrap()
    }

    fn names(network: &Network) -> Vec<&str> {
        network.devices.iter().map(|d| d.name.as_str()).collect()
    }

    #[test]
    fn device_is_reached_by_its_full_name() {
        let network = network(true, &[peer("web", "")]);
        assert_eq!(network.devices[0].address, "web.example.ts.net");
        for host in ["web", "WEB.example.ts.net.", "100.64.0.1", "fd7a::1"] {
            assert_eq!(network.find(host).len(), 1, "{host}");
        }
        assert_eq!(network.find("web.example.org"), Vec::<&Device>::new());
    }

    #[test]
    fn network_tells_how_to_reach_this_computer() {
        let json = format!(
            r#"{{"BackendState": "Running", "CurrentTailnet": {{"MagicDNSEnabled": true}},
            {}}}"#,
            peer("desk", "").replacen("desk", "Self", 1)
        );
        let network = Network::parse(json.as_bytes()).unwrap();
        assert_eq!(network.own_address.as_deref(), Some("desk.example.ts.net"));
        assert_eq!(network.devices, []);
    }

    #[test]
    fn device_is_reached_by_address_in_a_network_without_names() {
        let network = network(false, &[peer("web", "")]);
        assert_eq!(network.devices[0].address, "100.64.0.1");
        assert_eq!(network.devices[0].name, "web");
    }

    #[test]
    fn devices_that_can_be_reached_come_first() {
        let phone = peer("a-phone", "").replace("linux", "iOS");
        let off = peer("b-off", "").replace("true", "false");
        let expired = peer("c-expired", r#", "Expired": true"#);
        let network = network(true, &[phone, off, expired, peer("web", "")]);
        assert_eq!(names(&network), ["web", "a-phone", "b-off", "c-expired"]);
        assert_eq!(
            network.devices.iter().filter(|d| d.is_candidate()).count(),
            1
        );
    }

    #[test]
    fn entries_without_a_login_are_left_out() {
        let vpn = peer("vpn", "").replace("example.ts.net", "mullvad.ts.net");
        let guest = peer("guest", r#", "ShareeNode": true"#);
        assert_eq!(network(true, &[vpn, guest]).devices, Vec::<Device>::new());
    }

    #[test]
    fn unusual_names_are_not_passed_on() {
        for name in ["-oProxyCommand=x", "a b", "a@b", "a%h"] {
            let network = network(true, &[peer(name, "")]);
            let device = &network.devices[0];
            assert_eq!(device.address, "100.64.0.1", "{name}");
            assert_eq!(device.name, "100.64.0.1", "{name}");
        }
    }

    #[test]
    fn tailscale_ssh_is_recognised_by_its_host_keys() {
        let with_keys = peer("web", r#", "sshHostKeys": ["ssh-ed25519 AAAA"]"#);
        assert!(network(true, &[with_keys]).devices[0].has_tailscale_ssh);
        assert!(!network(true, &[peer("web", "")]).devices[0].has_tailscale_ssh);
    }

    #[test]
    fn missing_connection_is_an_error() {
        // Without a connection, most fields are null.
        let json = br#"{"BackendState": "Stopped", "CurrentTailnet": null, "Peer": null}"#;
        let error = Network::parse(json).unwrap_err().to_string();
        assert_eq!(error, "Tailscale is turned off");
    }
}
