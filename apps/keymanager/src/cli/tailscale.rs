//! `keymanager ssh tailscale`: devices in a Tailscale network.

use super::Context;
use super::rows::known;
use super::ssh::{Save, finish};
use crate::messages::printable;
use crate::rotation::user_files;
use crate::tailnet::{self, Entry, Key};
use anyhow::{Context as _, Result, bail};
use clap::{Args, Subcommand};
use km_ssh::tailscale::{Device, Network, Tailscale};
use serde::Serialize;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List the devices that can be reached now
    List {
        /// Also list phones, and devices that are not connected
        #[arg(long)]
        all: bool,
    },
    /// Add a device to the SSH configuration
    Add(Add),
}

#[derive(Debug, Args)]
pub struct Add {
    /// Name or address of the device
    device: String,
    /// Name in the configuration, if not that of the device
    #[arg(long)]
    name: Option<String>,
    /// Your user name on the device, if not the same as here
    #[arg(long)]
    user: Option<String>,
    /// Name of the key to log in with
    #[arg(long)]
    key: Option<String>,
    #[command(flatten)]
    save: Save,
}

/// Asks Tailscale for the devices.
fn network(cx: &Context) -> Result<Network> {
    let tailscale = Tailscale::find().context("Tailscale is not installed")?;
    let network = cx.wait("Asking Tailscale", || tailscale.network())?;
    if !network.is_direct {
        cx.message(tailnet::NOT_DIRECT);
    }
    Ok(network)
}

pub fn run(command: &Command, cx: &Context) -> Result<()> {
    match command {
        Command::List { all } => list(*all, cx),
        Command::Add(arguments) => add(arguments, cx),
    }
}

fn list(all: bool, cx: &Context) -> Result<()> {
    #[derive(Serialize)]
    struct Row<'a> {
        name: &'a str,
        address: &'a str,
        os: Option<&'a str>,
        online: bool,
        tailscale_ssh: bool,
        /// Name in the SSH configuration.
        host: Option<String>,
    }
    let network = network(cx)?;
    let files = user_files(&cx.paths)?;
    let rows: Vec<_> = network
        .devices
        .iter()
        .filter(|device| all || device.is_candidate())
        .map(|device| Row {
            name: &device.name,
            address: &device.address,
            os: known(&device.os),
            online: device.is_online,
            tailscale_ssh: device.has_tailscale_ssh,
            host: tailnet::configured_as(&files, device),
        })
        .collect();
    let describe = |row: &Row| {
        let mut notes = Vec::new();
        if !row.online {
            notes.push("offline".to_owned());
        }
        if row.tailscale_ssh {
            notes.push("Tailscale SSH".to_owned());
        }
        if let Some(host) = &row.host {
            notes.push(format!("configured as {}", printable(host)));
        }
        let line = format!(
            "{:<20} {:<40} {:<8} {}",
            row.name,
            row.address,
            printable(row.os.unwrap_or_default()),
            notes.join(", ")
        );
        format!("{}\n", line.trim_end())
    };
    cx.out
        .print(&rows, &rows.iter().map(describe).collect::<String>())
}

/// The one device that a name or address means.
fn find<'a>(network: &'a Network, name: &str) -> Result<&'a Device> {
    match network.find(name).as_slice() {
        [] => bail!("there is no device named `{name}`; see `keymanager ssh tailscale list --all`"),
        [device] => Ok(device),
        several => {
            let addresses: Vec<_> = several.iter().map(|d| d.address.as_str()).collect();
            bail!("`{name}` can be any of {}", addresses.join(", "))
        }
    }
}

fn add(arguments: &Add, cx: &Context) -> Result<()> {
    let network = network(cx)?;
    let device = find(&network, &arguments.device)?;
    if let Some(host) = tailnet::configured_as(&user_files(&cx.paths)?, device) {
        bail!("{} is in the configuration as {host} already", device.name);
    }
    let entry = Entry {
        name: arguments.name.as_deref().unwrap_or(&device.name),
        address: &device.address,
        user: arguments.user.as_deref(),
        port: None,
        key: arguments.key.as_deref().map(Key::Existing),
    };
    let mut plan = tailnet::plan(&cx.paths, &entry)?;
    finish(&mut plan.file, &plan.text, &arguments.save, &cx.out, cx)?;
    if plan.needs_include {
        cx.message(tailnet::NEEDS_INCLUDE);
    }
    if device.has_tailscale_ssh {
        cx.message(tailnet::TAILSCALE_SSH);
    } else if let Some(key) = &arguments.key {
        let login = entry.login();
        cx.message(&format!(
            "If the device does not accept the key yet: keymanager ssh host deploy-key {login} --key {}",
            crate::ssh_keys::word(key)
        ));
    }
    Ok(())
}
