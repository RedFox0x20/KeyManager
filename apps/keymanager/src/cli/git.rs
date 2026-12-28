//! `keymanager git`: signed commits and tags.

use super::{Context, Exit};
use crate::messages::{can_sign, printable};
use crate::signing_setup::{git, plan_pgp, plan_ssh, program_warning};
use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use km_agent::git::{Plan, Scope, to_home_manager};
use km_pgp::store::KeyStore;
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show how git signs now
    Status(Place),
    /// Make git sign all commits and tags; only shows the change without --save
    Setup {
        /// Sign with this SSH key from ~/.ssh
        #[arg(long, value_name = "NAME", conflicts_with = "key")]
        ssh_key: Option<String>,
        /// Sign with this OpenPGP key: fingerprint, key ID or a part of the name
        #[arg(long, value_name = "KEY")]
        key: Option<String>,
        #[command(flatten)]
        place: Place,
        /// Write the change
        #[arg(long)]
        save: bool,
        /// Print the change as home-manager options instead
        #[arg(long, conflicts_with_all = ["save", "repository"])]
        nix: bool,
    },
    /// Sign a commit that is not kept, and let git check it
    Test(Place),
}

#[derive(Debug, Args)]
pub struct Place {
    /// Only for the repository in this directory
    #[arg(long, value_name = "DIRECTORY")]
    repository: Option<PathBuf>,
}

impl Place {
    fn scope(&self) -> Scope {
        self.repository
            .clone()
            .map_or(Scope::Global, Scope::Repository)
    }
}

#[derive(Serialize)]
struct StatusRow<'a> {
    signs_commits: bool,
    format: &'a str,
    key: Option<&'a str>,
    address: Option<&'a str>,
}

#[derive(Serialize)]
struct ChangeRow<'a> {
    option: &'a str,
    old: Option<&'a str>,
    new: &'a str,
}

#[derive(Serialize)]
struct PlanRow<'a> {
    changes: Vec<ChangeRow<'a>>,
    allowed_signer: Option<&'a str>,
    saved: bool,
}

/// The only OpenPGP key that can sign.
fn only_key(cx: &Context) -> Result<String> {
    let keys = KeyStore::new(cx.paths.openpgp()).list()?.keys;
    match &keys.iter().filter(|key| can_sign(key)).collect::<Vec<_>>()[..] {
        [key] => Ok(key.info.fingerprint.clone()),
        _ => bail!("choose a key with --ssh-key or --key"),
    }
}

fn setup(plan: &Plan, scope: &Scope, save: bool, nix: bool, cx: &Context) -> Result<()> {
    if let Some(warning) = program_warning(plan) {
        cx.message(&format!("warning: {warning}"));
    }
    if nix {
        if let Some((file, line)) = &plan.signer {
            cx.message(&format!(
                "Also add this line to {}:\n{line}",
                file.display()
            ));
        }
        return cx.out.raw(to_home_manager(plan).as_bytes());
    }
    if save {
        git(&cx.paths).apply(scope, plan)?;
    }
    let row = PlanRow {
        changes: plan
            .changes
            .iter()
            .map(|change| ChangeRow {
                option: change.name,
                old: change.old.as_deref(),
                new: &change.new,
            })
            .collect(),
        allowed_signer: plan.signer.as_ref().map(|(_, line)| line.as_str()),
        saved: save,
    };
    cx.out.print(row, &plan.to_string())?;
    cx.message(match (plan.is_empty(), save) {
        (true, _) => "Git is set up already.",
        (false, true) => "Saved. Try it with `keymanager git test`.",
        (false, false) => "Nothing was changed. Add --save to write this.",
    });
    Ok(())
}

pub fn run(command: &Command, cx: &Context) -> Result<Exit> {
    match command {
        Command::Status(place) => {
            let current = git(&cx.paths).current(&place.scope())?;
            let row = StatusRow {
                signs_commits: current.signs_commits,
                format: &current.format,
                key: current.key.as_deref(),
                address: current.address.as_deref(),
            };
            let or_none = |value: Option<&str>| printable(value.unwrap_or("not set"));
            let text = format!(
                "Signs commits: {}\nFormat:        {}\nKey:           {}\nAddress:       {}\n",
                if current.signs_commits { "yes" } else { "no" },
                printable(&current.format),
                or_none(current.key.as_deref()),
                or_none(current.address.as_deref())
            );
            cx.out.print(row, &text)?;
        }
        Command::Setup {
            ssh_key,
            key,
            place,
            save,
            nix,
        } => {
            let scope = place.scope();
            let plan = match (ssh_key, key) {
                (Some(name), _) => plan_ssh(&cx.paths, &scope, name)?,
                (None, Some(query)) => plan_pgp(&cx.paths, &scope, query)?,
                (None, None) => plan_pgp(&cx.paths, &scope, &only_key(cx)?)?,
            };
            setup(&plan, &scope, *save, *nix, cx)?;
        }
        Command::Test(place) => {
            let answer = git(&cx.paths).test(&place.scope(), !cx.batch)?;
            cx.out.print(&answer, &format!("{answer}\n"))?;
            cx.message("Git signed a test commit and accepts the signature.");
        }
    }
    Ok(Exit::Success)
}
