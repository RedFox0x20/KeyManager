//! The configuration of OpenSSH with all files that it includes.
//!
//! Used to find out where a key is needed. What cannot be followed or belongs to
//! hosts without a name is reported, never left out silently.

use crate::config::{Document, Scope, check_host_name};
use crate::rotation::{RotationError, hosts_with_key, means_key, replace_key};
use crate::session::Client;
use crate::store::KeyEntry;
use std::collections::BTreeMap;
use std::io;
use std::path::{Component, Path, PathBuf};

/// OpenSSH refuses to go deeper.
const MAX_DEPTH: usize = 16;
/// A host that no configuration names.
const OTHER_HOST: &str = "keymanager-check.invalid";

/// Where OpenSSH starts to read.
#[derive(Debug, Clone)]
pub struct Root {
    /// The file, which need not exist.
    pub path: PathBuf,
    /// Whether it belongs to the system instead of the user.
    pub system: bool,
}

/// One file of the configuration.
#[derive(Debug, Clone)]
pub struct TreeFile {
    /// Where it is.
    pub path: PathBuf,
    /// Whether it belongs to the system instead of the user.
    pub system: bool,
    /// Its contents.
    pub document: Document,
    /// Whether the start of the file can apply to hosts that are not named. It
    /// does not if only sections for named hosts include the file.
    general: bool,
}

/// All files of the configuration.
#[derive(Debug, Clone, Default)]
pub struct Tree {
    files: Vec<TreeFile>,
    /// Parts that could not be followed, for the user.
    unresolved: Vec<String>,
}

/// Where a key is needed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    /// Names of hosts for which OpenSSH uses it.
    pub hosts: Vec<String>,
    /// Parts of the configuration that may use it for other hosts, for the user.
    pub unresolved: Vec<String>,
}

/// Matches a name against a pattern with `*`, `?` and `[a-z]`, like `glob` does.
fn matches(pattern: &[char], name: &[char]) -> bool {
    match (pattern, name) {
        ([], []) => true,
        (['*', rest @ ..], _) => (0..=name.len()).any(|skip| matches(rest, &name[skip..])),
        (['?', rest @ ..], [_, name @ ..]) => matches(rest, name),
        (['[', rest @ ..], [letter, name @ ..]) => match set(rest) {
            Some((negated, set, rest)) => set_has(set, *letter) != negated && matches(rest, name),
            None => *letter == '[' && matches(rest, name),
        },
        ([expected, rest @ ..], [letter, name @ ..]) => expected == letter && matches(rest, name),
        _ => false,
    }
}

/// Splits a pattern after `[` into whether the set is negated, the set, and
/// what follows it.
fn set(pattern: &[char]) -> Option<(bool, &[char], &[char])> {
    let negated = matches!(pattern, ['!' | '^', ..]);
    let pattern = if negated { &pattern[1..] } else { pattern };
    // A bracket right at the start belongs to the set.
    let end = 1 + pattern.iter().skip(1).position(|&c| c == ']')?;
    Some((negated, &pattern[..end], &pattern[end + 1..]))
}

fn set_has(set: &[char], letter: char) -> bool {
    match set {
        [first, '-', last, rest @ ..] => {
            (*first..=*last).contains(&letter) || set_has(rest, letter)
        }
        [one, rest @ ..] => *one == letter || set_has(rest, letter),
        [] => false,
    }
}

fn has_wildcard(text: &str) -> bool {
    text.contains(['*', '?', '['])
}

/// Finds the files for a pattern, sorted by name.
fn glob(pattern: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = vec![PathBuf::new()];
    for component in pattern.components() {
        let own = match component {
            Component::Normal(own) => own.to_string_lossy().into_owned(),
            _ => String::new(),
        };
        if !has_wildcard(&own) {
            for path in &mut found {
                path.push(component);
            }
            continue;
        }
        let letters: Vec<_> = own.chars().collect();
        let mut next = Vec::new();
        for folder in found {
            let entries = match std::fs::read_dir(&folder) {
                Ok(entries) => entries,
                Err(error) if is_missing(&error) => continue,
                Err(error) => return Err(error),
            };
            for entry in entries {
                let name = entry?.file_name().to_string_lossy().into_owned();
                let is_hidden = name.starts_with('.') && !own.starts_with('.');
                let name_letters: Vec<_> = name.chars().collect();
                if !is_hidden && matches(&letters, &name_letters) {
                    next.push(folder.join(name));
                }
            }
        }
        next.sort_unstable();
        found = next;
    }
    Ok(found)
}

fn is_missing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// Turns a value of `Include` into a pattern for [`glob`], or `None` when only
/// OpenSSH knows what it stands for.
fn include_pattern(value: &str, base: &Path) -> Option<PathBuf> {
    let home = std::env::home_dir();
    let rest = ["~/", "%d/", "${HOME}/"]
        .iter()
        .find_map(|start| value.strip_prefix(start));
    let (value, path) = match rest {
        Some(rest) => (rest, home?.join(rest)),
        // Joining an absolute path replaces the base.
        None => (value, base.join(value)),
    };
    let is_special = value.contains(['%', '$'])
        || value.starts_with('~')
        || value.contains("[:")
        || (cfg!(unix) && value.contains('\\'));
    (!is_special).then_some(path)
}

/// The names in `Match host a,b` and `Match originalhost a,b`, which are as good
/// as `Host a b`.
fn plain_match(criteria: &str) -> Option<Vec<String>> {
    let words: Vec<_> = criteria.split_whitespace().collect();
    let [kind, names] = words[..] else {
        return None;
    };
    let is_host = ["host", "originalhost"]
        .iter()
        .any(|name| name.eq_ignore_ascii_case(kind));
    let names = names.trim_matches('"');
    (is_host && !names.contains(['*', '?', '!']))
        .then(|| names.split(',').map(str::to_owned).collect())
}

/// Whether a section can apply to hosts that it does not name.
fn is_open(scope: &Scope) -> bool {
    match scope {
        Scope::Match(criteria) => plain_match(criteria).is_none(),
        scope => scope.is_general(),
    }
}

fn describe(scope: &Scope) -> String {
    match scope {
        Scope::Global => "the part before the first section".to_owned(),
        Scope::Host(patterns) => format!("`Host {}`", patterns.join(" ")),
        Scope::Match(criteria) => format!("`Match {criteria}`"),
    }
}

/// Says which hosts OpenSSH could not check, once for each reason.
fn describe_failures(failed: impl Iterator<Item = (String, String)>) -> Vec<String> {
    let mut reasons: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (host, reason) in failed {
        let host = if host == OTHER_HOST {
            "hosts that are not named".to_owned()
        } else {
            format!("`{host}`")
        };
        reasons.entry(reason).or_default().push(host);
    }
    let describe = |(reason, hosts): (String, Vec<String>)| {
        let hosts = hosts.join(", ");
        format!("OpenSSH could not tell whether it uses this key for {hosts}: {reason}")
    };
    reasons.into_iter().map(describe).collect()
}

impl TreeFile {
    fn is_open(&self, scope: &Scope) -> bool {
        // Inside a file for named hosts, everything is only for them.
        self.general && is_open(scope)
    }

    /// The text with another key instead of the old one, or `None` if nothing
    /// changes. Sections for hosts without a name count only if `everywhere`.
    ///
    /// # Errors
    /// Fails when the new name cannot be written there.
    pub fn with_key(
        &self,
        old: &KeyEntry,
        new_name: &str,
        everywhere: bool,
    ) -> Result<Option<String>, RotationError> {
        let mut document = self.document.clone();
        let count = replace_key(&mut document, old, new_name, |scope| {
            everywhere || !self.is_open(scope)
        })?;
        Ok((count > 0).then(|| document.to_string()))
    }
}

impl Tree {
    /// Reads the files and everything that they include.
    #[must_use]
    pub fn read(roots: &[Root]) -> Self {
        let mut tree = Self::default();
        for root in roots {
            let base = root.path.parent().unwrap_or(&root.path).to_owned();
            tree.file(&root.path, &base, root.system, true, 0);
        }
        tree
    }

    /// Follows the text of a file that is not saved. Relative names start at
    /// `base`.
    #[must_use]
    pub fn of_text(text: &str, base: &Path) -> Self {
        let mut tree = Self::default();
        let document = Document::parse(text);
        tree.files.push(TreeFile {
            path: PathBuf::new(),
            system: false,
            document: document.clone(),
            general: true,
        });
        tree.includes(&document, base, false, true, 0);
        tree
    }

    /// All files that exist.
    #[must_use]
    pub fn files(&self) -> &[TreeFile] {
        &self.files
    }

    fn file(&mut self, path: &Path, base: &Path, system: bool, general: bool, depth: usize) {
        let real = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        let mut known = self.files.iter_mut();
        if let Some(known) = known.find(|file| {
            let other = file.path.canonicalize();
            other.is_ok_and(|other| other == real)
        }) {
            if known.general || !general {
                return;
            }
            // Read again, because its includes apply to more hosts now too.
            known.general = true;
            let document = known.document.clone();
            self.includes(&document, base, system, general, depth);
            return;
        }
        // OpenSSH says nothing about missing files either.
        let text = match std::fs::read(path) {
            Ok(text) => text,
            Err(error) if is_missing(&error) => return,
            Err(error) => {
                let text = format!("{} cannot be read: {error}", path.display());
                self.unresolved.push(text);
                return;
            }
        };
        let Ok(text) = String::from_utf8(text) else {
            let text = format!("{} contains unusual characters", path.display());
            self.unresolved.push(text);
            return;
        };
        let document = Document::parse(&text);
        self.files.push(TreeFile {
            path: path.to_owned(),
            system,
            document: document.clone(),
            general,
        });
        self.includes(&document, base, system, general, depth);
    }

    fn includes(
        &mut self,
        document: &Document,
        base: &Path,
        system: bool,
        general: bool,
        depth: usize,
    ) {
        for (scope, values) in document.includes() {
            let general = general && is_open(&scope);
            for value in values {
                let files = match include_pattern(&value, base) {
                    _ if depth >= MAX_DEPTH => Err("is nested too deeply".to_owned()),
                    None => Err("has placeholders that are not understood".to_owned()),
                    Some(pattern) => {
                        glob(&pattern).map_err(|error| format!("cannot be followed: {error}"))
                    }
                };
                match files {
                    Ok(files) => {
                        for file in files {
                            self.file(&file, base, system, general, depth + 1);
                        }
                    }
                    Err(reason) => self.unresolved.push(format!("`Include {value}` {reason}")),
                }
            }
        }
    }

    /// Whether reading the configuration makes OpenSSH run programs.
    #[must_use]
    pub fn runs_programs(&self) -> bool {
        self.files.iter().any(|file| file.document.runs_programs())
    }

    /// Finds out where a key is needed. Connects nowhere, and runs no programs
    /// that the configuration names.
    ///
    /// Hosts for which OpenSSH gives no answer are among the unresolved parts.
    ///
    /// # Errors
    /// Fails when a name is not usable.
    pub fn usage(&self, client: &Client, key: &KeyEntry) -> Result<Usage, RotationError> {
        let mut unresolved = self.unresolved.clone();
        // The names, and whether a section for exactly them names the key.
        let mut names: BTreeMap<String, bool> = BTreeMap::new();
        let mut names_open_key = false;
        for file in &self.files {
            let place = file.path.display();
            for section in file.document.sections() {
                let scope = &section.scope;
                let mut settings = section.settings.iter();
                let mut has_key = false;
                let mut is_unclear = false;
                for setting in settings.by_ref() {
                    if setting.option.eq_ignore_ascii_case("IdentityFile") {
                        has_key |= means_key(&setting.value, &key.path);
                        let value = setting.value.trim_start_matches("%d");
                        let value = value.replace("%%", "");
                        is_unclear |= value.contains(['%', '$']);
                    }
                }
                let is_open = file.is_open(scope);
                if is_unclear {
                    let text = "names a key with placeholders, which may be this one";
                    unresolved.push(format!("{} in {place} {text}", describe(scope)));
                }
                if has_key && is_open {
                    names_open_key = true;
                    let text = "uses this key for hosts that are not named";
                    unresolved.push(format!("{} in {place} {text}", describe(scope)));
                }
                let found = match scope {
                    Scope::Global => Vec::new(),
                    Scope::Match(criteria) => plain_match(criteria).unwrap_or_default(),
                    Scope::Host(patterns) => patterns.clone(),
                };
                for name in found {
                    if name.contains(['*', '?', '!']) {
                        continue;
                    }
                    if check_host_name(&name).is_err() {
                        let text = "is a name that cannot be checked";
                        unresolved.push(format!("`{name}` in {place} {text}"));
                        continue;
                    }
                    *names.entry(name).or_default() |= has_key;
                }
            }
        }
        if self.runs_programs() {
            unresolved.push(
                "the configuration runs programs (`Match exec`), so OpenSSH was not asked which \
                 hosts use this key"
                    .to_owned(),
            );
        } else {
            let unknown = names.iter().filter(|(_, uses)| !**uses);
            let unknown: Vec<_> = unknown.map(|(name, _)| name.clone()).collect();
            let checked = hosts_with_key(client, &unknown, &key.path)?;
            for name in checked.found {
                names.insert(name, true);
            }
            let others = hosts_with_key(client, &[OTHER_HOST.to_owned()], &key.path)?;
            unresolved.extend(describe_failures(
                checked.failed.into_iter().chain(others.failed),
            ));
            if !others.found.is_empty() && !names_open_key {
                let text = "OpenSSH tries this key for every host without a key of its own";
                unresolved.push(text.to_owned());
            }
        }
        let hosts = names.into_iter().filter(|(_, uses)| *uses);
        Ok(Usage {
            hosts: hosts.map(|(name, _)| name).collect(),
            unresolved,
        })
    }

    /// The places that name a key, whatever hosts they are for.
    #[must_use]
    pub fn mentions(&self, key: &KeyEntry) -> Vec<String> {
        let mut found = Vec::new();
        for file in &self.files {
            for section in file.document.sections() {
                let mut settings = section.settings.iter();
                if settings.any(|setting| {
                    setting.option.eq_ignore_ascii_case("IdentityFile")
                        && means_key(&setting.value, &key.path)
                }) {
                    let place = file.path.display();
                    found.push(format!("{} in {place}", describe(&section.scope)));
                }
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::KeyStore;
    use km_core::algorithm::SshAlgorithm;

    struct World {
        dir: tempfile::TempDir,
        key: KeyEntry,
    }

    impl World {
        /// `KEY` stands for the key, and `DIR` for the folder.
        fn new(files: &[(&str, &str)]) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = KeyStore::new(dir.path().join("keys"));
            let key = store.generate("id", SshAlgorithm::Ed25519, "", None);
            let key = key.unwrap();
            for (name, text) in files {
                let text = text
                    .replace("KEY", &key.path.display().to_string())
                    .replace("DIR", &dir.path().display().to_string());
                let path = dir.path().join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            Self { dir, key }
        }

        fn tree(&self) -> Tree {
            Tree::read(&[Root {
                path: self.dir.path().join("config"),
                system: false,
            }])
        }

        fn usage(&self) -> Usage {
            let client = Client::with_config(self.dir.path().join("config"));
            self.tree().usage(&client, &self.key).unwrap()
        }
    }

    #[test]
    fn hosts_in_included_files_are_found() {
        if !km_testkit::have_tools(&["ssh"]) {
            return;
        }
        let world = World::new(&[
            (
                "config",
                "Include DIR/conf.d/*.conf \"DIR/two words\" DIR/missing\n",
            ),
            (
                "conf.d/b.conf",
                "Host b other\n  IdentityFile KEY\nInclude DIR/relative/[a-c]?\n",
            ),
            ("conf.d/a.conf", "Host a\n  IdentityFile DIR/keys/none\n"),
            ("conf.d/.hidden.conf", "Host hidden\n  IdentityFile KEY\n"),
            ("conf.d/a.txt", "Host text\n  IdentityFile KEY\n"),
            (
                "two words",
                "Host \"c\"\n  IdentityFile KEY\nInclude DIR/config\n",
            ),
            (
                "relative/c1",
                "Match originalhost d,e\n  IdentityFile \"KEY\"\n",
            ),
        ]);
        let usage = world.usage();
        assert_eq!(usage.hosts, ["b", "c", "d", "e", "other"]);
        // OpenSSH itself gives up on files that include each other.
        assert_eq!(usage.unresolved.len(), 1, "{usage:?}");
        assert!(
            usage.unresolved[0].ends_with("Too many recursive configuration includes"),
            "{usage:?}"
        );
        assert_eq!(world.tree().files().len(), 5);
    }

    #[test]
    fn relative_names_start_at_the_folder_of_the_first_file() {
        let world = World::new(&[
            ("config", "Include conf.d/a\n"),
            ("conf.d/a", "Include b\n"),
            ("conf.d/b", "Host wrong\n"),
            ("b", "Host right\n"),
        ]);
        let tree = world.tree();
        assert!(tree.files()[2].document.host("right").is_some());
        assert_eq!(tree.files().len(), 3);
    }

    #[test]
    fn parts_for_unnamed_hosts_are_reported() {
        if !km_testkit::have_tools(&["ssh"]) {
            return;
        }
        for (text, expected) in [
            ("Host web *.corp\n  IdentityFile KEY\n", "`Host web *.corp`"),
            ("Match user me\n  IdentityFile KEY\n", "`Match user me`"),
            ("IdentityFile KEY\n", "before the first section"),
            ("Host *\n  Include DIR/more\n", "before the first section"),
            ("Host x\n  IdentityFile DIR/%r\n", "placeholders"),
            ("Include DIR/%h\n", "`Include"),
            ("Include ~someone/x\n", "`Include ~someone/x`"),
            ("Host a+b\n  IdentityFile KEY\n", "`a+b`"),
            ("Match exec \"exit 1\"\n  User me\n", "Match exec"),
        ] {
            let world = World::new(&[("config", text), ("more", "IdentityFile KEY\n")]);
            let found = world.usage().unresolved;
            assert_eq!(found.len(), 1, "{text}: {found:?}");
            assert!(found[0].contains(expected), "{text}: {found:?}");
        }
        for text in [
            "Host *\n  User me\n",
            "Host web\n  Include DIR/more\n",
            "Match host web\n  IdentityFile KEY\n",
        ] {
            let world = World::new(&[("config", text), ("more", "Host *\n IdentityFile KEY\n")]);
            assert_eq!(world.usage().unresolved, Vec::<String>::new(), "{text}");
        }
    }

    #[test]
    fn hosts_are_reported_when_openssh_rejects_the_configuration() {
        if !km_testkit::have_tools(&["ssh"]) {
            return;
        }
        let world = World::new(&[(
            "config",
            "FutureOption yes\nHost web\n  User me\nHost own\n  IdentityFile KEY\n\
             Host *\n  IdentityFile KEY\n",
        )]);
        let usage = world.usage();
        assert_eq!(usage.hosts, ["own"]);
        let [open, failed] = &usage.unresolved[..] else {
            panic!("{usage:?}");
        };
        assert!(open.contains("`Host *`"), "{open}");
        assert!(
            failed.contains("for `web`, hosts that are not named: "),
            "{failed}"
        );
        assert!(failed.contains("line 1: Bad configuration option: futureoption"));
        assert!(!failed.contains("own"), "{failed}");
    }

    #[test]
    fn programs_in_included_files_are_not_run() {
        let world = World::new(&[
            ("config", "Include DIR/more\nHost a\n  IdentityFile KEY\n"),
            ("more", "Match exec \"touch DIR/ran\"\n  User me\n"),
        ]);
        assert_eq!(world.usage().hosts, ["a"]);
        assert!(!world.dir.path().join("ran").exists());
        assert!(world.tree().runs_programs());
    }

    #[test]
    fn open_sections_change_only_on_request() {
        let text = "Host a\n  IdentityFile KEY\nHost *\n  IdentityFile KEY\n";
        let world = World::new(&[("config", text)]);
        let tree = world.tree();
        let replaced = format!("{}new\n", std::path::MAIN_SEPARATOR);
        let count = |everywhere| {
            let text = tree.files()[0].with_key(&world.key, "new", everywhere);
            text.unwrap().unwrap().matches(&replaced).count()
        };
        assert_eq!((count(false), count(true)), (1, 2));
        assert_eq!(tree.mentions(&world.key).len(), 2);
    }

    #[test]
    fn patterns_match_like_in_a_shell() {
        let check = |pattern: &str, name: &str| {
            let [pattern, name] = [pattern, name].map(|text| text.chars().collect::<Vec<_>>());
            matches(&pattern, &name)
        };
        for (pattern, name) in [
            ("*", ""),
            ("a*c", "abbc"),
            ("?[a-c]", "xb"),
            ("[!a]", "b"),
            ("[]]", "]"),
            ("a[", "a["),
        ] {
            assert!(check(pattern, name), "{pattern} {name}");
        }
        for (pattern, name) in [
            ("?", ""),
            ("a*c", "abb"),
            ("[!a]", "a"),
            ("[a-c]", "d"),
            ("a", "ab"),
        ] {
            assert!(!check(pattern, name), "{pattern} {name}");
        }
    }
}
