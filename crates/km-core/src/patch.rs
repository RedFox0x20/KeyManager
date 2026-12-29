//! Changes single values in the text of a TOML file. Everything else stays as it
//! is: comments, blank lines, the order and the line ends.
//!
//! Comments are never removed, not even with the value beside them.

use std::ops::Range;
use toml::{Table, Value};
use toml_edit::{Document, InlineTable, Item, Key};

type Span = Range<usize>;

/// Changes a text that contains `old` so that it contains `new`. Gives up if
/// that is not possible without writing the file anew.
pub fn patch(text: &str, old: &Table, new: &Table) -> Option<String> {
    let mut patch = Patch {
        text: text.to_owned(),
        line_end: if text.contains("\r\n") { "\r\n" } else { "\n" },
    };
    patch.table(&mut Vec::new(), old, new)?;
    // Whatever went wrong above must not reach the file.
    let result: Table = toml::from_str(&patch.text).ok()?;
    (result == *new).then_some(patch.text)
}

/// The entries between two brackets, which commas separate.
struct List {
    /// Right after the opening bracket.
    start: usize,
    /// The closing bracket.
    end: usize,
    /// In the order of the text.
    entries: Vec<Span>,
}

impl List {
    fn of(value: &toml_edit::Value, text: &str) -> Option<Self> {
        let ends: Option<Vec<_>> = match value {
            toml_edit::Value::Array(array) => array.iter().map(end).collect(),
            toml_edit::Value::InlineTable(table) => {
                let values = table.get_values();
                values.iter().map(|(_, value)| end(value)).collect()
            }
            _ => return None,
        };
        let mut ends = ends?;
        ends.sort_unstable();
        let brackets = value.span()?;
        let start = brackets.start + 1;
        // Keys do not tell where they begin if several share their first part.
        let mut from = start;
        let entries = ends.into_iter().map(|end| {
            let start = from + filling(&text[from..end]);
            from = end;
            start..end
        });
        Some(Self {
            start,
            entries: entries.collect(),
            end: brackets.end - 1,
        })
    }

    /// The text between an entry and the next one, or the end.
    fn gap_after(&self, index: usize) -> Span {
        let next = self.entries.get(index + 1);
        self.entries[index].end..next.map_or(self.end, |next| next.start)
    }
}

fn end(value: &toml_edit::Value) -> Option<usize> {
    Some(value.span()?.end)
}

/// The length of the spaces, commas and comments at the start.
fn filling(text: &str) -> usize {
    let mut in_comment = false;
    let entry = text.find(|c: char| {
        in_comment = c != '\n' && (in_comment || c == '#');
        !in_comment && !c.is_whitespace() && c != ','
    });
    entry.unwrap_or(text.len())
}

/// A table that is not written with dotted keys.
struct Section<'d> {
    path: Vec<&'d str>,
    table: &'d toml_edit::Table,
}

impl<'d> Section<'d> {
    fn full_path(&self, keys: &[&'d Key]) -> Vec<&'d str> {
        let names = keys.iter().map(|key| key.get());
        self.path.iter().copied().chain(names).collect()
    }

    fn header(&self) -> Option<Span> {
        let has_one = !self.path.is_empty() && !self.table.is_implicit();
        self.table.span().filter(|_| has_one)
    }
}

/// All sections in and below a table, and where arrays of tables begin.
fn sections<'d>(
    path: &[&'d str],
    table: &'d toml_edit::Table,
    found: &mut (Vec<Section<'d>>, Vec<usize>),
) {
    if !table.is_dotted() {
        let path = path.to_vec();
        found.0.push(Section { path, table });
    }
    for (name, item) in table {
        match item {
            Item::Table(child) => sections(&[path, &[name]].concat(), child, found),
            Item::ArrayOfTables(array) => found.1.extend(array.span().map(|span| span.start)),
            _ => {}
        }
    }
}

fn all_sections(document: &Document<String>) -> (Vec<Section<'_>>, Vec<usize>) {
    let mut found = Default::default();
    sections(&[], document.as_table(), &mut found);
    found
}

fn find<'d>(document: &'d Document<String>, path: &[&str]) -> Option<&'d Item> {
    path.iter().try_fold(document.as_item(), |item, name| {
        item.as_table_like()?.get(name)
    })
}

/// The innermost table in braces around an entry, and the length of its path.
fn braces_around<'d>(
    document: &'d Document<String>,
    path: &[&str],
) -> Option<(usize, &'d InlineTable)> {
    (1..path.len()).rev().find_map(|length| {
        let table = find(document, &path[..length])?.as_inline_table()?;
        (!table.is_dotted()).then_some((length, table))
    })
}

fn dotted(path: &[&str]) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let parts = path.iter().map(|name| {
        if !name.is_empty() && name.chars().all(is_plain) {
            (*name).to_owned()
        } else {
            quoted(name)
        }
    });
    parts.collect::<Vec<_>>().join(".")
}

/// A text in quotes, always on one line. TOML knows all escapes of JSON.
fn quoted(text: &str) -> String {
    let json = serde_json::Value::from(text).to_string();
    // JSON allows this one, but TOML does not.
    json.replace('\u{7f}', "\\u007f")
}

/// A value on one line.
fn inline(value: &Value) -> String {
    match value {
        Value::String(text) => quoted(text),
        Value::Array(values) => {
            let values: Vec<_> = values.iter().map(inline).collect();
            format!("[{}]", values.join(", "))
        }
        Value::Table(table) if table.is_empty() => "{}".to_owned(),
        Value::Table(table) => {
            let entries = table.iter().map(|(name, value)| assignment(&[name], value));
            format!("{{ {} }}", entries.collect::<Vec<_>>().join(", "))
        }
        _ => value.to_string(),
    }
}

fn assignment(path: &[&str], value: &Value) -> String {
    format!("{} = {}", dotted(path), inline(value))
}

fn is_simple(value: &Value) -> bool {
    !value.is_table() && !value.is_array()
}

struct Patch {
    text: String,
    line_end: &'static str,
}

impl Patch {
    fn parse(&self) -> Option<Document<String>> {
        Document::parse(self.text.clone()).ok()
    }

    fn table<'v>(&mut self, path: &mut Vec<&'v str>, old: &'v Table, new: &'v Table) -> Option<()> {
        let added = new.keys().filter(|name| !old.contains_key(*name));
        for name in old.keys().chain(added) {
            let (old, new) = (old.get(name), new.get(name));
            if old == new {
                continue;
            }
            path.push(name);
            match (old, new) {
                (Some(Value::Table(old)), Some(value @ Value::Table(new))) => {
                    self.table(path, old, new)?;
                    // Without entries, only a header or braces keep a table.
                    if new.is_empty() && find(&self.parse()?, path).is_none() {
                        self.insert(path, value)?;
                    }
                }
                (Some(Value::Array(old)), Some(Value::Array(new))) => self.array(path, old, new)?,
                (Some(old), Some(new)) if is_simple(old) && is_simple(new) => {
                    let span = find(&self.parse()?, path)?.as_value()?.span()?;
                    self.text.replace_range(span, &inline(new));
                }
                (old, new) => {
                    if old.is_some() {
                        self.remove(path)?;
                    }
                    if let Some(new) = new {
                        self.insert(path, new)?;
                    }
                }
            }
            path.pop();
        }
        Some(())
    }

    /// Changes only the entries that differ, so that comments beside the others
    /// stay where they belong.
    fn array(&mut self, path: &[&str], old: &[Value], new: &[Value]) -> Option<()> {
        let same = |(a, b): &(&Value, &Value)| a == b;
        let start = old.iter().zip(new).take_while(same).count();
        let (old, new) = (&old[start..], &new[start..]);
        let end = old.iter().rev().zip(new.iter().rev());
        let end = end.take_while(same).count();
        let (old, new) = (&old[..old.len() - end], &new[..new.len() - end]);
        let list = |patch: &Self| List::of(find(&patch.parse()?, path)?.as_value()?, &patch.text);

        let common = old.len().min(new.len());
        for (index, value) in (start..).zip(&new[..common]) {
            let span = list(self)?.entries.get(index)?.clone();
            self.text.replace_range(span, &inline(value));
        }
        for _ in common..old.len() {
            self.remove_entry(&list(self)?, start + common);
        }
        for (index, value) in (start + common..).zip(&new[common..]) {
            self.insert_entry(&list(self)?, index, &inline(value));
        }
        Some(())
    }

    /// Removes a value, or a table with everything in it.
    fn remove(&mut self, path: &[&str]) -> Option<()> {
        loop {
            let document = self.parse()?;
            if let Some((length, table)) = braces_around(&document, path) {
                let values = table.get_values();
                let below = |(keys, _): &&(Vec<&Key>, _)| {
                    let names = keys.iter().map(|key| key.get());
                    names
                        .take(path.len() - length)
                        .eq(path[length..].iter().copied())
                };
                let Some((_, value)) = values.iter().find(below) else {
                    return Some(());
                };
                let gone = end(value)?;
                let list = List::of(&table.clone().into(), &self.text)?;
                let index = list.entries.iter().position(|entry| entry.end == gone)?;
                if !self.lift_comments(list.entries[index].start, value)? {
                    self.remove_entry(&list, index);
                }
                continue;
            }
            let (sections, _) = all_sections(&document);
            let line = sections.iter().find_map(|section| {
                let mut values = section.table.get_values().into_iter();
                values.find(|(keys, _)| section.full_path(keys).starts_with(path))
            });
            if let Some((keys, value)) = line {
                let line = self.line(&keys, value)?;
                if !self.lift_comments(line.start, value)? {
                    self.cut(line);
                }
                continue;
            }
            let below = |section: &&Section<'_>| section.path.starts_with(path);
            let header = sections.iter().filter(below).find_map(Section::header);
            let Some(header) = header else {
                return Some(());
            };
            self.cut(header);
        }
    }

    /// Moves the comments inside a value with several lines in front of its
    /// entry, before that is removed. Returns whether there were any.
    fn lift_comments(&mut self, entry: usize, value: &toml_edit::Value) -> Option<bool> {
        let mut comments = Vec::new();
        self.comments(value, &mut comments);
        if comments.is_empty() {
            return Some(false);
        }
        let line = self.line_start(entry);
        let indent = self.text[line..line + self.spaces_at(line)].to_owned();
        self.text.replace_range(value.span()?, "0");
        for comment in comments.iter().rev() {
            let line = format!("{comment}{}{indent}", self.line_end);
            self.text.insert_str(entry, &line);
        }
        Some(true)
    }

    /// Collects the comments inside a value with several lines.
    fn comments(&self, value: &toml_edit::Value, found: &mut Vec<String>) {
        let Some(list) = List::of(value, &self.text) else {
            return;
        };
        let mut inner: Vec<_> = match value {
            toml_edit::Value::InlineTable(table) => {
                let values = table.get_values();
                values.into_iter().map(|(_, value)| value).collect()
            }
            _ => value.as_array().into_iter().flatten().collect(),
        };
        inner.sort_unstable_by_key(|value| end(value));
        let mut from = list.start;
        for (entry, value) in list.entries.iter().zip(inner) {
            self.comments_between(from..entry.start, found);
            self.comments(value, found);
            from = entry.end;
        }
        self.comments_between(from..list.end, found);
    }

    fn comments_between(&self, gap: Span, found: &mut Vec<String>) {
        let lines = self.text[gap].lines();
        let comments = lines.filter_map(|line| Some(line[line.find('#')?..].trim_end().to_owned()));
        found.extend(comments);
    }

    fn remove_entry(&mut self, list: &List, index: usize) {
        let entry = list.entries[index].clone();
        if let Some(comma) = self.comma(list.gap_after(index)) {
            if self.text[entry.end..comma].trim().is_empty() {
                let end = comma + 1 + self.spaces_at(comma + 1);
                // Spaces in front of a comment or the bracket stay.
                let is_last = index + 1 == list.entries.len();
                self.cut(entry.start..if is_last { comma + 1 } else { end });
            } else {
                self.text.remove(comma);
                self.cut(entry);
            }
            return;
        }
        // The last one. The comma in front of it would be left over.
        let before = index.checked_sub(1);
        let comma = before.and_then(|index| self.comma(list.gap_after(index)));
        match comma {
            Some(comma)
                if self.text[comma + 1..entry.start]
                    .trim_matches([' ', '\t'])
                    .is_empty() =>
            {
                self.text.replace_range(comma..entry.end, "");
            }
            _ => {
                self.cut(entry);
                if let Some(comma) = comma {
                    self.text.remove(comma);
                }
            }
        }
    }

    /// Inserts an entry so that it gets this position.
    fn insert_entry(&mut self, list: &List, index: usize, text: &str) {
        let Some(before) = index.checked_sub(1) else {
            let comma = if list.entries.is_empty() { "" } else { ", " };
            let at = list.entries.first().map_or(list.start, |next| next.start);
            self.text.insert_str(at, &format!("{text}{comma}"));
            return;
        };
        let entry = list.entries[before].clone();
        let gap = list.gap_after(before);
        let indent = self.text[self.line_start(entry.start)..entry.start].to_owned();
        let comma = self.comma(gap);
        let after = comma.map_or(entry.end, |comma| comma + 1);
        let line = after + self.text[after..].lines().next().map_or(0, str::len);
        let rest = self.text[after..line].trim_start();
        if !indent.trim().is_empty() || !(rest.is_empty() || rest.starts_with('#')) {
            self.text.insert_str(entry.end, &format!(", {text}"));
            return;
        }
        // Every entry has a line, so this one gets its own too.
        let end = if comma.is_some() { "," } else { "" };
        let new = format!("{}{indent}{text}{end}", self.line_end);
        self.text.insert_str(line, &new);
        if comma.is_none() {
            self.text.insert(entry.end, ',');
        }
    }

    fn insert(&mut self, path: &[&str], value: &Value) -> Option<()> {
        let document = self.parse()?;
        let (name, parent) = path.split_last()?;
        if let Some((length, table)) = braces_around(&document, path) {
            let text = assignment(&path[length..], value);
            let list = List::of(&table.clone().into(), &self.text)?;
            if list.entries.is_empty() {
                // As in `{ name = value }`.
                let close = if self.spaces_at(list.start) == 0 {
                    " "
                } else {
                    ""
                };
                self.text.insert_str(list.start, &format!(" {text}{close}"));
            } else {
                self.insert_entry(&list, list.entries.len(), &text);
            }
            return Some(());
        }
        let parent_table = find(&document, parent).and_then(Item::as_table);
        let is_dotted = parent_table.is_some_and(toml_edit::Table::is_dotted);
        if !is_dotted && let Value::Table(table) = value {
            self.append(&section(path, table));
            return Some(());
        }
        // Dotted keys belong to the section around them.
        let (sections, arrays) = all_sections(&document);
        let around = |section: &&Section<'_>| parent.starts_with(&section.path);
        let around = sections.iter().filter(around);
        let home = around.max_by_key(|section| section.path.len())?;
        let is_new = home.path.len() < parent.len() || home.table.is_implicit();
        if !is_dotted && !parent.is_empty() && is_new {
            let table = Table::from_iter([((*name).to_owned(), value.clone())]);
            self.append(&section(parent, &table));
            return Some(());
        }

        let text = assignment(&path[home.path.len()..], value);
        let values = home.table.get_values();
        let related = values
            .iter()
            .filter(|(keys, _)| !is_dotted || home.full_path(keys).starts_with(parent));
        let spans = related.filter_map(|(keys, value)| self.line(keys, value));
        if let Some(last) = spans.max_by_key(|span| span.end) {
            let indent = self.text[self.line_start(last.start)..last.start].to_owned();
            self.insert_line(self.next_line(last.end), &format!("{indent}{text}"));
        } else if let Some(header) = home.header() {
            self.insert_line(self.next_line(header.end), &text);
        } else {
            // Values without a section must come before the first one.
            let headers = sections.iter().filter_map(Section::header);
            let headers = headers.map(|header| header.start).chain(arrays);
            if let Some(first) = headers.min() {
                let at = self.before_comments(first);
                self.insert_line(at, &format!("{text}{}", self.line_end));
            } else {
                self.insert_line(self.text.len(), &text);
            }
        }
        Some(())
    }

    /// Adds lines for a section at the end.
    fn append(&mut self, lines: &[String]) {
        if !self.text.is_empty() {
            let is_open = !self.text.ends_with('\n');
            let empty_line = [self.line_end; 2].concat();
            if is_open {
                self.text += self.line_end;
            }
            if !self.text.ends_with(&empty_line) {
                self.text += self.line_end;
            }
        }
        for line in lines {
            self.text += line;
            self.text += self.line_end;
        }
    }

    fn insert_line(&mut self, at: usize, line: &str) {
        let is_open = at > 0 && !self.text[..at].ends_with('\n');
        let start = if is_open { self.line_end } else { "" };
        let line = format!("{start}{line}{}", self.line_end);
        self.text.insert_str(at, &line);
    }

    /// Removes a part, and its line if nothing else is there.
    fn cut(&mut self, span: Span) {
        let start = self.line_start(span.start);
        let is_first = self.text[start..span.start].trim().is_empty();
        let end = span.end + self.spaces_at(span.end);
        let next = self.next_line(end);
        let range = if !is_first {
            span
        } else if self.text[end..next].trim().is_empty() {
            start..next
        } else {
            span.start..end
        };
        self.text.replace_range(range, "");
    }

    /// The first comma that is not part of a comment.
    fn comma(&self, gap: Span) -> Option<usize> {
        let mut in_comment = false;
        let mut letters = self.text[gap.clone()].char_indices();
        let (at, _) = letters.find(|(_, c)| {
            in_comment = *c != '\n' && (in_comment || *c == '#');
            *c == ',' && !in_comment
        })?;
        Some(gap.start + at)
    }

    /// How many spaces and tabs are there.
    fn spaces_at(&self, at: usize) -> usize {
        let rest = &self.text[at..];
        rest.len() - rest.trim_start_matches([' ', '\t']).len()
    }

    /// An entry that has its own line, without the spaces in front.
    fn line(&self, keys: &[&Key], value: &toml_edit::Value) -> Option<Span> {
        let start = self.line_start(keys.last()?.span()?.start);
        Some(start + self.spaces_at(start)..end(value)?)
    }

    fn line_start(&self, at: usize) -> usize {
        self.text[..at].rfind('\n').map_or(0, |end| end + 1)
    }

    fn next_line(&self, at: usize) -> usize {
        let end = self.text[at..].find('\n');
        end.map_or(self.text.len(), |end| at + end + 1)
    }

    /// Goes back over the lines with comments right above this one.
    fn before_comments(&self, at: usize) -> usize {
        let mut start = self.line_start(at);
        while start > 0 {
            let above = self.line_start(start - 1);
            if !self.text[above..start].trim_start().starts_with('#') {
                break;
            }
            start = above;
        }
        start
    }
}

/// The lines of a new section, with those below it.
fn section(path: &[&str], table: &Table) -> Vec<String> {
    let (tables, values): (Vec<_>, Vec<_>) = table.iter().partition(|(_, value)| value.is_table());
    let mut lines = Vec::new();
    if !values.is_empty() || tables.is_empty() {
        lines.push(format!("[{}]", dotted(path)));
    }
    lines.extend(
        values
            .iter()
            .map(|(name, value)| assignment(&[name], value)),
    );
    for (name, value) in tables {
        if let Value::Table(table) = value {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.extend(section(&[path, &[name]].concat(), table));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Applies a change to the contents, and checks the whole text.
    #[track_caller]
    fn check(text: &str, change: impl Fn(&mut Table), expected: &str) {
        let old: Table = toml::from_str(text).unwrap();
        let mut new = old.clone();
        change(&mut new);
        assert_eq!(patch(text, &old, &new).as_deref(), Some(expected));
        // The same with the line ends of Windows.
        let windows = |text: &str| text.replace('\n', "\r\n");
        let result = patch(&windows(text), &old, &new);
        assert_eq!(result, Some(windows(expected)));
    }

    fn table<'t>(root: &'t mut Table, name: &str) -> &'t mut Table {
        root[name].as_table_mut().unwrap()
    }

    fn set(root: &mut Table, name: &str, value: impl Into<Value>) {
        root.insert(name.to_owned(), value.into());
    }

    const SAMPLE: &str = "# My settings.\n\nterminal = 'kitty' # fast\n\n\n[ agent ]  # keys\n\
                          # Work\n  gnupg=true\n\n# The end.\n";

    #[test]
    fn only_the_value_changes() {
        let change = |t: &mut Table| {
            set(t, "terminal", "foot");
            set(table(t, "agent"), "gnupg", false);
        };
        let expected = SAMPLE
            .replace("'kitty'", "\"foot\"")
            .replace("true", "false");
        check(SAMPLE, change, &expected);
    }

    #[test]
    fn comments_stay_when_values_go() {
        let expected = "# My settings.\n\n# fast\n\n\n[ agent ]  # keys\n# Work\n\n# The end.\n";
        let change = |t: &mut Table| {
            t.remove("terminal");
            table(t, "agent").remove("gnupg");
        };
        check(SAMPLE, change, expected);
        let expected =
            "# My settings.\n\nterminal = 'kitty' # fast\n\n\n# keys\n# Work\n\n# The end.\n";
        check(SAMPLE, |t| drop(t.remove("agent")), expected);
    }

    #[test]
    fn new_values_follow_the_others() {
        let change = |t: &mut Table| {
            set(t, "future", 1);
            set(table(t, "agent"), "lock", true);
            set(t, "extra", Table::from_iter([("a b".to_owned(), 2.into())]));
        };
        let expected = "# My settings.\n\nterminal = 'kitty' # fast\nfuture = 1\n\n\n\
                        [ agent ]  # keys\n# Work\n  gnupg=true\n  lock = true\n\n# The end.\n\n\
                        [extra]\n\"a b\" = 2\n";
        check(SAMPLE, change, expected);
        // The last line has no end.
        let old = toml::from_str("[a]").unwrap();
        let new = toml::from_str("a.b = 1").unwrap();
        assert_eq!(patch("[a]", &old, &new).as_deref(), Some("[a]\nb = 1\n"));
        let expected = "# Top.\n\nb = 1\n\n# About a.\n[a]\nc = 1\n";
        let text = "# Top.\n\n# About a.\n[a]\nc = 1\n";
        check(text, |t| set(t, "b", 1), expected);
        check("[[a]]\n", |t| set(t, "b", 1), "b = 1\n\n[[a]]\n");
        check(
            "# Only this.\n",
            |t| set(t, "b", 1),
            "# Only this.\nb = 1\n",
        );
        // The section exists only through the one below it.
        let expected = "[a.x]\nb = 1\n\n[a]\nc = 2\n";
        check("[a.x]\nb = 1\n", |t| set(table(t, "a"), "c", 2), expected);
    }

    #[test]
    fn tables_in_braces_are_changed_inside() {
        let text = "a = { x = 1,  y = 'b' , z.w = 3 } # all\n";
        let change = |t: &mut Table| {
            let a = table(t, "a");
            set(a, "x", 2);
            a.remove("y");
            set(table(a, "z"), "v", 4);
            a.insert("n".to_owned(), Table::new().into());
        };
        let expected = "a = { x = 2,  z.w = 3, z.v = 4, n = {} } # all\n";
        check(text, change, expected);
        let clear = |t: &mut Table| table(t, "a").clear();
        check("a = { x = 1 }\n", clear, "a = {  }\n");
        check(
            "a = {}\n",
            |t| set(table(t, "a"), "b", 1),
            "a = { b = 1 }\n",
        );
        let text = "a = {\n  # One.\n  x = 1, # first\n  y = 2 # second\n}\n";
        let expected = "a = {\n  # One.\n  # first\n  y = 2, # second\n  z = 3\n}\n";
        let change = |t: &mut Table| {
            table(t, "a").remove("x");
            set(table(t, "a"), "z", 3);
        };
        check(text, change, expected);
    }

    #[test]
    fn dotted_keys_in_braces_are_told_apart() {
        let text = "t = {\n  a.x = 1 # x\n  , # comma\n  a.y = [ # y\n    1 ]\n}\n";
        let change = |t: &mut Table| drop(table(table(t, "t"), "a").remove("y"));
        let expected = "t = {\n  a.x = 1 # x\n   # comma\n  # y\n}\n";
        check(text, change, expected);
    }

    #[test]
    fn dotted_keys_stay_dotted() {
        let text = "agent.gnupg = true # yes\nagent . \"lock\" = false\nother = 1\n";
        let change = |t: &mut Table| {
            let agent = table(t, "agent");
            agent.remove("gnupg");
            set(agent, "lock", true);
            set(agent, "time", 5);
            set(
                agent,
                "deep",
                Table::from_iter([("a".to_owned(), 1.into())]),
            );
        };
        let expected = "# yes\nagent . \"lock\" = true\nagent.deep = { a = 1 }\nagent.time = 5\n\
                        other = 1\n";
        check(text, change, expected);
        check(text, |t| drop(t.remove("agent")), "# yes\nother = 1\n");
        // An empty table differs from none.
        let expected = "# yes\nother = 1\n\n[agent]\n";
        check(text, |t| table(t, "agent").clear(), expected);
    }

    #[test]
    fn arrays_over_several_lines_keep_their_layout() {
        let text = "[a]\nl = [\n  # Work\n  \"a\", # first\n  \"b\", # second\n  \"c\" # last, really\n] # list\n";
        let list = |values: &'static [&'static str]| {
            move |t: &mut Table| set(table(t, "a"), "l", values.to_vec())
        };
        let expected = "[a]\nl = [\n  # Work\n  \"a\", # first\n  # second\n  \"c\" # last, really\n] # list\n";
        check(text, list(&["a", "c"]), expected);
        let expected = text.replace("\"c\" # last, really", "\"c\", # last, really\n  \"d\"");
        check(text, list(&["a", "b", "c", "d"]), &expected);
        let expected = "[a]\nl = [\n  # Work\n  \"a\", # first\n  \"b\" # second\n  # last, really\n] # list\n";
        check(text, list(&["a", "b"]), expected);
        let expected = "[a]\n# Work\n# first\n# second\n# last, really\n# list\n";
        check(text, |t| drop(table(t, "a").remove("l")), expected);
        let text = "l = [\n\t1,\n\t2,\n]\n";
        let set_to = |values: &'static [i64]| move |t: &mut Table| set(t, "l", values.to_vec());
        check(
            text,
            set_to(&[1, 2, 3, 4]),
            "l = [\n\t1,\n\t2,\n\t3,\n\t4,\n]\n",
        );
        check(text, set_to(&[1]), "l = [\n\t1,\n]\n");
    }

    #[test]
    fn arrays_on_one_line_stay_there() {
        let set_to = |values: &'static [i64]| move |t: &mut Table| set(t, "l", values.to_vec());
        let text = "l = [ 1, 2,3 ]\n";
        let cases: [(&[i64], _); 7] = [
            (&[1, 3], "l = [ 1, 3 ]\n"),
            (&[2, 3], "l = [ 2,3 ]\n"),
            (&[1, 2], "l = [ 1, 2 ]\n"),
            (&[0, 1, 2, 3], "l = [ 0, 1, 2,3 ]\n"),
            (&[1, 2, 3, 4], "l = [ 1, 2,3, 4 ]\n"),
            (&[1, 9, 3], "l = [ 1, 9,3 ]\n"),
            (&[], "l = [  ]\n"),
        ];
        for (values, expected) in cases {
            check(text, set_to(values), expected);
        }
        check("l = []\n", set_to(&[1, 2]), "l = [1, 2]\n");
    }

    #[test]
    fn unusual_values_can_be_written() {
        for text in [
            "a\nb",
            "it's \"so\"",
            "back\\slash",
            "\u{1b}\u{7f}",
            "é, # no comment",
        ] {
            let old: Table = toml::from_str("x = [\"a, # b\"]\n").unwrap();
            let mut new = old.clone();
            set(&mut new, text, text);
            set(&mut new, "x", vec!["a, # b", text]);
            let result = patch("x = [\"a, # b\"]\n", &old, &new);
            assert!(result.is_some(), "{text:?}");
        }
        // A mark at the start of the file, as some editors write it.
        let old: Table = toml::from_str("a = 1\n").unwrap();
        let mut new = old.clone();
        set(&mut new, "a", 2);
        let result = patch("\u{feff}a = 1\n", &old, &new);
        assert_eq!(result.as_deref(), Some("\u{feff}a = 2\n"));
    }
}
