//! Changing `config.toml` of the user, which keeps its comments, its order and the keys that are
//! not changed.

use super::Config;
use std::io::ErrorKind;
use std::path::Path;
use toml_edit::{DocumentMut, Item, Table, Value};

/// One key of the file that is to be set, or taken out so that the default counts.
pub struct Change {
    /// Whether the key is in the `[limits]` table.
    pub limit: bool,
    pub key: &'static str,
    pub value: Option<Value>,
}

impl Change {
    /// Set a key outside of every table to `word`.
    pub fn word(key: &'static str, word: &str) -> Self {
        Change { limit: false, key, value: Some(Value::from(word)) }
    }
}

/// The text of the file, empty when there is none.
pub fn text_of(file: &Path) -> Result<String, String> {
    match std::fs::read_to_string(file) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e.to_string()),
    }
}

/// `text` with `changes`.
pub fn changed(text: &str, changes: &[Change]) -> Result<String, String> {
    if let Some(why) = Config::problem(text) {
        return Err(why);
    }
    let mut doc = text.parse::<DocumentMut>().map_err(|e| e.to_string())?;
    for change in changes {
        let table = match change.limit {
            true => doc.entry("limits").or_insert_with(|| Item::Table(Table::new())).as_table_like_mut().ok_or("limits is not a table")?,
            false => doc.as_table_mut(),
        };
        if table.get(change.key).is_some_and(|item| !item.is_value()) {
            return Err(format!("{} is a table there, and not a value", change.key));
        }
        match (&change.value, table.get_mut(change.key).and_then(Item::as_value_mut)) {
            (Some(new), Some(old)) => {
                let decor = old.decor().clone();
                *old = new.clone();
                *old.decor_mut() = decor;
            }
            (Some(new), None) => {
                table.insert(change.key, Item::Value(new.clone()));
            }
            (None, _) => {
                table.remove(change.key);
            }
        }
    }
    let new = doc.to_string();
    Ok(match text.contains("\r\n") {
        true => new.replace("\r\n", "\n").replace('\n', "\r\n"),
        false => new,
    })
}

/// Change the file through another one that takes its place. A link stays a link.
pub fn write(file: &Path, changes: &[Change]) -> Result<(), String> {
    let failed = |why: String| format!("{} was not changed: {why}", file.display());
    let new = changed(&text_of(file).map_err(failed)?, changes).map_err(failed)?;
    let write = || -> std::io::Result<()> {
        let target = match std::fs::canonicalize(file) {
            Ok(target) => target,
            Err(_) if file.is_symlink() => return Err(std::io::Error::other("it is a link to a file that is not there")),
            Err(_) => file.to_path_buf(),
        };
        if let Some(folder) = target.parent() {
            std::fs::create_dir_all(folder)?;
        }
        let permissions = std::fs::metadata(&target).ok().map(|m| m.permissions());
        if permissions.as_ref().is_some_and(std::fs::Permissions::readonly) {
            return Err(std::io::Error::other("the file is read only"));
        }
        let beside = target.with_extension("toml.new");
        std::fs::write(&beside, &new)?;
        if let Some(permissions) = permissions {
            std::fs::set_permissions(&beside, permissions)?;
        }
        std::fs::rename(&beside, &target)
    };
    write().map_err(|e| failed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(limit: bool, key: &'static str, value: impl Into<Value>) -> Change {
        Change { limit, key, value: Some(value.into()) }
    }

    #[test]
    fn a_change_keeps_comments_order_and_what_is_not_shown() {
        let before = "# mine\nsandbox = \"auto\" # keep\nmodel = \"a\"  # the model\n\n[limits] # slow machine\nengines = 1\nworkflows = 1 # one\n";
        let after = changed(before, &[set(false, "model", "b"), set(true, "workflows", 3), set(true, "analyzers", 1), set(false, "effort", "high")]).unwrap();
        assert_eq!(after, "# mine\nsandbox = \"auto\" # keep\nmodel = \"b\"  # the model\neffort = \"high\"\n\n[limits] # slow machine\nengines = 1\nworkflows = 3 # one\nanalyzers = 1\n");
        let out = changed(&after, &[Change { limit: false, key: "model", value: None }]).unwrap();
        assert!(!out.contains("model =") && out.contains("engines = 1"), "{out}");
        assert_eq!(changed("", &[set(true, "workflows", 2)]).unwrap(), "[limits]\nworkflows = 2\n");
        assert_eq!(changed("a = 1\r\n", &[set(false, "conversations", false)]).unwrap(), "a = 1\r\nconversations = false\r\n");
    }

    #[test]
    fn the_terminal_is_set_above_the_tables_and_replaces_a_value_that_is_not_one() {
        let limits = "[limits]\nengines = 1\n";
        assert_eq!(changed(limits, &[Change::word("terminal", "rex")]).unwrap(), "terminal = \"rex\"\n[limits]\nengines = 1\n");
        let before = "terminal = 3 # mine\n";
        assert_eq!(changed(before, &[Change::word("terminal", "off")]).unwrap(), "terminal = \"off\" # mine\n");
        // A table has more than one value, which are not thrown away.
        assert!(changed("[terminal]\nkind = \"rex\"\n", &[Change::word("terminal", "off")]).unwrap_err().contains("table"));
    }

    #[test]
    fn a_missing_file_and_its_folder_are_made() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("chennai/config.toml");
        write(&file, &[Change::word("terminal", "ghostty")]).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "terminal = \"ghostty\"\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_file_stays_a_link_and_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let (real, link) = (dir.path().join("real.toml"), dir.path().join("config.toml"));
        std::fs::write(&real, "").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        write(&link, &[set(false, "effort", "low")]).unwrap();
        assert!(link.symlink_metadata().unwrap().is_symlink());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "effort = \"low\"\n");
        assert_eq!(real.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        // One that leads nowhere is not replaced.
        std::fs::remove_file(&real).unwrap();
        assert!(write(&link, &[set(false, "effort", "low")]).unwrap_err().contains("not there"));
        assert!(link.is_symlink());
    }
}
