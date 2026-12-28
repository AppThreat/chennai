//! Color themes as Ghostty writes them: the files, where they are found, what the user's
//! Ghostty config says, and the themes that are built in. Both interfaces read them here, and
//! both repair their contrast with [`color`].

pub mod color;

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};

/// The most bytes of a theme or config file that are read.
const MOST: u64 = 64 * 1024;
/// The most themes that are listed, and config files that are followed.
const THEMES: usize = 4000;
const CONFIGS: usize = 16;

/// The themes that are built in, under the names Ghostty gives them. Their licences are in
/// `assets/themes`.
pub const BUILTIN: [(&str, &str); 8] = [
    ("Catppuccin Latte", include_str!("../assets/themes/Catppuccin Latte")),
    ("Catppuccin Mocha", include_str!("../assets/themes/Catppuccin Mocha")),
    ("Dracula", include_str!("../assets/themes/Dracula")),
    ("Nord", include_str!("../assets/themes/Nord")),
    ("One Half Light", include_str!("../assets/themes/One Half Light")),
    ("Rose Pine", include_str!("../assets/themes/Rose Pine")),
    ("Rose Pine Dawn", include_str!("../assets/themes/Rose Pine Dawn")),
    ("iTerm2 Solarized Light", include_str!("../assets/themes/iTerm2 Solarized Light")),
];

/// The colours of a theme, each as `0xRRGGBB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Colors {
    pub background: u32,
    pub foreground: u32,
    pub palette: [u32; 16],
    pub cursor: Option<u32>,
    pub selection: Option<u32>,
    pub selection_text: Option<u32>,
}

/// What Ghostty uses where nothing is set.
const DEFAULTS: Colors = Colors {
    background: 0x282c34,
    foreground: 0xffffff,
    palette: [
        0x1d1f21, 0xcc6666, 0xb5bd68, 0xf0c674, 0x81a2be, 0xb294bb, 0x8abeb7, 0xc5c8c6, 0x666666, 0xd54e53, 0xb9ca4a,
        0xe7c547, 0x7aa6da, 0xc397d8, 0x70c0b1, 0xeaeaea,
    ],
    cursor: None,
    selection: None,
    selection_text: None,
};

impl Colors {
    /// Whether the text is lighter than what it is on.
    pub fn dark(&self) -> bool {
        lightness(self.foreground) > lightness(self.background)
    }
}

fn lightness(rgb: u32) -> u32 {
    let [_, r, g, b] = rgb.to_be_bytes().map(u32::from);
    r * 299 + g * 587 + b * 114
}

/// What one theme or config file sets.
#[derive(Debug, Clone, Default)]
struct Set {
    background: Option<u32>,
    foreground: Option<u32>,
    palette: BTreeMap<u8, u32>,
    cursor: Option<u32>,
    selection: Option<u32>,
    selection_text: Option<u32>,
}

/// A colour as Ghostty takes it: hexadecimal with or without `#`, three or six digits, or one of
/// the common names of X11.
fn colour(value: &str) -> Option<u32> {
    let named = match value.to_ascii_lowercase().as_str() {
        "black" => Some(0x000000),
        "white" => Some(0xffffff),
        "red" => Some(0xff0000),
        "green" => Some(0x00ff00),
        "blue" => Some(0x0000ff),
        "yellow" => Some(0xffff00),
        "cyan" => Some(0x00ffff),
        "magenta" => Some(0xff00ff),
        "gray" | "grey" => Some(0xbebebe),
        "orange" => Some(0xffa500),
        "purple" => Some(0xa020f0),
        _ => None,
    };
    if named.is_some() {
        return named;
    }
    let digits = value.strip_prefix('#').unwrap_or(value);
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let number = u32::from_str_radix(digits, 16).ok()?;
    match digits.len() {
        6 => Some(number),
        3 => Some([8, 4, 0].iter().fold(0, |all, shift| (all << 8) | (((number >> shift) & 0xf) * 0x11))),
        _ => None,
    }
}

/// `key = value`, or nothing for a comment and an empty line. A value may be in quotes.
fn entry(line: &str) -> Option<(&str, &str)> {
    let line = line.trim_start_matches('\u{feff}').trim();
    if line.starts_with('#') {
        return None;
    }
    let (key, value) = line.split_once('=')?;
    let value = value.trim();
    let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
    Some((key.trim(), value))
}

impl Set {
    /// Take a line that sets a colour. Other keys are left alone. An empty value puts the key
    /// back to what it was before anything set it.
    fn take(&mut self, key: &str, value: &str) -> Result<(), ()> {
        let needed = || if value.is_empty() { Ok(None) } else { colour(value).map(Some).ok_or(()) };
        // The cursor and the selection may also name a colour of the cell, which means nothing here.
        let optional = || colour(value);
        match key {
            "background" => self.background = needed()?,
            "foreground" => self.foreground = needed()?,
            "cursor-color" => self.cursor = optional(),
            "selection-background" => self.selection = optional(),
            "selection-foreground" => self.selection_text = optional(),
            "palette" => {
                let (at, value) = value.split_once('=').ok_or(())?;
                let at: u8 = at.trim().parse().map_err(|_| ())?;
                self.palette.insert(at, colour(value.trim()).ok_or(())?);
            }
            _ => {}
        }
        Ok(())
    }

    fn sets_nothing(&self) -> bool {
        self.background.is_none() && self.foreground.is_none() && self.palette.is_empty()
    }

    /// `self` over `under`.
    fn over(&self, under: Colors) -> Colors {
        let mut palette = under.palette;
        for (at, colour) in self.palette.range(..16) {
            palette[usize::from(*at)] = *colour;
        }
        Colors {
            background: self.background.unwrap_or(under.background),
            foreground: self.foreground.unwrap_or(under.foreground),
            palette,
            cursor: self.cursor.or(under.cursor),
            selection: self.selection.or(under.selection),
            selection_text: self.selection_text.or(under.selection_text),
        }
    }
}

/// The colours of the theme file `text`.
pub fn parse(text: &str) -> Result<Colors, String> {
    let mut set = Set::default();
    for (at, line) in text.lines().enumerate() {
        if let Some((key, value)) = entry(line) {
            set.take(key, value).map_err(|()| format!("line {} is not a colour", at + 1))?;
        }
    }
    if set.sets_nothing() {
        return Err("it sets no colour".into());
    }
    Ok(set.over(DEFAULTS))
}

/// The start of the file at `path`, when it is small enough to be a theme or a config.
fn read(path: &Path) -> Result<String, String> {
    let open = || -> std::io::Result<Vec<u8>> {
        // A pipe or a device would be waited for.
        if !path.metadata()?.is_file() {
            return Err(std::io::Error::other("it is not a file"));
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)?.take(MOST + 1).read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    let bytes = open().map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MOST {
        return Err("it is larger than a theme can be".into());
    }
    String::from_utf8(bytes).map_err(|_| "it is not text".into())
}

/// Where themes and the config of Ghostty are looked for.
#[derive(Debug, Clone, Default)]
pub struct Places {
    /// Ghostty's folders of the user and of its installation, and chennai's own. The first theme
    /// of a name is the one.
    pub themes: Vec<PathBuf>,
    /// The config files of Ghostty, the later ones over the earlier.
    pub configs: Vec<PathBuf>,
}

impl Places {
    /// The places of this user and computer.
    pub fn of_user() -> Places {
        let set = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        let home = set("HOME").or_else(|| set("USERPROFILE"));
        let config = set("XDG_CONFIG_HOME").or_else(|| home.as_ref().map(|h| h.join(".config")));
        let ghostty = config.map(|c| c.join("ghostty"));
        let mut themes: Vec<PathBuf> = ghostty.iter().map(|g| g.join("themes")).collect();
        themes.push(crate::config::Config::config_dir().join("themes"));
        themes.extend(set("GHOSTTY_RESOURCES_DIR").map(|r| r.join("themes")));
        let mut configs = Vec::new();
        let mut folders: Vec<PathBuf> = ghostty.into_iter().collect();
        if cfg!(target_os = "macos") {
            let installed = "Applications/Ghostty.app/Contents/Resources/ghostty/themes";
            themes.push(Path::new("/").join(installed));
            themes.extend(home.as_ref().map(|h| h.join(installed)));
            folders.extend(home.map(|h| h.join("Library/Application Support/com.mitchellh.ghostty")));
        }
        themes.extend(["/usr/share/ghostty/themes", "/usr/local/share/ghostty/themes"].map(PathBuf::from));
        for folder in folders {
            configs.extend(["config", "config.ghostty"].map(|name| folder.join(name)));
        }
        Places { themes, configs }
    }

    /// The names of all themes and where each is, without reading any. A built-in one has no
    /// file.
    pub fn names(&self) -> Vec<(String, Option<PathBuf>)> {
        let mut found: BTreeMap<(String, String), Option<PathBuf>> = BTreeMap::new();
        let mut seen = HashSet::new();
        for folder in &self.themes {
            let Ok(entries) = std::fs::read_dir(folder) else { continue };
            for entry in entries.flatten().take(THEMES) {
                let Ok(name) = entry.file_name().into_string() else { continue };
                if name.starts_with('.') || entry.path().is_dir() || !seen.insert(name.clone()) {
                    continue;
                }
                found.insert((name.to_lowercase(), name), Some(entry.path()));
                if found.len() >= THEMES {
                    break;
                }
            }
        }
        for (name, _) in BUILTIN {
            if seen.insert(name.to_string()) {
                found.insert((name.to_lowercase(), name.to_string()), None);
            }
        }
        found.into_iter().map(|((_, name), path)| (name, path)).collect()
    }

    /// The colours of the theme that is listed as `name` with the file `path`.
    pub fn colours(name: &str, path: Option<&Path>) -> Result<Colors, String> {
        let text = match path {
            Some(path) => read(path),
            None => BUILTIN.iter().find(|(n, _)| *n == name).map(|(_, t)| (*t).to_string()).ok_or_else(|| "there is no such theme".into()),
        };
        text.and_then(|t| parse(&t)).map_err(|why| format!("The theme {} cannot be used: {why}.", shown(name)))
    }

    /// The colours of the theme called `name`.
    pub fn find(&self, name: &str) -> Result<Colors, String> {
        // A name is that of a file in one of the folders, not a way to another file.
        if !name.starts_with('.') && !name.contains(['/', '\\']) {
            for folder in &self.themes {
                let path = folder.join(name);
                if path.is_file() {
                    return Places::colours(name, Some(&path));
                }
            }
        }
        Places::colours(name, None)
    }

    /// Whether there is a config of Ghostty to follow.
    pub fn has_config(&self) -> bool {
        self.configs.iter().any(|c| c.is_file())
    }

    /// The colours that Ghostty shows: its themes for light and dark, and over them the colours
    /// that its config sets itself. `config-file` is followed as Ghostty does, after the file
    /// that names it.
    pub fn ghostty(&self) -> Result<Scheme, String> {
        let mut queue: VecDeque<PathBuf> = self.configs.iter().filter(|c| c.is_file()).cloned().collect();
        if queue.is_empty() {
            return Err("Ghostty has no config file here.".into());
        }
        let (mut light, mut dark, mut set) = (None, None, Set::default());
        let mut seen = HashSet::new();
        while let Some(file) = queue.pop_front() {
            if seen.len() >= CONFIGS || !seen.insert(file.clone()) {
                continue;
            }
            let Ok(text) = read(&file) else { continue };
            for (key, value) in text.lines().filter_map(entry) {
                match key {
                    "theme" => (light, dark) = pair(value),
                    "config-file" => {
                        // A `?` before the name says that the file may be missing.
                        let named = value.strip_prefix('?').unwrap_or(value).trim_matches('"');
                        let folder = file.parent().unwrap_or(Path::new("."));
                        queue.extend((!named.is_empty()).then(|| folder.join(named)));
                    }
                    // Ghostty says what is wrong with its config; the rest of it still holds.
                    _ => drop(set.take(key, value)),
                }
            }
        }
        let themed = |name: &Option<String>| -> Result<Colors, String> {
            let Some(name) = name else { return Ok(DEFAULTS) };
            match Path::new(name).is_absolute() {
                true => Places::colours(name, Some(Path::new(name))),
                false => self.find(name),
            }
        };
        Ok(Scheme { light: set.over(themed(&light)?), dark: set.over(themed(&dark)?) })
    }
}

/// The themes for light and for dark that `theme = ` names.
fn pair(value: &str) -> (Option<String>, Option<String>) {
    let (mut light, mut dark) = (None, None);
    for part in value.split(',') {
        match part.trim().split_once(':') {
            Some(("light", name)) => light = Some(name.trim().to_string()),
            Some(("dark", name)) => dark = Some(name.trim().to_string()),
            _ => {}
        }
    }
    if light.is_none() && dark.is_none() && !value.is_empty() {
        return (Some(value.to_string()), Some(value.to_string()));
    }
    (light, dark)
}

/// A name of a theme as it is shown.
pub fn shown(name: &str) -> String {
    crate::agent::markdown::visible(name)
}

/// The colours for a light system and for a dark one, which are the same for a theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scheme {
    pub light: Colors,
    pub dark: Colors,
}

impl Scheme {
    pub fn one(colors: Colors) -> Scheme {
        Scheme { light: colors, dark: colors }
    }

    pub fn of(&self, system_dark: bool) -> Colors {
        if system_dark { self.dark } else { self.light }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places(dir: &Path) -> Places {
        Places { themes: vec![dir.join("mine"), dir.join("theirs")], configs: vec![dir.join("config")] }
    }

    fn write(dir: &Path, name: &str, text: &str) {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn what_ghostty_takes_is_taken_and_other_keys_are_left() {
        let text = "\u{feff}# a comment\n\nbackground=1e1e2e\n  foreground  =  #cdd6f4  \nfont-size = 14\n\
                    palette = 1=#f38ba8\npalette=2= a6e3a1\npalette = 200=#000000\ncursor-color = cell-foreground\n\
                    selection-background = \"#f00\"\nselection-foreground = white\n";
        let colors = parse(text).unwrap();
        assert_eq!((colors.background, colors.foreground), (0x1e1e2e, 0xcdd6f4));
        assert_eq!((colors.palette[1], colors.palette[2], colors.palette[3]), (0xf38ba8, 0xa6e3a1, DEFAULTS.palette[3]));
        assert_eq!((colors.cursor, colors.selection, colors.selection_text), (None, Some(0xff0000), Some(0xffffff)));
        assert!(colors.dark());
    }

    #[test]
    fn a_broken_file_is_a_message() {
        for (text, why) in [
            ("background = #12345", "line 1"),
            ("\npalette = 1", "line 2"),
            ("palette = x=#000000", "line 1"),
            ("font-size = 3", "no colour"),
            ("", "no colour"),
        ] {
            let said = parse(text).unwrap_err();
            assert!(said.contains(why), "{text:?}: {said}");
        }
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "mine/Big", &"#".repeat(MOST as usize + 1));
        std::fs::write(dir.path().join("mine/Bytes"), [0xff, 0x00]).unwrap();
        let places = places(dir.path());
        for name in ["Big", "Bytes", "Nothing", "../mine/Big"] {
            let said = places.find(name).unwrap_err();
            assert!(said.contains("cannot be used"), "{said}");
        }
    }

    #[test]
    fn the_names_are_listed_once_and_the_first_folder_wins() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "mine/Nord", "background = #000000");
        write(dir.path(), "theirs/Nord", "background = #ffffff");
        write(dir.path(), "theirs/Zed", "not read while the names are listed");
        write(dir.path(), "theirs/.hidden", "");
        let places = places(dir.path());
        let names = places.names();
        let listed: Vec<&str> = names.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(listed.iter().filter(|n| **n == "Nord").count(), 1);
        assert!(listed.contains(&"Zed") && listed.contains(&"Dracula") && !listed.contains(&".hidden"));
        assert_eq!(places.find("Nord").unwrap().background, 0);
    }

    #[test]
    fn every_built_in_theme_is_read_and_there_are_light_and_dark_ones() {
        let read: Vec<Colors> = BUILTIN.iter().map(|(name, _)| Places::colours(name, None).unwrap()).collect();
        assert_eq!(read.iter().filter(|c| !c.dark()).count(), 4);
        assert_eq!(read.iter().filter(|c| c.dark()).count(), 4);
    }

    #[test]
    fn the_theme_of_ghostty_is_followed_and_its_own_colours_are_over_it() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "theirs/Day", "background = #ffffff\nforeground = #000000");
        write(dir.path(), "theirs/Night", "background = #000000\nforeground = #ffffff");
        write(dir.path(), "config", "theme = light:Day,dark:Night\nforeground = #112233\nconfig-file = ?more\nconfig-file = gone\n");
        write(dir.path(), "more", "palette = 4=#445566\nconfig-file = config\n");
        let scheme = places(dir.path()).ghostty().unwrap();
        assert_eq!((scheme.light.background, scheme.dark.background), (0xffffff, 0));
        assert_eq!((scheme.of(true).foreground, scheme.of(true).palette[4]), (0x112233, 0x445566));

        write(dir.path(), "config", "theme = Night");
        assert_eq!(places(dir.path()).ghostty().unwrap().light.background, 0);
        write(dir.path(), "config", "theme = Gone");
        assert!(places(dir.path()).ghostty().unwrap_err().contains("Gone"));
        assert!(Places::default().ghostty().is_err());
    }
}
