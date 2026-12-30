//! The menu bar. macOS draws it at the top of the screen; elsewhere the window draws it itself
//! where the desktop does not. The Edit menu is the system's.

use crate::state::settings::Theme;
use crate::state::{Section, State};
use crate::{bridge, views};
use chennai::agent::markdown::visible;
use rune::{MenuItem, Shortcut, Tx};
use std::path::PathBuf;

fn key(item: MenuItem<State>, shortcut: &str) -> MenuItem<State> {
    match shortcut.parse::<Shortcut>() {
        Ok(shortcut) => item.key_equivalent(shortcut),
        Err(_) => item,
    }
}

/// An entry that only means something while a project is open.
fn open_only(title: impl Into<String>, act: impl Fn(&mut State, &mut Tx) + Send + Sync + 'static) -> MenuItem<State> {
    MenuItem::with_action(title, move |s: &mut State, tx: &mut Tx| {
        // A chord of an entry can come here without passing the window.
        if s.ready() && !s.dialog_open() {
            act(s, tx);
        }
    })
}

/// The entries of the menus, with the projects that were opened before.
pub fn items(recent: &[PathBuf]) -> Vec<MenuItem<State>> {
    let file = |item: MenuItem<State>| item.menu("File");
    let view = |item: MenuItem<State>| item.menu("View");
    let go = |item: MenuItem<State>| item.menu("Go");
    let projects = recent.iter().enumerate().map(|(i, path)| {
        let chosen = path.clone();
        MenuItem::with_action(visible(&path.display().to_string()), move |s: &mut State, _: &mut Tx| {
            s.save_settings();
            bridge::open(s, chosen.clone());
        })
        .id(format!("recent-{i}"))
    });
    let mut items = vec![
        file(key(MenuItem::new("Open folder...", |_, tx| views::start::choose_folder(tx)), "mod+o")),
        file(MenuItem::new("Open file...", |_, tx| views::start::choose_file(tx))),
        file(MenuItem::submenu("Open recent", projects).enabled(!recent.is_empty())),
        file(key(open_only("New tab", |s, tx| s.new_tab(tx)), "mod+t")),
        // It takes the chord of the system's entry, and does the same without a tab to close.
        file(key(
            MenuItem::new("Close tab", |s: &mut State, tx| {
                if !s.dialog_open() {
                    s.close_tab_or_window(tx);
                }
            }),
            "mod+w",
        )),
        file(key(MenuItem::new("Settings...", |s: &mut State, _| {
            if s.preferences.is_some() || !s.dialog_open() {
                s.show_preferences();
            }
        }), "mod+,")),
        file(open_only("Open in the terminal interface", |s, _| s.open_in_terminal_interface())),
        file(MenuItem::new("Close project", |s: &mut State, tx| {
            s.save_settings();
            s.shut(tx);
        })),
        file(key(open_only("Export...", |s, tx| s.open_export(tx)), "mod+e")),
        file(MenuItem::new("Save a report", |s: &mut State, tx| {
            let Some(reports) = s.driver().map(|d| d.reports_dir().to_path_buf()) else { return };
            s.command(tx, |app| app.save_report(&reports));
        })),
    ];
    for (i, section) in Section::ALL.into_iter().enumerate() {
        let item = open_only(section.title(), move |s, tx| s.visit(section, tx));
        let chord = if cfg!(target_os = "macos") { "mod+alt" } else { "alt" };
        items.push(view(key(item, &format!("{chord}+{}", i + 1))));
    }
    let themes = [("As the system", Theme::System), ("Light", Theme::Light), ("Dark", Theme::Dark)].map(|(name, theme)| {
        MenuItem::with_action(name, move |s: &mut State, tx: &mut Tx| s.set_theme(theme, tx)).id(format!("theme-{name}"))
    });
    items.extend([
        view(MenuItem::separator()),
        view(key(
            open_only("Command palette", |s, _| {
                s.open_palette();
            }),
            "mod+k",
        )),
        view(key(open_only("Show or hide the sidebar", |s, _| s.sidebar.toggle()), "mod+b")),
        view(MenuItem::submenu("Theme", themes)),
        view(MenuItem::new("Choose a theme...", |s: &mut State, tx| {
            if !s.dialog_open() {
                s.open_theme_picker(tx);
            }
        })),
        view(key(MenuItem::new("Larger code text", |s: &mut State, tx| s.size_code(1, tx)), "mod+=")),
        view(key(MenuItem::new("Smaller code text", |s: &mut State, tx| s.size_code(-1, tx)), "mod+-")),
        view(key(MenuItem::new("Usual code text", |s: &mut State, tx| s.size_code(0, tx)), "mod+0")),
        view(MenuItem::new("Wrap long lines", |s: &mut State, tx| s.toggle_wrap(tx))),
        view(key(open_only("Previous tab", |s, tx| s.step_tab(-1, tx)), "mod+shift+[")),
        view(key(open_only("Next tab", |s, tx| s.step_tab(1, tx)), "mod+shift+]")),
        go(key(open_only("Back", |s, tx| s.travel(false, tx)), "mod+[")),
        go(key(open_only("Forward", |s, tx| s.travel(true, tx)), "mod+]")),
        MenuItem::new("Keys of the window", |s: &mut State, _| s.keys_shown = true).menu("Help"),
    ]);
    items
}
