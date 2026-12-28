//! `chennai agent-pane`, which an interface opens in a split: the loop of the terminal for the
//! view of [`chennai::agent_pane`].

use chennai::agent_pane::view::{Scroll, Viewer};
use chennai::ui::{self, theme::Theme};
use crossterm::{
    event::{
        self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event, KeyCode, KeyEventKind,
        KeyModifiers, MouseEventKind,
    },
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::backend::CrosstermBackend;
use std::io;
use std::path::Path;
use std::time::Duration;

/// What a key does here, or nothing to scroll: `None` leaves.
fn key(code: KeyCode, modifiers: KeyModifiers) -> Option<Option<Scroll>> {
    Some(match code {
        KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => return None,
        KeyCode::Char('q') | KeyCode::Esc => return None,
        KeyCode::Up | KeyCode::Char('k') => Some(Scroll::Up),
        KeyCode::Down | KeyCode::Char('j') => Some(Scroll::Down),
        KeyCode::PageUp | KeyCode::Char('b') => Some(Scroll::PageUp),
        KeyCode::PageDown | KeyCode::Char(' ') => Some(Scroll::PageDown),
        KeyCode::Home | KeyCode::Char('g') => Some(Scroll::Top),
        KeyCode::End | KeyCode::Char('G') => Some(Scroll::Bottom),
        KeyCode::Char('t') => Some(Scroll::Thinking),
        _ => None,
    })
}

/// Show the conversation of `folder` in the theme that `--theme` named, if it did.
pub fn run(folder: &Path, theme: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    let mut viewer = Viewer::open(folder)?;
    let theme = Theme::choose(theme, |name| std::env::var(name).ok())?;
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    // With bracketed paste, text that is pasted here arrives as one event, which is ignored. As
    // keys, a `q` in it would close the pane.
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture, EnableBracketedPaste)?;
    let mut terminal = ratatui::Terminal::new(CrosstermBackend::new(stdout))?;
    let shown = show(&mut terminal, &mut viewer, &theme);
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableMouseCapture, DisableBracketedPaste)?;
    terminal.show_cursor()?;
    Ok(shown?)
}

fn show(
    terminal: &mut ratatui::Terminal<CrosstermBackend<io::Stdout>>,
    viewer: &mut Viewer,
    theme: &Theme,
) -> io::Result<()> {
    let mut changed = true;
    loop {
        changed |= viewer.read();
        if !viewer.writer_lives() {
            return Ok(());
        }
        if std::mem::take(&mut changed) {
            terminal.draw(|frame| ui::render_agent_pane(frame, &mut viewer.app, theme))?;
        }
        if !event::poll(Duration::from_millis(100))? {
            continue;
        }
        match event::read()? {
            Event::Key(pressed) if pressed.kind == KeyEventKind::Press => match key(pressed.code, pressed.modifiers) {
                None => return Ok(()),
                Some(Some(how)) => {
                    viewer.scroll(how);
                    changed = true;
                }
                Some(None) => {}
            },
            Event::Mouse(mouse) => {
                let how = match mouse.kind {
                    MouseEventKind::ScrollUp => Scroll::Up,
                    MouseEventKind::ScrollDown => Scroll::Down,
                    _ => continue,
                };
                viewer.scroll(how);
                changed = true;
            }
            Event::Resize(..) => changed = true,
            _ => {}
        }
    }
}
