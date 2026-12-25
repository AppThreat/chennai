//! The terminal: its screen and keys, and the questions that are asked before it is taken. Nothing
//! of this is in the library, so that another interface never touches the terminal.

use super::sessions::{self, View};
use chennai::findings::editor::EditorCommand;
use chennai::hub::Hub;
use chennai::shared;
use chennai::startup::{Host, Notice};
use chennai::ui::theme::Theme;
use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind, MouseButton, MouseEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::backend::CrosstermBackend;
use std::io::{self, Write};
use std::thread;
use std::time::{Duration, Instant};

/// Asks on standard error and reads the answer from standard input.
pub struct Prompts;

impl Host for Prompts {
    fn confirm(&self, question: &str) -> bool {
        // A run that an interface started has no person to ask.
        if chennai::events::enabled() {
            chennai::events::emit(chennai::events::Event::Question { text: question.to_string() });
            return false;
        }
        prompt_yes_no(question)
    }

    fn notice(&self, notice: Notice) {
        match notice {
            Notice::Installing => {
                eprint!("Installing cdxgen, atom, and atom-parsetools... ");
                let _ = io::stderr().flush();
            }
            Notice::Installed => eprintln!("done."),
            Notice::Tip(tip) => eprintln!("Tip: {tip}"),
        }
    }
}

/// Prompt the user on stderr for a yes/no answer and return the boolean.
///
/// The prompt is printed on stderr, then a single line is read from stdin.
/// An empty response, `y`, `Y`, `yes`, or `Yes` are all treated as affirmative;
/// everything else is `false`.
fn prompt_yes_no(prompt: &str) -> bool {
    eprint!("{} [Y/n] ", prompt);
    // Flush stderr so the prompt appears before we block on stdin.
    let _ = std::io::stderr().flush();
    let mut input = String::new();
    match std::io::stdin().read_line(&mut input) {
        Ok(_) => {
            let trimmed = input.trim().to_lowercase();
            trimmed.is_empty() || trimmed == "y" || trimmed == "yes"
        }
        Err(_) => false,
    }
}

/// Give the terminal back, when the interface has it.
pub fn restore() {
    if !crossterm::terminal::is_raw_mode_enabled().unwrap_or(false) {
        return;
    }
    // Let a frame that is being drawn finish.
    thread::sleep(Duration::from_millis(60));
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture, crossterm::cursor::Show);
}

/// Take the screen, show the sessions until they are left, and give the screen back.
pub fn run(mut hub: Hub, theme: &Theme) -> Result<(), Box<dyn std::error::Error>> {
    // The message of a panic is lost on the other screen, and the shell gets a raw terminal.
    let drawing = thread::current().id();
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        if thread::current().id() == drawing {
            restore();
        }
        before(panic);
    }));
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = ratatui::Terminal::new(backend)?;

    let result = run_app(&mut terminal, &mut hub, theme);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableMouseCapture)?;
    terminal.show_cursor()?;
    // Workflows that run write what they have to their folders before chennai is gone.
    hub.end();

    result.map_err(|e| Box::new(e) as Box<dyn std::error::Error>)
}

fn run_app<B: ratatui::backend::Backend<Error = io::Error>>(
    terminal: &mut ratatui::Terminal<B>,
    hub: &mut Hub,
    theme: &Theme,
) -> io::Result<()> {
    let mut view = View::default();
    let mut frames = Frames::new(Instant::now());
    loop {
        shared::run::hold_if_stopping();
        frames.changed |= hub.tick();
        let animating = hub.current().and_then(|s| s.driver()).is_some_and(|d| d.app.animating());
        if frames.due(Instant::now(), animating) {
            hub.with_current(|driver| driver.app.advance_spinner());
            frames.changed = true;
        }
        if std::mem::take(&mut frames.changed) {
            terminal.draw(|frame| sessions::draw(frame, hub, &mut view, theme))?;
        }

        if view.quit { return Ok(()); }

        if !event::poll(Duration::from_millis(50))? {
            continue;
        }

        let event = event::read()?;
        frames.changed = changes_the_screen(&event);
        match event {
            Event::Key(key) if key.kind == KeyEventKind::Press => sessions::key(hub, &mut view, key),
            Event::Mouse(m) => sessions::mouse(hub, &mut view, m),
            _ => {}
        }
        let edited = hub.with_current(|driver| driver.app.editor_request.take().map(|editor| {
            open_editor(terminal, &mut driver.app.status, &editor)
        }));
        if let Some(Some(ran)) = edited {
            ran?;
            frames.changed = true;
        }
    }
}

/// Run the editor, with the screen given back to it while one that draws in the terminal runs.
fn open_editor<B: ratatui::backend::Backend<Error = io::Error>>(
    terminal: &mut ratatui::Terminal<B>,
    status: &mut String,
    editor: &EditorCommand,
) -> io::Result<()> {
    if !editor.in_terminal {
        *status = editor.run().map_or_else(|why| why, |()| "opened in the editor".into());
        return Ok(());
    }
    disable_raw_mode()?;
    execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture, crossterm::cursor::Show)?;
    let ran = editor.run();
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen, EnableMouseCapture)?;
    // The screen holds nothing of what was drawn before.
    terminal.clear()?;
    *status = ran.map_or_else(|why| why, |()| "back from the editor".into());
    Ok(())
}

/// How long a frame of the spinner stays.
const SPIN: Duration = Duration::from_millis(100);

/// When the screen is drawn again: after something changed, and for the spinner. Nothing is
/// drawn, and so nothing is written to the terminal, while nothing happens.
struct Frames {
    changed: bool,
    spun: Instant,
}

impl Frames {
    fn new(now: Instant) -> Self {
        Frames { changed: true, spun: now }
    }

    /// Whether the spinner is to show its next frame.
    fn due(&mut self, now: Instant, animating: bool) -> bool {
        let due = animating && now.duration_since(self.spun) >= SPIN;
        if due {
            self.spun = now;
        }
        due
    }
}

/// Whether what is shown can differ after `event`. The pointer moving over it changes nothing.
fn changes_the_screen(event: &Event) -> bool {
    match event {
        Event::Key(key) => key.kind == KeyEventKind::Press,
        Event::Mouse(m) => matches!(
            m.kind,
            MouseEventKind::Down(MouseButton::Left) | MouseEventKind::ScrollDown | MouseEventKind::ScrollUp
        ),
        Event::Resize(..) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseEvent};

    #[test]
    fn only_keys_clicks_the_wheel_and_a_new_size_draw_again() {
        let mouse = |kind| Event::Mouse(MouseEvent { kind, column: 0, row: 0, modifiers: KeyModifiers::NONE });
        assert!(changes_the_screen(&Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE))));
        assert!(changes_the_screen(&Event::Resize(80, 24)));
        assert!(changes_the_screen(&mouse(MouseEventKind::ScrollDown)));
        assert!(!changes_the_screen(&mouse(MouseEventKind::Moved)));
        assert!(!changes_the_screen(&Event::FocusGained));
    }

    #[test]
    fn the_spinner_alone_is_timed() {
        let start = Instant::now();
        let mut frames = Frames::new(start);
        assert!(!frames.due(start + SPIN * 5, false));
        assert!(!frames.due(start + SPIN / 2, true));
        assert!(frames.due(start + SPIN, true));
        assert!(!frames.due(start + SPIN + SPIN / 2, true));
    }
}
