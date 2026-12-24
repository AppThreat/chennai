//! The terminal: its screen and keys, and the questions that are asked before it is taken. Nothing
//! of this is in the library, so that another interface never touches the terminal.

use chennai::driver::Driver;
use chennai::findings::editor::EditorCommand;
use chennai::startup::{Host, Notice};
use chennai::ui::{self, theme::Theme};
use chennai::{keys, shared};
use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::backend::CrosstermBackend;
use std::io::{self, Write};
use std::thread;

/// Asks on standard error and reads the answer from standard input.
pub struct Prompts;

impl Host for Prompts {
    fn confirm(&self, question: &str) -> bool {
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
    thread::sleep(std::time::Duration::from_millis(60));
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture, crossterm::cursor::Show);
}

/// Take the screen, show the session until it is left, and give the screen back.
pub fn run(mut driver: Driver, theme: &Theme) -> Result<(), Box<dyn std::error::Error>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = ratatui::Terminal::new(backend)?;

    let result = run_app(&mut terminal, &mut driver, theme);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableMouseCapture)?;
    terminal.show_cursor()?;

    result.map_err(|e| Box::new(e) as Box<dyn std::error::Error>)
}

fn run_app<B: ratatui::backend::Backend<Error = io::Error>>(
    terminal: &mut ratatui::Terminal<B>,
    driver: &mut Driver,
    theme: &Theme,
) -> io::Result<()> {
    let reports_dir = driver.reports_dir().to_path_buf();
    loop {
        shared::run::hold_if_stopping();
        terminal.draw(|frame| ui::render(frame, &mut driver.app, theme))?;

        if driver.app.should_quit { return Ok(()); }

        // Every frame is drawn, so what the tick says is not needed here.
        driver.tick();

        if !event::poll(std::time::Duration::from_millis(50))? {
            continue;
        }

        match event::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press => keys::handle_key(&mut driver.app, key, &reports_dir),
            Event::Mouse(m) => keys::handle_mouse(&mut driver.app, m),
            _ => {}
        }
        if let Some(editor) = driver.app.editor_request.take() {
            open_editor(terminal, &mut driver.app.status, &editor)?;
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
