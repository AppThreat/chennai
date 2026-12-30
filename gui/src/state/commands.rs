//! The commands that change the core, and what a typed one asks of the window.

use super::{Section, State};
use chennai::app::App;
use chennai::hub::Request;
use rune::Tx;

impl State {
    /// Do what a command asked that is not a matter of the core alone.
    fn requested(&mut self, request: Request, tx: &mut Tx) {
        match request {
            Request::Start(what) => {
                if self.start_workflow(what, tx) {
                    self.go(Section::Workflows);
                }
            }
            // The window goes to the finding itself, which also changes the section.
            Request::Finding(id, finding) => {
                if let Some(at) = self.hub.index_of(id) {
                    self.switch_project(at, tx);
                    self.command(tx, |app| app.jump_to_finding(&finding));
                }
            }
            Request::DependencyTree(query) => self.find_in_tree(&query, tx),
            other => match self.hub.act(other) {
                Some(Request::Workflows) => self.go(Section::Workflows),
                Some(Request::Open) => crate::views::start::choose_folder(tx),
                Some(Request::Close) => self.shut(tx),
                Some(Request::List) => self.toast("The projects are listed at the top of the sidebar", tx),
                Some(Request::AgentPane) => {
                    self.toast("The answers of the agent are on the Agent page", tx)
                }
                Some(Request::Projects) => {
                    self.toast("All projects are listed on the start page, which is shown when none is open", tx)
                }
                _ => self.show_current(tx),
            },
        }
    }

    /// Change the core's state, such as by submitting a command or a question, then drive the
    /// session and switch to the section that shows what came of it.
    pub fn command(&mut self, tx: &mut Tx, change: impl FnOnce(&mut App)) {
        let Some(project) = self.hub.project(self.shown) else { return };
        let app = &mut project.driver.app;
        app.chat_apart = true;
        let before = (app.chat.active, app.output.is_some(), app.flows.is_some(), app.pending.is_some());
        let in_round = app.round.is_some();
        let said = app.status.clone();
        let asked_before = app.asked.clone();
        change(app);
        let led_to = if app.chat.active && !before.0 {
            Some(Section::Agent)
        } else if (app.output.is_some() && !before.1)
            || (app.flows.is_some() && !before.2)
            || (app.pending.is_some() && !before.3)
        {
            Some(Section::Explore)
        } else {
            None
        };
        let triage = !in_round && app.round.is_some();
        let waits = app.pending.is_some();
        // A request that takes the place of one that waits is asked by this tab.
        let asks = waits && (!before.3 || app.asked != asked_before);
        let quit = std::mem::take(&mut app.should_quit);
        // What a typed command asked of the window, such as `:workflows`.
        let asked = app.requested.take();
        // What the core says about a command is shown once.
        let says = (app.status != said).then(|| app.status.clone());
        if std::mem::take(&mut app.help).is_some() {
            self.keys_shown = true;
        }
        let filtering = std::mem::take(&mut app.findings.filtering);
        let asking = app.findings.asking.take().is_some();
        if quit {
            self.save_settings();
            tx.quit();
        }
        if asks || !waits {
            self.explore.asked_in = asks.then(|| self.explore.tabs.current());
        }
        self.tick(tx);
        self.refresh();
        self.renew_flows(tx);
        // The word of the core for it says nothing here.
        let says = says.filter(|_| asked.is_none());
        if let Some(says) = says {
            self.toast(says, tx);
        }
        if let Some(section) = led_to {
            self.go(section);
        }
        if triage {
            tx.blur();
            self.go(Section::Findings);
            self.findings.doc.center(tx);
        }
        if let Some(request) = asked {
            self.requested(request, tx);
        }
        if filtering {
            self.go(Section::Findings);
            self.focus_filter(tx);
        }
        if asking {
            self.ask_reason(tx);
        }
    }
}
