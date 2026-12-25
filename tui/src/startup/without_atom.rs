//! A session on a language that atom does not cover. The agent is its main interface.

use super::agent::provider;
use super::atom::{bom_job, in_background};
use super::{default_reports_dir, existing_bom, project_root, reading, Project, StartError};
use crate::analysis::Analyzer;
use crate::app::{App, InitPhase, Panel};
use crate::driver::Driver;
use crate::model::Summary;
use std::sync::{Arc, Mutex};

/// What an analyzer and cdxgen have written before is used, and the rest is made in the
/// background.
pub(super) fn open(project: Project) -> Result<Driver, StartError> {
    let Project { options, source_dir, language, custom_system_prompt, recording, .. } = project;
    let language = language.ok_or("this project has an atom")?;
    let config = options.config;
    let source_root = options.source;
    let reports_dir = options.reports_dir.unwrap_or_else(|| default_reports_dir(&source_dir));
    let bom_store = existing_bom(&source_dir, &reports_dir);
    // A report that is there is read by a thread once the screen is there.
    let report = reading::report_file(&language, &source_dir, &reports_dir);
    let source_root_str = source_root.clone().unwrap_or_else(|| project_root(&source_dir).to_string_lossy().to_string());

    let mut app = App::new(None, source_dir.to_string_lossy().to_string(), Summary::default(), source_root);
    app.waker = options.waker.clone();
    app.non_atom = true;
    app.project_language = Some(language.clone());
    app.focus = Panel::Repl;

    // Fast path: all data already exists.
    if bom_store.loaded && report.is_some() {
        app.init_phase = InitPhase::Starting;
        app.deferred_reports_dir = Some(reports_dir.to_string_lossy().to_string());
        app.status = format!(
            "BOM loaded ({} components). AI agent is your primary interface.",
            bom_store.total_components
        );
        app.bom_store = Some(bom_store);
        app.bom_generated = false;
        crate::debug_eprintln!(config.debug, "{}", app.status);
    } else {
        // Slow path: spawn background tasks for cdxgen and/or the analyzer.
        crate::shared::keep_screen_clean();
        let bg_progress = Arc::new(Mutex::new(Vec::new()));

        if !bom_store.loaded {
            let job = bom_job(&source_dir, &reports_dir, Some(language.clone()));
            in_background(&bg_progress, &options.waker, "cdxgen", job);
        }
        if report.is_none()
            && let Some(analyzer) = Analyzer::for_language(&language)
        {
            let (sdir, rdir) = (source_dir.clone(), reports_dir.clone());
            in_background(&bg_progress, &options.waker, analyzer.name, move || analyzer.run(&sdir, &rdir));
        }

        app.bg_progress = bg_progress;
        app.init_phase = InitPhase::Starting;
        app.deferred_reports_dir = Some(reports_dir.to_string_lossy().to_string());
    }
    app.to_read = report.map(|file| reading::report(language, source_dir, reports_dir.clone(), file));
    app.generate_starter_questions();

    let provider = provider(&config);
    if provider.is_some() {
        app.enable_agent();
    }

    Ok(Driver::started(app, provider, config, Some(source_root_str), reports_dir, custom_system_prompt, recording))
}
