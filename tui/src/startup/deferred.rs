//! The end of a start whose analysis is made in the background. A thread opens what was made,
//! and the driver puts it into the session when it is there.

use super::existing_bom;
use crate::analysis::{BackendCtx, current};
use crate::app::{App, BgStatus, InitPhase};
use crate::bom::{self, BomStore};
use crate::engine::Engine;
use crate::model::{OpenInfo, Summary};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};

/// The engine with the atom that it opened, the SBOM beside it and the path of the atom.
pub(crate) type OpenedAtom = (Arc<Mutex<Engine>>, Summary, BomStore, String);

/// What the thread has opened.
pub(crate) enum Opened {
    Atom(Result<Box<OpenedAtom>, String>),
    WithoutAtom { bom_store: Box<BomStore>, backend: Option<BackendCtx> },
}

/// Once the background tasks have ended, start to open what they made. The waker of `app` is
/// called when it can be received.
pub(crate) fn open_in_background(
    app: &App,
    source_root: Option<&str>,
    reports_dir: &Path,
) -> Option<mpsc::Receiver<Opened>> {
    let running = app.bg_progress.lock().is_ok_and(|tasks| tasks.iter().any(|t| t.status == BgStatus::Running));
    if running {
        return None;
    }
    let atom = app.deferred_atom_path.clone();
    let engine_cmd = app.deferred_engine_cmd.clone();
    let source_root = source_root.map(String::from);
    let reports_dir = reports_dir.to_path_buf();
    let project = PathBuf::from(&app.atom_path);
    let language = app.project_language.clone().filter(|_| app.backend.is_none());
    let waker = app.waker.clone();
    let (tx, rx) = mpsc::channel();
    app.context.spawn(move || {
        let _wake = waker.on_drop();
        let tx = tx;
        let opened = match atom {
            Some(atom) => Opened::Atom(open_atom(atom, engine_cmd, source_root.as_deref(), &reports_dir).map(Box::new)),
            None => Opened::WithoutAtom {
                bom_store: Box::new(existing_bom(source_root.as_ref().map_or(&project, Path::new), &reports_dir)),
                backend: language.and_then(|language| current::existing_report(&language, &project, &reports_dir)),
            },
        };
        tx.send(opened).ok();
    });
    Some(rx)
}

/// Start the engine on the atom that was made, unless another session has it open, and read the
/// SBOM.
fn open_atom(
    atom: String,
    engine_cmd: Option<String>,
    source_root: Option<&str>,
    reports_dir: &Path,
) -> Result<OpenedAtom, String> {
    let (engine, summary) = crate::pool::open(Path::new(&atom), source_root, || {
        let command = Engine::resolve_command(engine_cmd.as_deref()).ok_or("engine binary not found")?;
        let reads: Vec<&Path> = source_root.map(Path::new).into_iter().chain([reports_dir]).collect();
        let mut engine = Engine::spawn(&command, Some(Path::new(&atom)), &reads)
            .map_err(|e| format!("engine spawn failed: {e}"))?;
        let open_args = match source_root {
            Some(src) => json!({ "path": atom, "sourceRoot": src }),
            None => json!({ "path": atom }),
        };
        engine.request::<OpenInfo>("open", open_args).map_err(|e| {
            super::locked_or(&e.to_string(), &atom).unwrap_or_else(|| format!("engine open failed: {e}"))
        })?;
        let summary = engine
            .request::<Summary>("summary", json!({}))
            .map_err(|e| format!("engine summary failed: {e}"))?;
        Ok((engine, summary))
    })?;
    let mut bom_store = bom::find_existing_boms(reports_dir);
    if !bom_store.loaded {
        bom_store = bom::find_existing_boms(source_root.map_or(Path::new("."), Path::new));
    }
    Ok((engine, summary, bom_store, atom))
}

/// Put what was opened into the session, which is then ready.
pub(crate) fn finish_start(app: &mut App, opened: Opened) {
    // What a task said when it failed. The later task is the one that matters more.
    let failed = app.bg_progress.lock().ok().and_then(|tasks| {
        tasks.iter().rev().find_map(|t| match &t.status {
            BgStatus::Failed(why) => Some(format!("{} failed: {why}", t.name)),
            _ => None,
        })
    });
    match opened {
        Opened::Atom(Ok(atom)) => {
            let (engine, summary, bom_store, path) = *atom;
            app.engine = Some(engine);
            app.summary = summary;
            app.atom_path = path;
            // An engine that slept comes back to a session which was ready before.
            if std::mem::take(&mut app.engine_slept) {
                app.status = "the engine is open again".into();
                app.bom_store = app.bom_store.take().or(bom_store.loaded.then_some(bom_store));
            } else if bom_store.loaded {
                app.status = format!("BOM loaded ({} components) — type 'bom' to view", bom_store.total_components);
                app.bom_store = Some(bom_store);
                app.generate_starter_questions();
            } else {
                app.status = "Atom ready. No BOM found.".into();
                app.generate_starter_questions();
            }
        }
        Opened::Atom(Err(why)) => app.status = why,
        Opened::WithoutAtom { bom_store, backend } => {
            if bom_store.loaded {
                app.bom_store = Some(*bom_store);
            }
            if app.backend.is_none() {
                app.backend = backend;
            }
            let bom_size = app.bom_store.as_ref().map(|s| s.total_components).unwrap_or(0);
            app.status = if bom_size > 0 {
                format!("BOM loaded ({bom_size} components). AI agent is your primary interface.")
            } else {
                "No SBOM found. Generate with: cdxgen -o sbom.cdx.json <source_dir>".into()
            };
            app.generate_starter_questions();
        }
    }
    if let Some(failed) = failed {
        app.status = crate::agent::markdown::visible(&failed).to_string();
    }
    app.init_phase = InitPhase::Ready;
}
