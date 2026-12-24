//! A session on an atom: one that is there, or one that has to be made first.

use super::agent::{debug_logger, first_context};
use super::{
    memory_index, open_atom_engine, section_of, top_components, Host, Notice, OpenAtom, Project,
    StartError,
};
use crate::agent::AgentCtx;
use crate::analysis::BackendCtx;
use crate::app::{App, BgStatus, BgTaskInfo, InitPhase};
use crate::blint::{BlintCtx, BlintReports};
use crate::bom::{self, find_existing_boms, BomStore};
use crate::driver::Driver;
use crate::engine::Engine;
use crate::model::Summary;
use crate::shared::LoadedReport;
use crate::wake::Waker;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

/// Open the engine on an atom that is there.
pub(super) fn with_atom(project: Project, existing_atom: PathBuf) -> Result<Driver, StartError> {
    let Project { options, source_dir, custom_system_prompt, recording, .. } = project;
    let config = options.config;
    let source_root = options.source;
    let atom_str = existing_atom.to_string_lossy().to_string();
    let OpenAtom { engine, summary, tags: atom_tags } =
        open_atom_engine(&existing_atom, source_root.as_deref(), options.engine.as_deref(), &config)?;
    let engine_arc = Arc::new(Mutex::new(engine));

    let source_path = source_root.as_ref().map(PathBuf::from);
    let reports_dir = options.reports_dir.unwrap_or_else(|| {
        let base = source_root.clone().unwrap_or_else(|| {
            existing_atom.parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| ".".into())
        });
        PathBuf::from(base).join(".chen").join("chennai-reports")
    });

    let bom_store = find_existing_boms(reports_dir.as_path());
    let mut bom_store = if bom_store.loaded { bom_store } else {
        find_existing_boms(source_path.as_deref().unwrap_or(Path::new(".")))
    };

    let mut bom_tip = String::new();
    if !bom_store.loaded {
        // A structured query, not an `eval`: it needs no REPL, so a native engine answers it
        // without starting its JVM.
        let has_cdx_config = engine_arc.lock().unwrap()
            .request::<serde_json::Value>("query", json!({"kind": "configFiles", "pattern": ".*cdx\\.json", "limit": 1}))
            .map(|r| r.get("total").and_then(|v| v.as_i64()).unwrap_or(0) > 0)
            .unwrap_or(false);

        if !has_cdx_config {
            let sdir = source_path.as_deref().unwrap_or(Path::new("."));
            let odir = reports_dir.as_path();
            let language = bom::detect_language(sdir);
            let supported = language.as_deref().map(|l| matches!(l, "java" | "js" | "py" | "php" | "rb")).unwrap_or(false);
            let mut generated = false;
            if !supported {
                bom_tip = "Auto SBOM generation is not available for this language. Generate manually with: cdxgen -o sbom.cdx.json <source_dir>".into();
            }
            if supported {
                for lifecycle in bom::LIFECYCLES {
                    if let Ok(path) = bom::generate_bom(sdir, odir, lifecycle, language.as_deref()) {
                        let mut store = BomStore::new();
                        if store.load_path(&path).is_ok() {
                            let bom_str = path.to_string_lossy().to_string();
                            match engine_arc.lock().unwrap().request::<serde_json::Value>(
                                "enrich", json!({"bom": bom_str}),
                            ) {
                                Ok(resp) => {
                                    if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                                        crate::debug_eprintln!(config.debug, "Atom enriched with SBOM dependency data");
                                    }
                                }
                                Err(e) => {
                                    crate::debug_eprintln!(config.debug, "Warning: failed to enrich atom with SBOM data: {e}");
                                }
                            }
                            bom_store = store;
                            generated = true;
                            break;
                        }
                    }
                }
            }
            if !generated {
                bom_tip = "No SBOM found. Generate one with: cdxgen -o sbom-<lang>-<lifecycle>.cdx.json <source_dir> (npm install -g @cdxgen/cdxgen)".into();
                crate::debug_eprintln!(config.debug, "Tip: {bom_tip}");
            }
        }
    }

    // The agent's BOM tool reconstructs the SBOM store from `source_root`. Fall back to
    // the project directory when `--source` wasn't passed (matching the non-atom paths),
    // otherwise `bom_query` reports "no source root configured" even when an SBOM exists.
    let agent_source_root = source_root.clone()
        .or_else(|| Some(source_dir.to_string_lossy().to_string()));

    // If this atom (e.g. an APK/JAR) also has a blint report nearby, expose blint_* tools too.
    let atom_dir = existing_atom.parent().unwrap_or(Path::new(".")).to_path_buf();
    let aux_backend: Option<BackendCtx> =
        find_aux_blint_backend(&[atom_dir.as_path(), reports_dir.as_path()], config.debug).map(|c| Box::new(c) as BackendCtx);

    let agent_ctx = first_context(&config).map(|ctx| {
        let bom_summary = if bom_store.loaded { bom_store.summary() } else { String::new() };
        let bom_components = if bom_store.loaded { top_components(&bom_store) } else { None };
        let memory_index = memory_index(agent_source_root.as_deref());
        let system_prompt = match &custom_system_prompt {
            Some(sp) => format!("{sp}{}", section_of(memory_index.as_deref())),
            None => AgentCtx::build_system_prompt(
                &summary.language, &summary.version, &summary.rows,
                Some(&bom_summary), bom_components.as_deref(), None,
                memory_index.as_deref(), atom_tags.as_deref(),
            ),
        };
        AgentCtx {
            engine: Some(engine_arc.clone()),
            backend: aux_backend.as_ref().map(|b| b.clone_box()),
            source_root: agent_source_root.clone(),
            reports_dir: Some(reports_dir.clone()),
            system_prompt,
            debug_logger: debug_logger(&config, agent_source_root.as_deref()),
            ..ctx
        }
    });

    let mut app = App::new(Some(engine_arc), atom_str, summary, agent_source_root);
    app.waker = options.waker;
    // Keep the aux blint backend on the app so the agent-context recreation path
    // (which reads app.backend) preserves blint_* tools across runs.
    app.backend = aux_backend;
    if agent_ctx.is_some() {
        app.enable_agent();
    }

    if bom_store.loaded {
        app.bom_store = Some(bom_store);
        app.bom_generated = false;
        app.status = format!("BOM loaded ({} components) — type 'bom' to view", app.bom_store.as_ref().map(|s| s.total_components).unwrap_or(0));
        crate::debug_eprintln!(config.debug, "{}", app.status);
    } else if !bom_tip.is_empty() {
        app.status = bom_tip;
    }
    app.generate_starter_questions();

    Ok(Driver::started(app, agent_ctx, config, source_root, reports_dir, custom_system_prompt, recording))
}

/// Ask whether to make the atom that is not there, and start to make it.
pub(super) fn make_atom(project: Project, host: &dyn Host) -> Result<Driver, StartError> {
    let Project { options, path, custom_system_prompt, recording, .. } = project;
    let config = options.config;
    let source_root = options.source;
    let source_dir = source_root.as_ref().map(PathBuf::from).unwrap_or_else(|| path.clone());

    // Tools availability + auto-install prompt.
    let has_atom = bom::find_atom().is_ok();
    let has_cdxgen = bom::find_cdxgen().is_ok();
    let has_npm = bom::find_npm().is_some();

    if !has_atom && !has_cdxgen && has_npm {
        let msg = format!(
            "No .atom file found in {d}\n\
             Required tools (cdxgen, atom) are not installed.\n\
             Install them automatically via npm?",
            d = path.display()
        );
        if !host.confirm(&msg) {
            host.notice(Notice::Tip("install manually: npm install -g @cdxgen/cdxgen @appthreat/atom@^4.0.13 @appthreat/atom-parsetools".into()));
            return Err("atom generation cancelled by user".into());
        }
        host.notice(Notice::Installing);
        bom::auto_install_npm()?;
        host.notice(Notice::Installed);
    } else if !has_atom || !has_cdxgen {
        let missing = if !has_atom && !has_cdxgen {
            "cdxgen and atom CLI"
        } else if !has_atom {
            "atom CLI"
        } else {
            "cdxgen"
        };
        return Err(format!(
            "no .atom file in {} and {missing} is required for generation",
            path.display()
        ).into());
    }

    // Generation prompt.
    let msg = format!(
        "No .atom file found in {d}\n\
         Generate one for analysis?  This will:\n\
          └ 1. Run cdxgen to produce a CycloneDX SBOM\n\
          └ 2. Run atom --with-data-deps to build the atom file\n\
         \nSource: {src}",
        d = path.display(),
        src = source_dir.display()
    );
    if !host.confirm(&msg) {
        host.notice(Notice::Tip("generate manually: atom --with-data-deps <source_dir>".into()));
        return Err("atom generation cancelled by user".into());
    }

    let language = bom::atom_gen::detect_language(&source_dir).map(|s| s.to_string());
    let language_for_atom = bom::atom_gen::language_for(&source_dir).to_string();
    let reports_dir = options.reports_dir.unwrap_or_else(|| {
        PathBuf::from(&source_dir).join(".chen").join("chennai-reports")
    });
    let atom_path = bom::atom_output_path(&source_dir);
    let engine_cmd = Engine::resolve_command(options.engine.as_deref()).ok_or(
        "engine binary not found; build it with `sbt stage` in engine/, or set CHENNAI_ENGINE",
    )?;

    // Spawn background generation tasks.
    crate::shared::keep_screen_clean();
    let bg_progress = Arc::new(Mutex::new(Vec::new()));
    in_background(&bg_progress, &options.waker, "cdxgen", bom_job(&source_dir, &reports_dir, language));

    // The atom is made after cdxgen has ended.
    {
        let progress = bg_progress.clone();
        let sdir = source_dir.clone();
        let apath = atom_path.clone();
        let lang = language_for_atom;
        in_background(&bg_progress, &options.waker, "atom", move || {
            // Wait for cdxgen.
            loop {
                let cdxgen_done = progress.lock().map_or(true, |tasks| {
                    tasks.iter().find(|t| t.name == "cdxgen")
                        .map(|t| t.status != BgStatus::Running)
                        .unwrap_or(true)
                });
                if cdxgen_done {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            let fresh = apath.symlink_metadata().is_err();
            bom::generate_atom(&sdir, &apath, &lang)?;
            if fresh {
                note_atom(&sdir, &apath);
            }
            Ok(())
        });
    }

    // Create App with deferred init.
    let mut app = App::new(None, "generating...".into(), Summary::default(), source_root.clone());
    app.waker = options.waker;
    app.bg_progress = bg_progress;
    app.init_phase = InitPhase::Starting;
    app.deferred_atom_path = Some(atom_path.to_string_lossy().to_string());
    app.deferred_engine_cmd = Some(engine_cmd.to_string_lossy().to_string());
    app.deferred_reports_dir = Some(reports_dir.to_string_lossy().to_string());

    // As for an atom that is there, fall back to the project directory so the agent's
    // BOM tool can locate the SBOM when `--source` wasn't passed.
    let agent_source_root = source_root
        .or_else(|| Some(source_dir.to_string_lossy().to_string()));

    let agent_ctx = first_context(&config).map(|ctx| AgentCtx {
        source_root: agent_source_root.clone(),
        reports_dir: Some(reports_dir.clone()),
        debug_logger: debug_logger(&config, agent_source_root.as_deref()),
        ..ctx
    });

    if agent_ctx.is_some() {
        app.enable_agent();
    }
    app.generate_starter_questions();

    Ok(Driver::started(app, agent_ctx, config, agent_source_root, reports_dir, custom_system_prompt, recording))
}

/// Run `job` on a thread and show it in the status line until it has ended.
pub(super) fn in_background(
    progress: &Arc<Mutex<Vec<BgTaskInfo>>>,
    waker: &Waker,
    name: &'static str,
    job: impl FnOnce() -> Result<(), String> + Send + 'static,
) {
    if let Ok(mut tasks) = progress.lock() {
        tasks.push(BgTaskInfo { name: name.into(), status: BgStatus::Running });
    }
    let progress = progress.clone();
    let waker = waker.clone();
    thread::spawn(move || {
        let _wake = waker.on_drop();
        let status = match job() {
            Ok(()) => BgStatus::Done,
            Err(e) => BgStatus::Failed(e),
        };
        if let Ok(mut tasks) = progress.lock()
            && let Some(t) = tasks.iter_mut().find(|t| t.name == name)
        {
            t.status = status;
        }
    });
}

/// The job of making an SBOM with cdxgen, for [`in_background`].
pub(super) fn bom_job(
    source_dir: &Path,
    reports_dir: &Path,
    language: Option<String>,
) -> impl FnOnce() -> Result<(), String> + Send + 'static {
    let (source_dir, reports_dir) = (source_dir.to_path_buf(), reports_dir.to_path_buf());
    move || {
        let mut last_err = None;
        for lifecycle in bom::LIFECYCLES {
            match bom::generate_bom(&source_dir, &reports_dir, lifecycle, language.as_deref()) {
                Ok(_) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| "cdxgen failed".into()))
    }
}

/// Note an atom that chennai made in the project folder, so that `session` can remove it.
fn note_atom(project: &Path, atom: &Path) {
    crate::session::made(project, &[atom.to_path_buf(), bom::atom_gen::left_out_path(atom)]);
}

/// In atom mode, opportunistically load a blint backend so `blint_*` tools are offered
/// alongside `atom_*` for binary artifacts (APK/JAR) that were analyzed by both. Scans
/// each of `dirs` **and their immediate subdirectories** (atom and blint reports may live
/// side by side or one level deep, e.g. `reports/blint-<app>-reports/`) for a blint
/// metadata report (`*-metadata.json` carrying blint markers). Returns `None` when none.
fn find_aux_blint_backend(dirs: &[&Path], debug: bool) -> Option<BlintCtx> {
    // Expand to the input dirs plus their immediate subdirs, de-duplicated, order-preserving.
    let mut search: Vec<PathBuf> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for dir in dirs {
        for cand in std::iter::once(dir.to_path_buf()).chain(immediate_subdirs(dir)) {
            if seen.insert(cand.clone()) {
                search.push(cand);
            }
        }
    }
    for dir in &search {
        if let Some(ctx) = scan_dir_for_blint(dir, debug) {
            return Some(ctx);
        }
    }
    None
}

/// Immediate (one-level) subdirectories of `dir`, sorted for deterministic scan order.
fn immediate_subdirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut subs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    subs.sort();
    subs
}

/// Scan a single directory for a blint metadata report and load the full report set if one
/// is found. A `*-metadata.json` qualifies only if it carries blint markers (so an atom or
/// other tool's metadata file isn't mistaken for blint output).
fn scan_dir_for_blint(dir: &Path, debug: bool) -> Option<BlintCtx> {
    let Ok(entries) = std::fs::read_dir(dir) else { return None };
    let mut metas: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).map(|n| n.ends_with("-metadata.json")).unwrap_or(false))
        .collect();
    metas.sort();
    for meta in metas {
        let Ok(report) = LoadedReport::from_file(&meta) else { continue };
        let r = &report.report;
        let is_blint = r.get("exe_type").is_some() || r.get("binary_type").is_some()
            || r.get("disassembled_functions").is_some()
            || r.get("callgraph").map(|c| c.is_object()).unwrap_or(false);
        if !is_blint { continue; }
        let Some(base) = meta.file_name().and_then(|n| n.to_str()).map(|n| n.trim_end_matches("-metadata.json")) else { continue };
        if let Ok(reports) = BlintReports::load(base, dir) {
            crate::debug_eprintln!(debug, "Also loaded blint report ({base}) — blint_* tools enabled alongside atom");
            return Some(BlintCtx { reports, artifact_path: base.to_string() });
        }
    }
    None
}
