//! `chennai review`: make a review or take the last one, print it, and post it when that is asked.

use super::args::ReviewFormat;
use super::{begin, exit_unreadable};
use chennai::agent::{self, AgentCtx};
use chennai::config::Config;
use chennai::reviews::{self, Review, Target};
use chennai::shared::programs::RealPath;
use chennai::startup::default_reports_dir;
use chennai::views::escaped_json;
use chennai::{outside, session, shared};
use std::path::{Path, PathBuf};

pub struct Asked<'a> {
    pub path: &'a Path,
    pub target: Target,
    pub saved: bool,
    pub post: bool,
    /// The numbers of the remarks to post, or none for all.
    pub only: &'a [usize],
    pub most: usize,
    pub rules: bool,
    /// The settings of the model, unless none is to be asked.
    pub config: Option<Config>,
    pub token_budget: u64,
    pub format: ReviewFormat,
    pub reports_dir: Option<PathBuf>,
}

pub fn run(asked: Asked) -> Result<(), Box<dyn std::error::Error>> {
    let path = asked.path.real_path().map_err(|e| format!("{}: {e}", asked.path.display()))?;
    begin(&path);
    let folder = asked.reports_dir.clone().unwrap_or_else(|| default_reports_dir(&path));
    let mut review = if asked.saved {
        Review::load(&folder).unwrap_or_else(|e| exit_unreadable(&e))
    } else {
        let _recording = session::Recording::start(&path, &folder);
        let review = make(&asked, &path).unwrap_or_else(|e| exit_unreadable(&e));
        review.save(&folder)?;
        review
    };
    match asked.format {
        ReviewFormat::Text => print!("{}", reviews::printed(&review)),
        ReviewFormat::Json => println!("{}", escaped_json(&serde_json::to_string_pretty(&review.document())?)),
        ReviewFormat::Annotations => print!("{}", reviews::annotations(&review)),
    }
    if !asked.post {
        if asked.format == ReviewFormat::Text && review.cannot_post().is_none() && review.chosen().next().is_some() {
            println!("`chennai review --saved --post` posts them, and --only 1,2 some of them.");
        }
        return Ok(());
    }
    // What is named here is for this time, and leaves the choice in the saved review as it is.
    let mut now = review.clone();
    if !asked.only.is_empty() {
        if let Some(wrong) = asked.only.iter().find(|n| **n == 0 || **n > review.remarks.len()) {
            exit_unreadable(&format!("--only: there is no remark {wrong}"));
        }
        for (number, remark) in (1..).zip(&mut now.remarks) {
            remark.chosen = !remark.posted && asked.only.contains(&number);
        }
    }
    if let Some(why) = review.cannot_post() {
        exit_unreadable(&format!("--post: {why}"));
    }
    if now.chosen().next().is_none() {
        eprintln!("[review] There is nothing to post.");
        return Ok(());
    }
    let posted = reviews::post(&now)?;
    review.was_posted(&posted);
    review.save(&folder)?;
    eprintln!("[review] {}", posted.words());
    Ok(())
}

fn make(asked: &Asked, path: &Path) -> Result<Review, String> {
    let model = match &asked.config {
        Some(config) if config.enabled => {
            let provider = agent::create_provider(config).map_err(|e| format!("provider: {e}"))?;
            let ctx = AgentCtx { orchestrate: false, token_budget: asked.token_budget, ..AgentCtx::new(provider, config) };
            shared::run::stop_softly(&ctx.cancel);
            Some(ctx)
        }
        Some(_) if asked.target != Target::Project => {
            eprintln!("[review] There is no key of a model, so only the rules look at the change.");
            None
        }
        _ => None,
    };
    let program = asked.rules.then(std::env::current_exe).transpose().map_err(|e| e.to_string())?;
    let ledger = model.as_ref().map(|ctx| ctx.token_ledger.clone());
    let bar = outside::command_progress(outside::Settings::load().progress);
    let review = reviews::run(reviews::Options { path, target: asked.target.clone(), program, model, most: asked.most })?;
    drop(bar);
    if let Some(ledger) = ledger {
        let used = ledger.lock().map(|l| agent::budget::weighted_tokens(&l.snapshot())).unwrap_or_default();
        eprintln!("[review] The model used {used} weighted tokens.");
    }
    Ok(review)
}
