//! A run of the dep-scan of this computer over a real project, which is only made when asked for:
//!
//! ```text
//! DEPSCAN_CMD=/path/of/depscan VDB_HOME=/path/of/the/database CHENNAI_DEPSCAN_PROJECT=/path/of/a/copy \
//!     cargo test --test depscan_real -- --ignored --nocapture
//! ```
//!
//! It is made without the network, and writes its results into the project.

use chennai::depscan::{assess, kept, run, table};
use std::path::PathBuf;
use std::time::Instant;

#[test]
#[ignore = "runs dep-scan over a real project; see the top of the file"]
fn a_real_run_keeps_results_that_can_be_read() {
    let project = PathBuf::from(std::env::var_os("CHENNAI_DEPSCAN_PROJECT").expect("CHENNAI_DEPSCAN_PROJECT"));
    chennai::shared::context::ProjectContext::open(&project).enter();
    let reports = project.join(".chen/chennai-reports");
    let start = Instant::now();
    let request = run::Request { project: project.clone(), reports: reports.clone(), boms: Vec::new(), fresh: false, offline: true };
    run::scan(&request, &|stage| println!("{:5.1} s  {stage}", start.elapsed().as_secs_f32())).unwrap();
    println!("{:5.1} s  done", start.elapsed().as_secs_f32());

    let results = kept::open(&reports).unwrap().expect("kept results");
    let found = assess::assess(&results, &kept::digest_of(&kept::current_boms(&project, &reports)));
    println!("{}\n{}", found.origin(), found.remarks.join("\n"));
    for part in &found.parts {
        println!("{}: {} {:?} {:?}", part.kind.title(), part.count(), part.state, part.notes);
    }
    for row in table::table(&found, None).rows {
        println!("{}", row.iter().map(|c| c.v.as_str()).collect::<Vec<_>>().join(" | "));
    }
    assert!(found.knows_packages() && !found.sbom_changed);
}
