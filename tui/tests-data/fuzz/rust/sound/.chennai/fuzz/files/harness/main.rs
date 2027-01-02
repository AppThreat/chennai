//! Gives each file named on the command line to `parse_files`, and prints the files that it finds.

fn main() {
    for path in std::env::args().skip(1) {
        let data = std::fs::read(&path).expect("the input can be read");
        eprintln!("Running: {path}");
        if let Ok(entries) = pkgdb::parse_files(&data) {
            for entry in entries {
                println!("record {}/{}", entry.folder, entry.name);
            }
            println!("ok");
        }
    }
}
