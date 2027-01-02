//! Writes valid files and files with one suspected defect each.

use std::fs;

#[derive(Clone)]
struct Entry(u8, i32, &'static str);

fn build(folders: &[&str], pages: &[Vec<Entry>]) -> Vec<u8> {
    let mut out = b"PKG1".to_vec();
    out.extend((folders.len() as u32).to_le_bytes());
    out.extend([0; 4]);
    for folder in folders {
        out.push(folder.len() as u8);
        out.extend(folder.bytes());
    }
    let mut link = 8;
    for page in pages {
        let here = (out.len() as u32).to_le_bytes();
        out[link..link + 4].copy_from_slice(&here);
        link = out.len();
        out.extend([0; 4]);
        out.extend((page.len() as u16).to_le_bytes());
        for Entry(kind, folder, name) in page {
            out.push(*kind);
            out.extend(folder.to_le_bytes());
            out.push(name.len() as u8);
            out.extend(name.bytes());
        }
    }
    out
}

fn records(folders: &[&str], pages: &[Vec<Entry>]) -> String {
    pages.iter().flatten().map(|e| format!("{}/{}\n", folders[e.1 as usize], e.2)).collect()
}

fn write(path: String, data: &[u8], records: &str) {
    fs::write(&path, data).expect("the folder is there");
    if !records.is_empty() {
        fs::write(path + ".records", records).expect("the folder is there");
    }
}

fn main() {
    let folder: Vec<String> = std::env::args().skip(1).collect();
    let seed = |name: &str| format!("{}/{name}", folder[0]);
    let case = |name: &str| format!("{}/{name}", folder[1]);
    let folders = ["/bin", "/etc"];
    let good = vec![vec![Entry(1, 0, "ls"), Entry(1, 1, "hosts")], vec![Entry(1, 0, "cat")]];
    let valid = build(&folders, &good);
    let all = records(&folders, &good);
    write(seed("two-pages.bin"), &valid, &all);
    write(seed("empty.bin"), &build(&[], &[]), "");
    write(case("control.bin"), &valid, &all);

    let mut pages = good.clone();
    pages[0][1].1 = -1;
    write(case("folder-negative.bin"), &build(&folders, &pages), "");
    pages = good.clone();
    pages[0][1].0 = 7;
    write(case("type-unknown.bin"), &build(&folders, &pages), &all);

    let change = |name: &str, at: usize, value: u32| {
        let mut data = valid.clone();
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
        write(case(name), &data, "");
    };
    change("folders-many.bin", 4, 0x0fff_ffff);
    change("page-outside.bin", 8, valid.len() as u32);
    // The last page is empty and is its own next page.
    pages = good;
    pages.push(Vec::new());
    let mut data = build(&folders, &pages);
    let last = data.len() - 6;
    let here = (last as u32).to_le_bytes();
    data[last..last + 4].copy_from_slice(&here);
    write(case("page-loop.bin"), &data, "");
    write(case("short.bin"), &valid[..valid.len() - 1], "");
}
