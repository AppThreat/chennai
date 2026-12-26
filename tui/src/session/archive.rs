//! The file that `session archive` packs reports, state, decisions and notes into before it removes
//! them. It lies outside the project and only its owner can read it, since reports hold source code
//! and the secrets found in it.

use super::plan::{Found, Ident};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// The list of files and hashes, inside the archive.
pub const MANIFEST: &str = "MANIFEST.json";

/// Where the archives of this user are kept.
pub fn directory() -> Option<PathBuf> {
    Some(data_folder()?.join("archive"))
}

/// The folder for what chennai keeps outside of projects.
pub fn data_folder() -> Option<PathBuf> {
    let absolute = |name: &str| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let home = absolute("HOME").or_else(|| absolute("USERPROFILE"));
    let data = if cfg!(windows) {
        absolute("LOCALAPPDATA").or_else(|| Some(home?.join("AppData").join("Local")))
    } else if cfg!(target_os = "macos") {
        Some(home?.join("Library").join("Application Support"))
    } else {
        absolute("XDG_DATA_HOME").or_else(|| Some(home?.join(".local").join("share")))
    };
    Some(data?.join("chennai"))
}

/// What the name of each archive of a project starts with.
pub fn prefix(project: &Path) -> String {
    let name: String = project
        .file_name()
        .map(|n| n.to_string_lossy().chars().filter(|c| c.is_ascii_alphanumeric() || "-_".contains(*c)).take(40).collect())
        .unwrap_or_default();
    let hash = Sha256::digest(project.to_string_lossy().as_bytes());
    format!("{name}-{}-", hex(&hash[..4]))
}

/// The archives of a project, oldest first.
pub fn of_project(directory: &Path, project: &Path) -> Vec<(PathBuf, u64)> {
    let prefix = prefix(project);
    let mut found: Vec<(PathBuf, u64)> = std::fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with(&prefix) && name.ends_with(".tar.gz")
        })
        .filter_map(|e| Some((e.path(), e.metadata().ok()?.len())))
        .collect();
    found.sort();
    found
}

/// An archive that was written and read back.
pub struct Packed {
    pub path: PathBuf,
    /// The hash of each packed file, by its full path.
    pub hashes: BTreeMap<PathBuf, String>,
    /// The files that could not be packed, with the reason.
    pub left: BTreeMap<PathBuf, String>,
}

/// Pack `files` into a new archive in `directory`. On an error nothing is left there.
pub fn pack(project: &Path, directory: &Path, files: &[Found]) -> Result<Packed, String> {
    let fail = |e: io::Error| format!("the archive could not be written to {}: {e}", directory.display());
    make_private(directory).map_err(fail)?;
    let real = directory.canonicalize().map_err(fail)?;
    if project.canonicalize().is_ok_and(|p| real.starts_with(p)) {
        return Err(format!("{} lies in the project, so nothing was archived", directory.display()));
    }
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S%3f");
    let target = directory.join(format!("{}{stamp}.tar.gz", prefix(project)));
    // Only its owner can read it, and it is removed when anything below fails.
    let temporary = tempfile::Builder::new().prefix(".partial-").suffix(".tar.gz").tempfile_in(directory).map_err(fail)?;
    let mut tar = tar::Builder::new(GzEncoder::new(temporary.as_file(), Compression::default()));
    let (mut hashes, mut left, mut listed) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let mut folders: Vec<&Path> = Vec::new();
    for file in files {
        let inside = if file.outside {
            let at = folders.iter().position(|f| *f == file.base).unwrap_or_else(|| {
                folders.push(&file.base);
                folders.len() - 1
            });
            format!("reports-{}/{}", at + 1, file.parts.join("/"))
        } else {
            format!(".chen/{}", file.parts.join("/"))
        };
        let (mut handle, metadata) = match open_as_planned(file) {
            Ok(opened) => opened,
            Err(e) => {
                left.insert(file.path.clone(), format!("could not be archived: {e}"));
                continue;
            }
        };
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(metadata.len);
        header.set_mode(0o600);
        header.set_mtime(metadata.modified / 1_000_000_000);
        let mut reader = Hashing { inner: (&mut handle).take(metadata.len), hash: Sha256::new(), read: 0 };
        tar.append_data(&mut header, &inside, &mut reader).map_err(fail)?;
        if reader.read != metadata.len {
            return Err(format!("{} changed while it was archived; nothing was removed", file.shown));
        }
        let hash = hex(&reader.hash.finalize());
        listed.insert(inside, hash.clone());
        hashes.insert(file.path.clone(), hash);
    }
    let folders: Vec<String> = folders.iter().map(|f| f.display().to_string()).collect();
    let manifest = serde_json::json!({
        "schema": "chennai.archive.v1",
        "project": project.display().to_string(),
        "reportFolders": folders,
        "files": listed,
    });
    let manifest = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    let mut header = tar::Header::new_gnu();
    header.set_size(manifest.len() as u64);
    header.set_mode(0o600);
    tar.append_data(&mut header, MANIFEST, manifest.as_slice()).map_err(fail)?;
    tar.into_inner().and_then(GzEncoder::finish).and_then(|f| f.sync_all()).map_err(fail)?;
    verify(temporary.path(), &listed).map_err(|e| format!("the archive did not read back ({e}); nothing was removed"))?;
    temporary.persist_noclobber(&target).map_err(|e| fail(e.error))?;
    #[cfg(unix)]
    let _ = File::open(directory).and_then(|d| d.sync_all());
    Ok(Packed { path: target, hashes, left })
}

fn make_private(directory: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(directory)
}

/// Open the file that was planned, not one that has taken its name since.
fn open_as_planned(file: &Found) -> io::Result<(File, Ident)> {
    let handle = File::open(&file.path)?;
    let opened = Ident::of_open(&handle)?;
    let named = Ident::at(&file.path, &file.path.symlink_metadata()?);
    if named.link || opened != named || opened != file.ident {
        return Err(io::Error::other("it changed"));
    }
    Ok((handle, opened))
}

/// Read the archive to its end and compare each file with the list.
fn verify(path: &Path, listed: &BTreeMap<String, String>) -> io::Result<()> {
    let wrong = |why: &str| io::Error::other(why.to_string());
    let mut archive = tar::Archive::new(GzDecoder::new(File::open(path)?));
    let mut found = 0;
    let mut manifest = false;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = entry.path()?.into_owned();
        let plain = name.components().all(|c| matches!(c, Component::Normal(_)));
        if !plain || !entry.header().entry_type().is_file() {
            return Err(wrong("it holds something that is no file"));
        }
        let mut reader = Hashing { inner: &mut entry, hash: Sha256::new(), read: 0 };
        io::copy(&mut reader, &mut io::sink())?;
        let hash = hex(&reader.hash.finalize());
        let name = name.to_string_lossy();
        let name = if cfg!(windows) { name.replace('\\', "/") } else { name.into_owned() };
        if name == MANIFEST {
            manifest = true;
        } else if listed.get(&name) == Some(&hash) {
            found += 1;
        } else {
            return Err(wrong("a file differs"));
        }
    }
    // The end of the compressed data holds its checksum.
    io::copy(&mut archive.into_inner(), &mut io::sink())?;
    if found != listed.len() || !manifest {
        return Err(wrong("a file is missing"));
    }
    Ok(())
}

pub fn hash_of(path: &Path) -> io::Result<String> {
    let mut reader = Hashing { inner: File::open(path)?, hash: Sha256::new(), read: 0 };
    io::copy(&mut reader, &mut io::sink())?;
    Ok(hex(&reader.hash.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Hashing<R> {
    inner: R,
    hash: Sha256,
    read: u64,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.hash.update(&buffer[..count]);
        self.read += count as u64;
        Ok(count)
    }
}
