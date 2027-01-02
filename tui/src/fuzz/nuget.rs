//! The packages of .NET, from the folder that NuGet keeps on the host.

use super::deps::{Copied, MOST_NODE, folders, plain, upwards};
use crate::shared::environment::var_os;
use regex::Regex;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

type Package = (String, String);

static NAMED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"<Package(?:Reference|Version)\s+(?:Include|Update)="([\w.-]+)"[^>]*?\bVersion="\[?([\w.+-]+)"#).expect("the pattern is valid"));
static NEEDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"<dependency\s+id="([\w.-]+)"\s+version="\[?([\w.+-]+)"#).expect("the pattern is valid"));

fn text(path: &Path) -> String {
    super::store::read_back(path, 64 << 20).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

/// The folders of the projects, which are seldom deep.
fn projects(project: &Path) -> Vec<PathBuf> {
    let (mut out, mut open) = (vec![project.to_path_buf()], vec![(project.to_path_buf(), 0)]);
    while let Some((folder, deep)) = open.pop() {
        for below in folders(&folder) {
            let name = below.file_name().unwrap_or_default().to_string_lossy().into_owned();
            if !name.starts_with('.') && !matches!(name.as_str(), "obj" | "bin" | "node_modules") && deep < 4 && out.len() < 2000 {
                out.push(below.clone());
                open.push((below, deep + 1));
            }
        }
    }
    out
}

/// What a restore chose, with everything that the packages need.
fn of_assets(text: &str) -> Vec<Package> {
    let all: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
    let libraries = all["libraries"].as_object().cloned().unwrap_or_default();
    let packages = libraries.iter().filter(|(_, l)| l["type"] == "package");
    packages.filter_map(|(name, _)| name.split_once('/').map(|(n, v)| (n.to_lowercase(), v.to_lowercase()))).collect()
}

/// Copy the packages of the project, as the files that NuGet fetched, to `packages/nuget`.
pub fn dotnet(project: &Path, directory: &str, packages: &Path) -> Result<Copied, String> {
    let named = var_os("NUGET_PACKAGES").map(PathBuf::from);
    let cache = named.or_else(|| std::env::home_dir().map(|h| h.join(".nuget/packages"))).unwrap_or_default();
    dotnet_from(&cache, project, directory, packages)
}

fn dotnet_from(cache: &Path, project: &Path, directory: &str, packages: &Path) -> Result<Copied, String> {
    let file = |(name, version): &Package| Some(cache.join(name).join(version).join(format!("{name}.{version}.nupkg"))).filter(|f| f.is_file());
    let all = projects(project);
    let mut wanted: BTreeSet<Package> = all.iter().flat_map(|f| of_assets(&text(&f.join("obj/project.assets.json")))).collect();
    if wanted.is_empty() {
        // Nothing was built here, so the packages are followed by what they say that they need.
        let mut open: Vec<Package> = Vec::new();
        for folder in upwards(project, directory).iter().chain(&all) {
            for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with("proj") || name == "Directory.Packages.props" || name == "Directory.Build.props" {
                    open.extend(NAMED.captures_iter(&text(&entry.path())).map(|c| (c[1].to_lowercase(), c[2].to_lowercase())));
                }
            }
        }
        while let Some(package) = open.pop() {
            if !plain(&package.0) || !plain(&package.1) || wanted.len() > 2000 || !wanted.insert(package.clone()) {
                continue;
            }
            let about = text(&cache.join(&package.0).join(&package.1).join(format!("{}.nuspec", package.0)));
            open.extend(NEEDS.captures_iter(&about).map(|c| (c[1].to_lowercase(), c[2].to_lowercase())));
        }
    }
    let to = packages.join("nuget");
    std::fs::create_dir_all(&to).map_err(|e| e.to_string())?;
    let (mut out, mut total) = (Copied::default(), 0);
    for package in wanted.iter().filter(|(n, v)| plain(n) && plain(v) && !n.contains('/') && !v.contains('/')) {
        let Some(from) = file(package) else {
            out.missing.push(format!("{} {}", package.0, package.1));
            continue;
        };
        total += from.metadata().map_or(0, |m| m.len());
        if total > MOST_NODE * 2 {
            out.missing.push(format!("{} {} (too large)", package.0, package.1));
            continue;
        }
        std::fs::copy(&from, to.join(from.file_name().unwrap_or_default())).map_err(|e| format!("{}: {e}", from.display()))?;
        out.packages += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(path: PathBuf, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn packages_come_with_what_they_need() {
        let (dir, to) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let at = |path: &str| dir.path().join(path);
        put(at("cache/acme.a/1.0/acme.a.1.0.nupkg"), "");
        put(at("cache/acme.a/1.0/acme.a.nuspec"), "<dependency id=\"Acme.B\" version=\"2.0\" />");
        put(at("cache/acme.b/2.0/acme.b.2.0.nupkg"), "");
        put(at("p/src/App/App.csproj"), "<PackageReference Include=\"Acme.A\" Version=\"1.0\" />\n<PackageReference Include=\"Gone\" Version=\"3\" />");
        let copied = dotnet_from(&at("cache"), &at("p"), "src/App", to.path()).unwrap();
        assert_eq!(copied, Copied { packages: 2, missing: vec!["gone 3".into()] });
        assert!(to.path().join("nuget/acme.b.2.0.nupkg").is_file());
        // What a restore chose goes before what the project names.
        put(at("p/src/App/obj/project.assets.json"), "{\"libraries\": {\"Acme.B/2.0\": {\"type\": \"package\"}, \"Lib/1.0\": {\"type\": \"project\"}}}");
        assert_eq!(dotnet_from(&at("cache"), &at("p"), "src/App", to.path()).unwrap(), Copied { packages: 1, missing: vec![] });
    }
}
