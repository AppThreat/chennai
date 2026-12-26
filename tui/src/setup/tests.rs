use super::*;
use std::fs;
use tempfile::TempDir;

fn places(dir: &TempDir) -> Places {
    let home = dir.path().to_path_buf();
    Places {
        config: home.join(".config"),
        data: home.join("data"),
        codex: home.join(".codex"),
        home,
        programs: false,
        server: ["/bin/chennai", "mcp", "--allow-dir", "C:\\work"].map(String::from).to_vec(),
    }
}

fn with_file() -> Vec<Agent> {
    Agent::value_variants().iter().copied().filter(|a| *a != Agent::Claude).collect()
}

/// Every file below `dir` with its text.
fn tree(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        match entry.path() {
            path if path.is_dir() => found.extend(tree(&path)),
            path => found.push((path.clone(), fs::read_to_string(&path).unwrap())),
        }
    }
    found.sort();
    found
}

#[test]
fn an_agent_is_connected_once_and_disconnected_without_a_trace() {
    for agent in with_file() {
        let dir = tempfile::tempdir().unwrap();
        let places = places(&dir);
        assert_eq!(agent.state(&places), "not connected");
        agent.connect(&places, true).unwrap();
        assert!(tree(dir.path()).is_empty(), "{agent:?}: a dry run writes nothing");

        agent.connect(&places, false).unwrap();
        assert_eq!(agent.state(&places), format!("connected, version {VERSION}"), "{agent:?}");
        let first = tree(dir.path());
        assert!(first.iter().any(|(_, text)| text.contains("--allow-dir")), "{agent:?}");
        agent.connect(&places, false).unwrap();
        assert_eq!(tree(dir.path()), first, "{agent:?}: a second time changes nothing");

        agent.disconnect(&places, false).unwrap();
        assert_eq!(agent.state(&places), "not connected", "{agent:?}");
        for (file, text) in tree(dir.path()) {
            assert!(!text.contains("chennai"), "{agent:?}: {} {text}", file.display());
        }
    }
}

#[test]
fn a_skill_stands_alone() {
    let dir = tempfile::tempdir().unwrap();
    let places = places(&dir);
    Agent::Kiro.connect(&places, false).unwrap();
    let skills = dir.path().join(".kiro/skills");
    assert_eq!(fs::read_dir(&skills).unwrap().count(), plugin::skills().count());
    let link = regex::Regex::new(r"\]\(([^)#:]+)\)").unwrap();
    for name in plugin::skills() {
        let text = fs::read_to_string(skills.join(name).join("SKILL.md")).unwrap();
        for found in link.captures_iter(&text) {
            assert!(skills.join(name).join(&found[1]).is_file(), "{name}: {}", &found[1]);
        }
    }
}

#[test]
fn what_the_user_made_stays() {
    let dir = tempfile::tempdir().unwrap();
    let places = places(&dir);
    let own = dir.path().join(".kiro/skills/chennai-audit/SKILL.md");
    write(&own, "mine").unwrap();
    write(&dir.path().join(".kiro/skills/other/SKILL.md"), "mine").unwrap();
    let settings = dir.path().join(".kiro/settings/mcp.json");
    let text = "{\"mcpServers\": {\"z\": {\"command\": \"z\"}, \"chennai\": {\"command\": \"old\", \"autoApprove\": [\"flows\"]}}}";
    write(&settings, text).unwrap();
    // A skill of an earlier version that is gone now.
    write(&dir.path().join(".kiro/skills/chennai-gone").join(MARKER), "1.0.0").unwrap();

    let said = Agent::Kiro.connect(&places, false).unwrap().join("\n");
    assert!(said.contains("chennai-audit as it is"), "{said}");
    assert_eq!(fs::read_to_string(&own).unwrap(), "mine");
    assert!(!dir.path().join(".kiro/skills/chennai-gone").exists());
    let now = jsonc::parse(&read(&settings).unwrap()).unwrap();
    assert_eq!(now["mcpServers"]["chennai"]["command"], "/bin/chennai");
    assert_eq!(now["mcpServers"]["chennai"]["autoApprove"], json!(["flows"]));
    assert_eq!(now["mcpServers"]["z"]["command"], "z");

    Agent::Kiro.disconnect(&places, false).unwrap();
    assert_eq!(fs::read_to_string(&own).unwrap(), "mine");
    assert!(dir.path().join(".kiro/skills/other/SKILL.md").is_file());
}

#[test]
fn zcode_waits_for_a_scan_and_a_limit_of_the_user_stays() {
    let dir = tempfile::tempdir().unwrap();
    let places = places(&dir);
    let settings = dir.path().join(".zcode/cli/config.json");
    let server = || jsonc::parse(&read(&settings).unwrap()).unwrap()["mcp"]["servers"]["chennai"].clone();
    write(&settings, "{\"mcp\": {\"servers\": {\"chennai\": {\"command\": \"old\"}}}}").unwrap();
    Agent::Zcode.connect(&places, false).unwrap();
    assert_eq!((&server()["command"], &server()["timeoutMs"]), (&json!("/bin/chennai"), &json!(1_800_000)));
    write(&settings, &read(&settings).unwrap().replace("1800000", "90000")).unwrap();
    Agent::Zcode.connect(&places, false).unwrap();
    assert_eq!(server()["timeoutMs"], 90_000);
}

#[test]
fn settings_that_cannot_be_read_are_left_with_a_way_out() {
    let dir = tempfile::tempdir().unwrap();
    let places = places(&dir);
    let settings = dir.path().join(".cursor/mcp.json");
    write(&settings, "{ broken").unwrap();
    let why = Agent::Cursor.connect(&places, false).unwrap_err();
    assert!(why.contains("Add this yourself") && why.contains("/bin/chennai"), "{why}");
    assert_eq!(fs::read_to_string(&settings).unwrap(), "{ broken");
    assert!(!dir.path().join(".agents/skills").exists());
}

#[test]
fn opencode_keeps_the_form_of_its_settings() {
    let dir = tempfile::tempdir().unwrap();
    let places = places(&dir);
    let settings = dir.path().join(".config/opencode/opencode.jsonc");
    write(&settings, "{\n  // servers\n  \"mcp\": {\"x\": {\"type\": \"local\", \"command\": [\"x\"]}}\n}\n").unwrap();
    Agent::Opencode.connect(&places, false).unwrap();
    let text = fs::read_to_string(&settings).unwrap();
    assert!(text.contains("// servers"));
    assert_eq!(jsonc::parse(&text).unwrap()["mcp"]["chennai"]["command"][0], "/bin/chennai");
    fs::write(&settings, "{}").unwrap();
    Agent::Opencode.connect(&places, false).unwrap();
    let now = jsonc::parse(&read(&settings).unwrap()).unwrap();
    assert_eq!(now["mcp"]["servers"]["chennai"]["type"], "local");
}

#[test]
fn codex_keeps_what_is_beside_and_below_the_server() {
    let old = "model = \"m\" # mine\n\n[mcp_servers.chennai]\ncommand = \"old\"\nargs = [\"mcp\"]\nenabled = true\n\n\
               [mcp_servers.chennai.tools.flows]\napproval_mode = \"approve\"\n\n[other]\ncommand = \"stays\"\n";
    let server = ["/bin/chennai", "mcp"].map(String::from);
    let new = codex_with(old, &server).unwrap();
    let limit = "args = [\"mcp\"]\ntool_timeout_sec = 1800\n";
    assert_eq!(new, old.replace("\"old\"", "\"/bin/chennai\"").replace("args = [\"mcp\"]\n", limit));
    let shorter = new.replace("1800", "90");
    assert_eq!(codex_with(&shorter, &server).unwrap(), shorter);
    assert_eq!(codex_without(&new).unwrap(), "model = \"m\" # mine\n\n[other]\ncommand = \"stays\"\n");
    assert!(codex_with("mcp_servers = { chennai = { command = \"x\" } }\n", &server).is_err());
    assert!(codex_with("a = ", &server).is_err());
}

#[cfg(unix)]
#[test]
fn a_settings_file_keeps_its_link_and_its_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let places = places(&dir);
    let kept = dir.path().join("dotfiles.json");
    fs::write(&kept, "{}").unwrap();
    fs::set_permissions(&kept, fs::Permissions::from_mode(0o600)).unwrap();
    fs::create_dir_all(dir.path().join(".gemini")).unwrap();
    std::os::unix::fs::symlink(&kept, dir.path().join(".gemini/settings.json")).unwrap();
    Agent::Gemini.connect(&places, false).unwrap();
    assert!(dir.path().join(".gemini/settings.json").is_symlink());
    assert!(fs::read_to_string(&kept).unwrap().contains("chennai"));
    assert_eq!(kept.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    // A link can name a file that is not there yet.
    fs::remove_file(&kept).unwrap();
    Agent::Gemini.connect(&places, false).unwrap();
    assert!(dir.path().join(".gemini/settings.json").is_symlink());
    assert!(fs::read_to_string(&kept).unwrap().contains("chennai"));
}

#[test]
fn the_plugin_starts_the_server_of_this_program() {
    let dir = tempfile::tempdir().unwrap();
    let places = places(&dir);
    write_plugin(&places.marketplace(), &places.command_and_args()).unwrap();
    let root = places.marketplace();
    for name in [".claude-plugin/marketplace.json", "agent-plugin/.claude-plugin/plugin.json", "agent-plugin/hooks/hooks.json"] {
        assert!(root.join(name).is_file(), "{name}");
    }
    let servers = jsonc::parse(&read(&root.join("agent-plugin/.mcp.json")).unwrap()).unwrap();
    assert_eq!(servers["mcpServers"]["chennai"]["command"], "/bin/chennai");
}

#[test]
fn shared_skills_stay_until_the_last_agent_goes() {
    let dir = tempfile::tempdir().unwrap();
    let places = places(&dir);
    Agent::Codex.connect(&places, false).unwrap();
    let said = Agent::Zcode.connect(&places, false).unwrap().join("\n");
    assert!(said.contains("skills already"), "{said}");
    let said = Agent::Codex.disconnect(&places, false).unwrap().join("\n");
    assert!(said.contains("ZCode uses them"), "{said}");
    assert!(Agent::Zcode.state(&places).starts_with("connected"));
    assert_eq!(Agent::Gemini.state(&places), "not connected");
    Agent::Zcode.disconnect(&places, false).unwrap();
    assert!(own_skills(&dir.path().join(".agents/skills")).is_empty());
}
