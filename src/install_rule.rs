use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf, absolute};

use clap::ValueEnum;
use tempfile::NamedTempFile;

use crate::sandbox::strip_verbatim_prefix;

const CLAUDE_START: &str = "<!-- WEBGEMCLI_DELEGATION_RULE:START -->";
const CLAUDE_END: &str = "<!-- WEBGEMCLI_DELEGATION_RULE:END -->";
const DISPATCH_SCRIPT: &str = "dispatch-delegate.sh";

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum RuleAgent {
    Antigravity,
    Claude,
    Cursor,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum RuleScope {
    Global,
    Project,
}

#[derive(Debug)]
pub struct InstallRuleOptions {
    pub agent: RuleAgent,
    pub mention: String,
    pub scope: Option<RuleScope>,
    pub project_dir: Option<PathBuf>,
    pub dispatch_script: Option<PathBuf>,
    pub ui_mode: Option<String>,
    pub web_model: Option<String>,
    pub output: Option<PathBuf>,
    pub dry_run: bool,
    pub force: bool,
}

pub fn run_install_rule(opts: InstallRuleOptions) -> i32 {
    match install_rule(&opts, &mut io::stdout().lock()) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("webgemcli install-rule: {err}");
            1
        }
    }
}

fn install_rule(opts: &InstallRuleOptions, stdout: &mut impl Write) -> io::Result<()> {
    let target = resolve_target(opts)?;
    let script = match &opts.dispatch_script {
        Some(path) => absolute(path).map(strip_verbatim_prefix)?,
        None => {
            let exe = env::current_exe()?;
            let exe_dir = exe
                .parent()
                .ok_or_else(|| io::Error::other("executable has no parent directory"))?;
            let (path, found) = find_dispatch_script(exe_dir);
            if !found {
                eprintln!(
                    "webgemcli install-rule: warning: dispatch script was not found. Using {}. Pass --dispatch-script <path> to override.",
                    path.display()
                );
            }
            path
        }
    };
    guard_runtime_credentials(&target)?;
    guard_runtime_credentials(&script)?;
    let rule = render_rule(opts, &script)?;
    if opts.dry_run {
        write!(stdout, "Target: {}\n\n{rule}", target.display())
    } else {
        write_rule(&target, opts.agent, &rule, opts.force)
            .map_err(|err| io::Error::new(err.kind(), format!("{}: {err}", target.display())))?;
        writeln!(
            stdout,
            "Installed webGEMcli delegation rule at {}",
            target.display()
        )
    }
}

fn resolve_target(opts: &InstallRuleOptions) -> io::Result<PathBuf> {
    if let Some(path) = &opts.output {
        return absolute(path);
    }

    let scope = opts.scope.unwrap_or(match opts.agent {
        RuleAgent::Cursor => RuleScope::Project,
        RuleAgent::Antigravity | RuleAgent::Claude => RuleScope::Global,
    });
    Ok(match scope {
        RuleScope::Global => match opts.agent {
            RuleAgent::Antigravity => home_dir()?
                .join(".gemini")
                .join("config")
                .join("rules")
                .join("webgemcli-delegation.md"),
            RuleAgent::Claude => home_dir()?.join(".claude").join("CLAUDE.md"),
            RuleAgent::Cursor => {
                return Err(io::Error::other(
                    "Cursor rules are project-scoped under .cursor/rules/. Use --scope project or pass --output <path>.",
                ));
            }
        },
        RuleScope::Project => {
            let base = match &opts.project_dir {
                Some(path) => absolute(path)?,
                None => env::current_dir()?,
            };
            match opts.agent {
                RuleAgent::Antigravity => base
                    .join(".agents")
                    .join("rules")
                    .join("webgemcli-delegation.md"),
                RuleAgent::Claude => base.join("CLAUDE.md"),
                RuleAgent::Cursor => base
                    .join(".cursor")
                    .join("rules")
                    .join("webgemcli-delegation.mdc"),
            }
        }
    })
}

fn home_dir() -> io::Result<PathBuf> {
    let home = env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            io::Error::other("home directory unavailable. Set HOME, or pass --output <path>.")
        })?;
    absolute(home)
}

fn find_dispatch_script(exe_dir: &Path) -> (PathBuf, bool) {
    let local = exe_dir.join("examples").join(DISPATCH_SCRIPT);
    if local.is_file() {
        return (strip_verbatim_prefix(local), true);
    }
    if matches!(
        exe_dir.file_name().and_then(|n| n.to_str()),
        Some("debug" | "release")
    ) && let Some(root) = exe_dir.ancestors().nth(2)
    {
        let in_source_tree = root.join("examples").join(DISPATCH_SCRIPT);
        if in_source_tree.is_file() {
            return (strip_verbatim_prefix(in_source_tree), true);
        }
    }
    (strip_verbatim_prefix(local), false)
}

fn guard_runtime_credentials(path: &Path) -> io::Result<()> {
    fn reserved(path: &Path) -> bool {
        path.parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(".runtime"))
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    ["secret.key", "current-mcp-url.txt"]
                        .iter()
                        .any(|reserved| name.eq_ignore_ascii_case(reserved))
                })
    }
    if reserved(path) || fs::canonicalize(path).is_ok_and(|path| reserved(&path)) {
        return Err(io::Error::other(
            "runtime credential files cannot be used as rule or dispatch script paths",
        ));
    }
    Ok(())
}

fn write_rule(target: &Path, agent: RuleAgent, rule: &str, force: bool) -> io::Result<()> {
    let existing = match fs::read(target) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    let content = match (agent, existing.as_deref()) {
        (RuleAgent::Claude, Some(bytes)) => {
            let text = std::str::from_utf8(bytes).map_err(io::Error::other)?;
            merge_claude_rule(text, rule)?
        }
        (_, Some(bytes)) if bytes == rule.as_bytes() => return Ok(()),
        (_, Some(_)) if !force => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "an existing rule differs from the generated rule. Pass --force to overwrite it",
            ));
        }
        _ => rule.to_owned(),
    };
    if existing.as_deref() == Some(content.as_bytes()) {
        return Ok(());
    }

    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("rule path has no parent directory"))?;
    fs::create_dir_all(parent)?;
    let mut temporary = NamedTempFile::new_in(parent)?;
    temporary.write_all(content.as_bytes())?;
    if existing.is_some() {
        temporary
            .as_file()
            .set_permissions(fs::metadata(target)?.permissions())?;
    }
    if existing.is_some() || (force && agent != RuleAgent::Claude) {
        temporary.persist(target)?;
    } else {
        temporary.persist_noclobber(target)?;
    }
    Ok(())
}

fn merge_claude_rule(existing: &str, rule: &str) -> io::Result<String> {
    let crlf = existing.contains("\r\n");
    let newline = if crlf { "\r\n" } else { "\n" };
    let rendered = if crlf {
        rule.replace('\n', "\r\n")
    } else {
        rule.to_owned()
    };
    let block = rendered.trim_end_matches(['\r', '\n']);
    let mut starts = existing.match_indices(CLAUDE_START);
    let mut ends = existing.match_indices(CLAUDE_END);
    match (starts.next(), ends.next()) {
        (Some((start, _)), Some((end, _)))
            if start < end && starts.next().is_none() && ends.next().is_none() =>
        {
            Ok(format!(
                "{}{block}{}",
                &existing[..start],
                &existing[end + CLAUDE_END.len()..]
            ))
        }
        (None, None) => {
            let mut combined = existing.to_owned();
            if !existing.is_empty() {
                if !existing.ends_with('\n') {
                    combined.push_str(newline);
                }
                if !existing.ends_with("\n\n") && !existing.ends_with("\n\r\n") {
                    combined.push_str(newline);
                }
            }
            combined.push_str(&rendered);
            Ok(combined)
        }
        _ => Err(io::Error::other(
            "Claude rule markers are incomplete, out of order, or repeated. Fix the markers before installing",
        )),
    }
}

fn unsafe_line_char(ch: char) -> bool {
    ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}')
}

fn validate_arg<'a>(option: &str, value: &'a str) -> io::Result<&'a str> {
    if value.chars().any(|ch| {
        unsafe_line_char(ch)
            || matches!(
                ch,
                '\'' | '"' | '‘' | '’' | '‚' | '‛' | '“' | '”' | '„' | '‟'
            )
    }) {
        return Err(io::Error::other(format!(
            "{option} must not contain control characters, line breaks, or quotes"
        )));
    }
    let value = value.trim();
    if value.is_empty() {
        return Err(io::Error::other(format!("{option} must not be empty")));
    }
    Ok(value)
}

fn shell_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn render_rule(opts: &InstallRuleOptions, script: &Path) -> io::Result<String> {
    let script = script
        .to_str()
        .filter(|s| !s.chars().any(unsafe_line_char))
        .ok_or_else(|| io::Error::other("--dispatch-script must be a single-line UTF-8 path"))?;
    let mention = validate_arg("--mention", &opts.mention)?;
    let mention = validate_arg("--mention", mention.strip_prefix('@').unwrap_or(mention))?;
    let script = shell_literal(script);
    let mention = shell_literal(mention);
    let (recon, acceptance, review, continuation) = (
        "--template recon",
        "--acceptance",
        "--cross-review",
        "--mode continue",
    );
    let mut dispatch = format!(
        "bash {script} --task-file \"$task_file\" --target-dir \"$PWD\" --mode new --template build --acceptance 'preset:cargo_check' --mention {mention} --auto-switch-workspace"
    );
    for (option, value) in [
        ("--ui-mode", opts.ui_mode.as_deref()),
        ("--web-model", opts.web_model.as_deref()),
    ] {
        if let Some(value) = value {
            dispatch.push_str(&format!(
                " {option} {}",
                shell_literal(validate_arg(option, value)?)
            ));
        }
    }

    let description =
        "Delegate multi-step engineering tasks to Gemini Web and verify them locally.";
    let task_text = "Implement the scoped change from recon. State the scope, constraints, and acceptance criteria.";
    let snippet = format!(
        r#"```bash
(
  task_file=$(mktemp) || exit
  trap 'rm -f -- "$task_file"' EXIT
  cat >"$task_file" <<'WEBGEMCLI_TASK' || exit
{task_text}
WEBGEMCLI_TASK
  {dispatch}
)
```"#
    );
    let body = format!(
        r#"# webGEMcli delegation rule

## Turn threshold

- Handle tasks needing `<= 2` tool calls and first-hand architectural judgments directly.
- Delegate tasks needing `>= 3` tool calls, such as broad code reconnaissance, multi-file edits, or build and test work, to Gemini Web.

## Two-phase funnel

1. Run `{recon}` for read-only reconnaissance (0 Allow popups). Capture paths, line numbers, and edge cases.
2. Use the `build` template for the scoped implementation and `{acceptance}` for commands the gateway runs locally. Batch edits into as few `edit` calls as practical.

## Single-turn dispatch

Write the UTF-8 task file and run the dispatch script in one terminal call. Wait for its compact JSON result without polling. Replace the example task text and acceptance command. For recon, use `{recon}` and omit `{acceptance}`.

{snippet}

## Layered verification and 2-round circuit breaker

1. Read the `<= 3 KiB` JSON first. Check `status`, `exit_code`, `changed_files`, `acceptance_passed`, `acceptance_summary`, `risk_points`, and `review`. Open the full report at `report_path` on demand.
2. Use `{review}` on high-risk changes so a second read-only session checks the diff.
3. Cap rework at 2 rounds per subtask. Reuse the chat with `{continuation}`. If the second round still fails acceptance, stop delegating and finish locally.

## Exit codes and human approval

| Exit code | Status | Action |
| --- | --- | --- |
| `0` | `completed` | Proceed to layered verification |
| `1` | `local_error` | Check arguments and local preflight |
| `2` | `failed` | Inspect `summary`, `blockers`, and acceptance results |
| `3` | `needs_input` | Ask the user or clarify in the active chat |
| `4` | `needs_human` | Ask the user to handle sign-in, CAPTCHA, or an Allow/Deny card that was not auto-approved |
| `5` | `timed_out` | Narrow the task or adjust the timeout |
| `6` | `cancelled` | Confirm the cancellation |
| `7` | `completed_unreported` | Inspect `web_reply_excerpt` and follow up in the active chat |
| **`10`** | **`gateway_unreachable`** | **STOP and ask the user to start the gateway. Never silently fall back to spending host quota on a large task.** |
| `11` | `workspace_conflict` / `outside_gateway_root` | Check the gateway workspace and active tasks |
| `12` | `cdp_unavailable` | Check the Chrome debugging port and sign-in state |
| `13` | `gate_mismatch` | Check Gemini Web's UI mode and model |
| `14` | `review_rejected` | Rework based on review findings |
| `15` | `rate_limited` | Wait for the model cooldown indicated by `retry_after_sec` |

By default webGEMcli clicks "Always allow" (or "Allow once" when no always option exists) on Allow/Deny cards raised during a delegated task; `--no-auto-approve` disables this. Never click cards or bypass sign-in or CAPTCHA yourself by other means; on exit code `4`, the user handles it. Never print the contents of `secret.key` or `current-mcp-url.txt`.
"#
    );
    Ok(match opts.agent {
        RuleAgent::Antigravity => {
            format!("---\ntrigger: always_on\ndescription: \"{description}\"\n---\n{body}")
        }
        RuleAgent::Claude => format!("{CLAUDE_START}\n{body}{CLAUDE_END}\n"),
        RuleAgent::Cursor => {
            format!("---\ndescription: \"{description}\"\nalwaysApply: true\n---\n{body}")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn options(agent: RuleAgent, dir: &Path) -> InstallRuleOptions {
        InstallRuleOptions {
            agent,
            mention: "webgemcli".into(),
            scope: None,
            project_dir: Some(dir.into()),
            dispatch_script: Some(dir.join("path with spaces").join(DISPATCH_SCRIPT)),
            ui_mode: None,
            web_model: None,
            output: None,
            dry_run: false,
            force: false,
        }
    }

    #[test]
    fn renders_each_agent_with_native_dispatch_flags() {
        let dir = tempdir().unwrap();
        for agent in [RuleAgent::Antigravity, RuleAgent::Claude, RuleAgent::Cursor] {
            let heading = "# webGEMcli delegation rule";
            let mut opts = options(agent, dir.path());
            opts.mention = " @MY ".into();
            opts.ui_mode = Some("task".into());
            opts.web_model = Some("Pro,Thinking".into());
            let script = opts.dispatch_script.as_deref().unwrap();
            let rule = render_rule(&opts, script).unwrap();

            match agent {
                RuleAgent::Antigravity => {
                    assert!(rule.starts_with("---\ntrigger: always_on\ndescription: \""));
                    assert!(!rule.contains("alwaysApply:"));
                }
                RuleAgent::Claude => {
                    assert!(rule.starts_with(&format!("{CLAUDE_START}\n{heading}")));
                    assert!(rule.ends_with(&format!("{CLAUDE_END}\n")));
                    assert!(!rule.contains("\n---\n"));
                }
                RuleAgent::Cursor => {
                    assert!(rule.starts_with("---\ndescription: \""));
                    assert!(rule.contains("\nalwaysApply: true\n---\n"));
                    assert!(!rule.contains("trigger:"));
                }
            }
            let [
                task_file,
                mention,
                auto_switch_workspace,
                ui_mode,
                web_model,
                cross_review,
                acceptance,
            ] = [
                "--task-file",
                "--mention",
                "--auto-switch-workspace",
                "--ui-mode",
                "--web-model",
                "--cross-review",
                "--acceptance",
            ];
            for expected in [
                heading,
                &shell_literal(script.to_str().unwrap()),
                &format!(
                    "{mention} 'MY' {auto_switch_workspace} {ui_mode} 'task' {web_model} 'Pro,Thinking'"
                ),
                task_file,
                cross_review,
                acceptance,
                "`<= 2`",
                "`>= 3`",
                "`<= 3 KiB`",
                "`report_path`",
                "**`10`**",
                "`gateway_unreachable`",
                "| `15` | `rate_limited` |",
                "STOP",
                "Allow/Deny",
                "`secret.key`",
                "`current-mcp-url.txt`",
            ] {
                assert!(rule.contains(expected), "missing {expected}");
            }
            assert!(!rule.contains("@MY"));
        }
    }

    #[test]
    fn validates_snippet_arguments_before_writing() {
        let dir = tempdir().unwrap();
        let mut opts = options(RuleAgent::Cursor, dir.path());
        opts.mention = "@".into();
        let err = install_rule(&opts, &mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains("--mention"));
        for bad in [
            "a\nb",
            "a\rb",
            "a\tb",
            "a\u{007f}b",
            "a'b",
            "a\"b",
            "a’b",
            "a\u{2028}b",
        ] {
            for option in ["--mention", "--ui-mode", "--web-model"] {
                let mut opts = options(RuleAgent::Cursor, dir.path());
                match option {
                    "--mention" => opts.mention = bad.into(),
                    "--ui-mode" => opts.ui_mode = Some(bad.into()),
                    _ => opts.web_model = Some(bad.into()),
                }
                let err = install_rule(&opts, &mut Vec::new()).unwrap_err();
                assert!(err.to_string().contains(option));
            }
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn resolves_global_destinations_with_native_separators() {
        let dir = tempdir().unwrap();
        let home = home_dir().unwrap();
        for (agent, expected) in [
            (
                RuleAgent::Antigravity,
                home.join(".gemini")
                    .join("config")
                    .join("rules")
                    .join("webgemcli-delegation.md"),
            ),
            (RuleAgent::Claude, home.join(".claude").join("CLAUDE.md")),
        ] {
            let opts = options(agent, dir.path());
            assert_eq!(
                resolve_target(&opts).unwrap().as_os_str(),
                expected.as_os_str()
            );
        }
    }

    #[test]
    fn resolves_project_destinations_and_cursor_override() {
        let dir = tempdir().unwrap();
        for (agent, expected) in [
            (
                RuleAgent::Antigravity,
                dir.path()
                    .join(".agents")
                    .join("rules")
                    .join("webgemcli-delegation.md"),
            ),
            (RuleAgent::Claude, dir.path().join("CLAUDE.md")),
            (
                RuleAgent::Cursor,
                dir.path()
                    .join(".cursor")
                    .join("rules")
                    .join("webgemcli-delegation.mdc"),
            ),
        ] {
            let mut opts = options(agent, dir.path());
            if agent != RuleAgent::Cursor {
                opts.scope = Some(RuleScope::Project);
            }
            assert_eq!(
                resolve_target(&opts).unwrap().as_os_str(),
                expected.as_os_str()
            );
        }
        let mut opts = options(RuleAgent::Cursor, dir.path());
        opts.scope = Some(RuleScope::Global);
        let err = install_rule(&opts, &mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains(".cursor/rules/"));
        assert!(err.to_string().contains("--output"));
        let override_path = dir.path().join("override.mdc");
        opts.output = Some(override_path.clone());
        assert_eq!(resolve_target(&opts).unwrap(), override_path);
    }

    #[test]
    fn dispatch_discovery_orders_portable_source_tree_and_fallback_paths() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("examples").join(DISPATCH_SCRIPT);
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::write(&source, "").unwrap();
        for profile in ["debug", "release"] {
            let exe_dir = dir.path().join("target").join(profile);
            let portable = exe_dir.join("examples").join(DISPATCH_SCRIPT);
            assert_eq!(find_dispatch_script(&exe_dir), (source.clone(), true));
            fs::create_dir_all(portable.parent().unwrap()).unwrap();
            fs::write(&portable, "").unwrap();
            assert_eq!(find_dispatch_script(&exe_dir), (portable, true));
        }
        let exe_dir = dir.path().join("bin");
        assert_eq!(
            find_dispatch_script(&exe_dir),
            (exe_dir.join("examples").join(DISPATCH_SCRIPT), false)
        );
    }

    #[test]
    fn claude_appends_idempotently_and_updates_only_its_block() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("CLAUDE.md");
        let mut opts = options(RuleAgent::Claude, dir.path());
        opts.output = Some(path.clone());
        let prefix = "# User instructions\r\n\r\nKeep these trailing spaces.  ";
        fs::write(&path, prefix).unwrap();

        install_rule(&opts, &mut Vec::new()).unwrap();
        let first = fs::read_to_string(&path).unwrap();
        assert!(first.starts_with(&format!("{prefix}\r\n\r\n{CLAUDE_START}\r\n")));
        assert!(first.ends_with(&format!("{CLAUDE_END}\r\n")));
        install_rule(&opts, &mut Vec::new()).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), first);

        let suffix = "\r\n# More user instructions\n";
        fs::write(&path, format!("{first}{suffix}")).unwrap();
        install_rule(&opts, &mut Vec::new()).unwrap();
        let updated = fs::read_to_string(&path).unwrap();
        assert!(updated.starts_with(&format!(
            "{prefix}\r\n\r\n{CLAUDE_START}\r\n# webGEMcli delegation rule\r\n"
        )));
        assert!(updated.ends_with(&format!("{CLAUDE_END}\r\n{suffix}")));
        assert_eq!(updated.matches(CLAUDE_START).count(), 1);
        assert_eq!(updated.matches(CLAUDE_END).count(), 1);
    }

    #[test]
    fn claude_preserves_unpaired_reversed_and_repeated_markers() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("CLAUDE.md");
        let mut opts = options(RuleAgent::Claude, dir.path());
        opts.output = Some(path.clone());
        opts.force = true;
        for text in [
            CLAUDE_START.to_owned(),
            CLAUDE_END.to_owned(),
            format!("{CLAUDE_END}\nuser text\n{CLAUDE_START}"),
            format!("{CLAUDE_START}\n{CLAUDE_START}\n{CLAUDE_END}"),
        ] {
            fs::write(&path, &text).unwrap();
            assert!(
                install_rule(&opts, &mut Vec::new())
                    .unwrap_err()
                    .to_string()
                    .contains("markers")
            );
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
    }

    #[test]
    fn standalone_rules_require_force_for_different_existing_content() {
        let dir = tempdir().unwrap();
        for agent in [RuleAgent::Antigravity, RuleAgent::Cursor] {
            let mut opts = options(agent, dir.path());
            let path = dir.path().join(format!("{agent:?}.md"));
            opts.output = Some(path.clone());
            fs::write(&path, "editor's rule\n").unwrap();

            let err = install_rule(&opts, &mut Vec::new()).unwrap_err();
            assert!(err.to_string().contains("--force"));
            assert_eq!(fs::read_to_string(&path).unwrap(), "editor's rule\n");

            opts.force = true;
            install_rule(&opts, &mut Vec::new()).unwrap();
            let expected = render_rule(&opts, opts.dispatch_script.as_deref().unwrap()).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), expected);
            opts.force = false;
            install_rule(&opts, &mut Vec::new()).unwrap();
        }
    }

    #[test]
    fn dry_run_prints_target_and_rule_without_creating_parent() {
        let dir = tempdir().unwrap();
        let mut opts = options(RuleAgent::Cursor, dir.path());
        opts.dry_run = true;
        let mut output = Vec::new();
        install_rule(&opts, &mut output).unwrap();
        let target = resolve_target(&opts).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.starts_with(&format!("Target: {}\n\n---\n", target.display())));
        assert!(output.contains("alwaysApply: true"));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
