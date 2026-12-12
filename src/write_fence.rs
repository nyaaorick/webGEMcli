//! Code-level write fence for `edit` and `write`.
//!
//! The fence is matched against the workspace-relative path of every file a
//! write would create or modify. It only constrains `edit` and `write`: it is
//! not an OS sandbox, and `bash` and acceptance commands are not limited by it.

use globset::GlobBuilder;

#[derive(Debug, thiserror::Error)]
#[error("invalid write fence pattern {pattern:?}: {source}")]
pub struct WriteFenceError {
    pub pattern: String,
    #[source]
    pub source: Box<dyn std::error::Error + Send + Sync>,
}

#[derive(Debug, thiserror::Error)]
pub enum Violation {
    #[error("path is forbidden by the write fence pattern {pattern:?}")]
    Forbidden { pattern: String },
    #[error(
        "path is outside the allowed write scope; allowed_write_globs: [{}]",
        allowed.join(", ")
    )]
    NotAllowed { allowed: Vec<String> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Allow,
    Forbid,
}

#[derive(Clone, Debug)]
struct Pattern {
    kind: Kind,
    raw: String,
    matcher: globset::GlobMatcher,
}

/// One layer of the fence. The allowlist supplies the static layer; a
/// delegated task may add a second, stricter layer for its own lifetime.
#[derive(Clone, Debug, Default)]
pub struct WriteFence {
    patterns: Vec<Pattern>,
}

impl WriteFence {
    pub fn new(
        allowed: impl IntoIterator<Item = String>,
        forbidden: impl IntoIterator<Item = String>,
    ) -> Result<Self, WriteFenceError> {
        let compile = |raw: String| {
            if raw.trim().is_empty() {
                return Err(WriteFenceError {
                    pattern: raw,
                    source: std::io::Error::other("empty glob").into(),
                });
            }
            let regex = GlobBuilder::new(&raw)
                // `*` must never cross a path separator.
                .literal_separator(true)
                // `.GITHUB/workflows/ci.yml` must not bypass `.github/**`.
                .case_insensitive(cfg!(target_os = "macos"))
                .backslash_escape(true)
                .build()
                .map_err(|source| WriteFenceError {
                    pattern: raw.clone(),
                    source: Box::new(source),
                })?;
            Ok(regex.compile_matcher())
        };
        let mut patterns = Vec::new();
        for (kind, raw) in allowed
            .into_iter()
            .map(|raw| (Kind::Allow, raw))
            .chain(forbidden.into_iter().map(|raw| (Kind::Forbid, raw)))
        {
            patterns.push(Pattern {
                kind,
                raw: raw.clone(),
                matcher: compile(raw)?,
            });
        }
        Ok(Self { patterns })
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    fn allowed_patterns(&self) -> Vec<String> {
        self.patterns
            .iter()
            .filter(|pattern| pattern.kind == Kind::Allow)
            .map(|pattern| pattern.raw.clone())
            .collect()
    }

    /// Checks every layer. All layers are trusted configuration, so a file is
    /// writable only when no layer forbids it and every narrowing layer allows it.
    pub fn check_layers(relative: &str, layers: &[&WriteFence]) -> Result<(), Violation> {
        let mut allowed = Vec::new();
        for layer in layers {
            for pattern in &layer.patterns {
                if pattern.kind == Kind::Forbid && pattern.matcher.is_match(relative) {
                    return Err(Violation::Forbidden {
                        pattern: pattern.raw.clone(),
                    });
                }
            }
            let layer_allowed = layer.allowed_patterns();
            if layer_allowed.is_empty() {
                continue;
            }
            let matched = layer
                .patterns
                .iter()
                .any(|pattern| pattern.kind == Kind::Allow && pattern.matcher.is_match(relative));
            if !matched {
                allowed.extend(layer_allowed);
            }
        }
        if allowed.is_empty() {
            Ok(())
        } else {
            Err(Violation::NotAllowed { allowed })
        }
    }
}

/// Workspace-relative path with forward slashes, as the fence patterns see it.
pub fn normalize_relative(path: &std::path::Path) -> String {
    let mut text = path.to_string_lossy().replace('\\', "/");
    while let Some(stripped) = text.strip_prefix("./") {
        text = stripped.to_owned();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fence(allowed: &[&str], forbidden: &[&str]) -> WriteFence {
        WriteFence::new(
            allowed.iter().map(|s| s.to_string()),
            forbidden.iter().map(|s| s.to_string()),
        )
        .unwrap()
    }

    #[test]
    fn defaults_never_narrow_and_empty_patterns_are_rejected() {
        let empty = WriteFence::default();
        assert!(empty.is_empty());
        assert!(WriteFence::check_layers("any/where.txt", &[&empty]).is_ok());
        assert!(WriteFence::new(["".to_owned()], []).is_err());
        assert!(WriteFence::new([], ["  ".to_owned()]).is_err());
    }

    #[test]
    fn allowed_globs_narrow_and_star_never_crosses_separators() {
        let fence = fence(&["src/**", "docs/*.md"], &[]);
        assert!(WriteFence::check_layers("src/tools/read.rs", &[&fence]).is_ok());
        assert!(WriteFence::check_layers("docs/setup.md", &[&fence]).is_ok());
        assert!(matches!(
            WriteFence::check_layers("Cargo.toml", &[&fence]),
            Err(Violation::NotAllowed { .. })
        ));
        // `*.md` is a single path component: nested documents are not covered.
        assert!(WriteFence::check_layers("docs/guide/setup.md", &[&fence]).is_err());
    }

    #[test]
    fn forbidden_paths_win_over_allow_and_case_variants_do_not_bypass() {
        let fence = fence(&["**"], &[".github/**", "Cargo.toml"]);
        assert!(matches!(
            WriteFence::check_layers(".github/workflows/ci.yml", &[&fence]),
            Err(Violation::Forbidden { .. })
        ));
        assert!(matches!(
            WriteFence::check_layers("Cargo.toml", &[&fence]),
            Err(Violation::Forbidden { .. })
        ));
        assert!(WriteFence::check_layers("src/main.rs", &[&fence]).is_ok());
        // macOS file systems are case-insensitive by default.
        if cfg!(target_os = "macos") {
            assert!(matches!(
                WriteFence::check_layers(".GITHUB/workflows/ci.yml", &[&fence]),
                Err(Violation::Forbidden { .. })
            ));
            assert!(WriteFence::check_layers("cargo.TOML", &[&fence]).is_err());
        }
    }

    #[test]
    fn layers_intersect_and_task_scope_cannot_widen_the_static_fence() {
        let static_layer = fence(&["src/**"], &["src/legacy/**"]);
        let task_layer = fence(&["src/tools/**"], &["src/tools/patch.rs"]);
        let layers = [&static_layer, &task_layer];
        assert!(WriteFence::check_layers("src/tools/read.rs", &layers).is_ok());
        // Allowed by the task but not by the allowlist.
        assert!(matches!(
            WriteFence::check_layers("src/main.rs", &layers),
            Err(Violation::NotAllowed { .. })
        ));
        // Allowed by the allowlist but not by the task.
        assert!(matches!(
            WriteFence::check_layers("src/git_diff.rs", &layers),
            Err(Violation::NotAllowed { .. })
        ));
        assert!(matches!(
            WriteFence::check_layers("src/tools/patch.rs", &layers),
            Err(Violation::Forbidden { .. })
        ));
        let widened = fence(&["**"], &[]);
        assert!(WriteFence::check_layers("Cargo.toml", &[&static_layer, &widened]).is_err());
    }

    #[test]
    fn relative_paths_are_normalized() {
        let fence = fence(&["src/**"], &[]);
        assert!(
            WriteFence::check_layers(
                &normalize_relative(std::path::Path::new("./src/a.rs")),
                &[&fence]
            )
            .is_ok()
        );
        assert_eq!(
            normalize_relative(std::path::Path::new(".\\src\\a.rs")),
            "src/a.rs"
        );
    }
}
