//! Path normalization, compiled glob sets, glob matching/escaping, and source-scope helpers.

use std::borrow::Cow;
use std::path::Path;

use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};

use crate::model::LanguageId;

/// Directory names always excluded from repository walking and indexing.
pub const EXCLUDED_DIRS: [&str; 7] = [
    ".ael",
    ".git",
    "target",
    "node_modules",
    "vendor",
    ".zig-cache",
    "zig-out",
];

/// Normalize a repo-relative path to forward slashes without leading `./` or `/`.
#[must_use]
pub fn normalize_repo_path(raw: &str) -> Cow<'_, str> {
    if raw.contains('\\') {
        let replaced = raw.replace('\\', "/");
        let trimmed = trim_leading_rel(&replaced);
        Cow::Owned(trimmed.to_string())
    } else {
        let trimmed = trim_leading_rel(raw);
        Cow::Borrowed(trimmed)
    }
}

fn trim_leading_rel(mut s: &str) -> &str {
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else {
            return s;
        }
    }
}

/// Return the repository-relative directory of `file`, or `"."` for root-level files.
#[must_use]
pub fn dir_of(file: &str) -> &str {
    let norm = trim_leading_rel(file);
    norm.rsplit_once('/')
        .map_or(".", |(dir, _)| if dir.is_empty() { "." } else { dir })
}

/// Normalize a relative path against a repo-relative `base_dir` (use `"."` for repo root).
///
/// Returns `None` if a `..` segment would pop past the repository root.
#[must_use]
pub fn normalize_rel_path(base_dir: &str, rel: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    if base_dir != "." {
        for seg in base_dir.split('/') {
            if !seg.is_empty() && seg != "." {
                parts.push(seg);
            }
        }
    }
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// Build a glob enforcing literal `/` separators so `src/*.rs` only matches direct
/// children of `src/` while `src/**` matches recursively across subdirectories.
fn build_glob(pattern: &str) -> Result<Glob, globset::Error> {
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .case_insensitive(false)
        .build()
}

/// Pre-compiled set of glob patterns for fast repeated matching across repository trees.
#[derive(Debug, Clone)]
pub struct CompiledGlobSet {
    literals: Vec<String>,
    glob_set: GlobSet,
}

impl Default for CompiledGlobSet {
    fn default() -> Self {
        Self {
            literals: Vec::new(),
            glob_set: GlobSet::empty(),
        }
    }
}

impl PartialEq for CompiledGlobSet {
    fn eq(&self, other: &Self) -> bool {
        self.literals == other.literals
    }
}

impl Eq for CompiledGlobSet {}

impl CompiledGlobSet {
    /// Compile a slice of glob pattern strings once.
    #[must_use]
    pub fn compile(patterns: &[String]) -> Self {
        let mut literals = Vec::with_capacity(patterns.len());
        let mut builder = GlobSetBuilder::new();
        for raw in patterns {
            let norm = normalize_repo_path(raw).into_owned();
            if let Ok(glob) = build_glob(&norm) {
                builder.add(glob);
            }
            literals.push(norm);
        }
        let glob_set = builder.build().unwrap_or_else(|_| GlobSet::empty());
        Self { literals, glob_set }
    }

    /// True iff `file` matches any pattern in this set.
    #[must_use]
    pub fn is_match(&self, file: &str) -> bool {
        let norm = normalize_repo_path(file);
        self.literals.iter().any(|lit| lit == norm.as_ref())
            || self.glob_set.is_match(norm.as_ref())
    }
}

/// Match a repo-relative file path against a component ownership or ignore glob.
#[must_use]
pub fn glob_matches(pattern: &str, file: &str) -> bool {
    let pat = normalize_repo_path(pattern);
    let file = normalize_repo_path(file);
    pat.as_ref() == file.as_ref()
        || build_glob(&pat).is_ok_and(|g| g.compile_matcher().is_match(file.as_ref()))
}

/// Specificity score for longest-prefix ownership glob precedence.
#[must_use]
pub fn glob_specificity(pattern: &str) -> usize {
    let pat = normalize_repo_path(pattern);
    let literal_prefix = pat.find(['*', '?', '[', '{']).unwrap_or(pat.len());
    literal_prefix * 1024 + pat.len()
}

/// Escape glob metacharacters (`*`, `?`, `[`, `]`, `{`, `}`, `\`) in a literal path so it matches
/// only itself.
#[must_use]
pub fn escape_glob_path(path: &str) -> String {
    let mut escaped = String::with_capacity(path.len());
    for ch in path.chars() {
        match ch {
            '*' | '?' | '[' | ']' | '{' | '}' => {
                escaped.push('[');
                escaped.push(ch);
                escaped.push(']');
            }
            '\\' => escaped.push_str(r"\\"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Whether `file` lies outside every [`EXCLUDED_DIRS`] directory. Every repository file listing
/// (`repo_files`) applies this, whether or not the file has a language adapter.
#[must_use]
pub fn in_repo_scope(file: &str) -> bool {
    !file.split('/').any(|part| EXCLUDED_DIRS.contains(&part))
}

/// Whether `file` has a supported language extension and is not under an excluded directory.
#[must_use]
pub fn supported_source(file: &str) -> bool {
    LanguageId::from_path(Path::new(file)).is_some() && in_repo_scope(file)
}

/// Pre-compiled ignore glob filter pairing raw patterns with a [`CompiledGlobSet`] for
/// repeated source-scope checks without recompiling globs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IgnoreFilter {
    patterns: Vec<String>,
    compiled: CompiledGlobSet,
}

impl IgnoreFilter {
    /// Compile an ignore-pattern list once.
    #[must_use]
    pub fn new(patterns: impl IntoIterator<Item = String>) -> Self {
        let patterns: Vec<String> = patterns.into_iter().collect();
        let compiled = CompiledGlobSet::compile(&patterns);
        Self { patterns, compiled }
    }

    /// Borrow the raw ignore patterns used to build this filter.
    #[must_use]
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    /// True iff `file` matches any ignore glob in this filter.
    #[must_use]
    pub fn is_ignored(&self, file: &str) -> bool {
        self.compiled.is_match(file)
    }

    /// True iff `file` is a supported source file outside [`EXCLUDED_DIRS`] and not ignored.
    #[must_use]
    pub fn is_source_in_scope(&self, file: &str) -> bool {
        supported_source(file) && !self.is_ignored(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_and_compiled_glob_set_semantics() {
        // Paths are normalized before matching (`./` and `\`), matching stays case-sensitive,
        // `*` spans leading dots but not `/`, and `**` spans nested directories.
        for (pattern, path, expected) in [
            ("src/*.rs", "src/a.rs", true),
            ("src/*.rs", "./src\\a.rs", true),
            ("src/*.rs", "src/.hidden.rs", true),
            ("src/*.rs", "src/sub/b.rs", false),
            ("src/*.rs", "SRC/a.rs", false),
            ("src/**", "src/sub/deep/c.rs", true),
            ("src/**/*.rs", "src/sub/b.rs", true),
            ("src/**", "src2/a.rs", false),
        ] {
            assert_eq!(glob_matches(pattern, path), expected, "{pattern} vs {path}");
        }

        // Invalid glob patterns fall back to literal matching instead of erroring.
        assert!(glob_matches("[unclosed", "[unclosed"));
        assert!(!glob_matches("[unclosed", "other"));

        // A compiled set answers exactly like the per-call matcher for every pattern it holds.
        let patterns = ["src/*.rs", "pkg/**", "[unclosed"];
        let set = CompiledGlobSet::compile(&patterns.map(str::to_string));
        for path in [
            "src/a.rs",
            "./src\\a.rs",
            "src/sub/b.rs",
            "pkg/sub/b.rs",
            "pkg2/a.rs",
            "[unclosed",
            "other",
        ] {
            let expected = patterns.iter().any(|pattern| glob_matches(pattern, path));
            assert_eq!(set.is_match(path), expected, "{path}");
        }
        assert!(!CompiledGlobSet::default().is_match("src/a.rs"));
        assert_eq!(CompiledGlobSet::compile(&patterns.map(str::to_string)), set);
        assert_ne!(CompiledGlobSet::default(), set);
    }

    #[test]
    fn escape_glob_path_escapes_all_globset_metacharacters() {
        assert_eq!(escape_glob_path("src/routes/[id]"), "src/routes/[[]id[]]");
        assert_eq!(escape_glob_path(r"a\b"), r"a\\b");

        let bracketed = escape_glob_path("src/routes/[id]");
        assert!(glob_matches(&bracketed, "src/routes/[id]"));
        assert!(!glob_matches(&bracketed, "src/routes/i"));
        let bracketed_tree = format!("{bracketed}/**");
        assert!(glob_matches(&bracketed_tree, "src/routes/[id]/page.ts"));
        assert!(!glob_matches(&bracketed_tree, "src/routes/i/page.ts"));

        let braced = escape_glob_path("src/{a,b}/file.rs");
        assert!(glob_matches(&braced, "src/{a,b}/file.rs"));
        assert!(!glob_matches(&braced, "src/a/file.rs"));

        let wild = escape_glob_path("src/a*b?c.rs");
        assert!(glob_matches(&wild, "src/a*b?c.rs"));
        assert!(!glob_matches(&wild, "src/axbyc.rs"));
    }

    #[test]
    fn normalize_rel_path_and_glob_specificity() {
        assert_eq!(
            normalize_rel_path("src/a", "../b.ts"),
            Some("src/b.ts".to_string())
        );
        assert_eq!(normalize_rel_path("src", ".."), Some(String::new()));
        assert_eq!(normalize_rel_path("src", "../../escape"), None);

        assert!(glob_specificity("src/routes/[[]id[]]/**") > glob_specificity("src/**"));
        // Literal-prefix length dominates; total pattern length only breaks ties between equal
        // prefixes, so `src/**` still outranks the shorter `src/*`.
        assert!(glob_specificity("src/routes/**") > glob_specificity("src/**"));
        assert!(glob_specificity("src/**") > glob_specificity("src/*"));
    }

    #[test]
    fn ignore_filter_compiles_once_and_checks_scope() {
        let default_filter = IgnoreFilter::default();
        assert!(default_filter.patterns().is_empty());
        assert!(!default_filter.is_ignored("src/lib.rs"));
        assert!(default_filter.is_source_in_scope("src/lib.rs"));
        assert!(!default_filter.is_source_in_scope("README.md"));
        assert!(!default_filter.is_source_in_scope("target/debug/gen.rs"));

        let filter = IgnoreFilter::new(["tests/**".to_string(), "generated/*.rs".to_string()]);
        let same = IgnoreFilter::new(vec!["tests/**".to_string(), "generated/*.rs".to_string()]);
        let different = IgnoreFilter::new(["tests/**".to_string()]);
        assert_eq!(filter, same);
        assert_ne!(filter, different);
        assert_eq!(filter.patterns(), &["tests/**", "generated/*.rs"]);

        assert!(filter.is_ignored("tests/unit/a.rs"));
        assert!(filter.is_ignored("./generated\\out.rs"));
        assert!(!filter.is_ignored("generated/sub/out.rs"));
        assert!(!filter.is_ignored("src/lib.rs"));

        assert!(filter.is_source_in_scope("src/lib.rs"));
        assert!(!filter.is_source_in_scope("tests/unit/a.rs"));
        assert!(!filter.is_source_in_scope("generated/out.rs"));
        assert!(filter.is_source_in_scope("generated/sub/out.rs"));
        assert!(!filter.is_source_in_scope("node_modules/pkg/index.ts"));
        assert!(!filter.is_source_in_scope("docs/guide.md"));
    }
}
