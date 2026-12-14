//! Auto-detected ignore globs for vendored, fixture, generated, and tool-config paths.

use std::collections::BTreeSet;
use std::path::Path;

use ael_ast::paths::{escape_glob_path, normalize_repo_path};
use ael_ast::{IgnoreFilter, LanguageId, SymbolIndex, repo_source_files};
use ael_kcl::{InitReport, init_workspace_with_ignores};
use ael_model::PackId;
use anyhow::Result;

use crate::drift::effective_ignore_filter;

/// Directories `ael init` adds to `[ael] ignore` when they exist in the repository.
pub(crate) const AUTO_IGNORE_DIRS: &[&str] = &[
    "deps",
    "fixtures",
    "gen",
    "generated",
    "testdata",
    "third_party",
];

fn directory_ancestors(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |path| path.rsplit_once('/').map(|(dir, _)| dir)).skip(1)
}

/// Suggest an `[ael] ignore` glob for a repository-relative source path when it lives under a
/// fixture/generated/vendored directory or is a TypeScript declaration or tool config file.
#[must_use]
pub(crate) fn suggested_ignore_for_path(file: &str) -> Option<String> {
    if let Some(directory) = directory_ancestors(file)
        .filter(|dir| AUTO_IGNORE_DIRS.contains(&dir.rsplit('/').next().unwrap()))
        .last()
    {
        return Some(format!("{}/**", escape_glob_path(directory)));
    }
    let filename = file.rsplit('/').next().unwrap();
    let is_tool_config = filename.rsplit_once('.').is_some_and(|(stem, ext)| {
        matches!(
            stem,
            "vite.config" | "vitest.config" | "eslint.config" | ".eslintrc"
        ) && LanguageId::TypeScript.extensions().contains(&ext)
    });
    (filename.ends_with(".d.ts") || is_tool_config).then(|| escape_glob_path(file))
}

/// Collect `extra_ignores` merged with auto-detected fixture/generated/vendored directories,
/// TypeScript `.d.ts` files, and Vite/Vitest/ESLint config files found under `repo_root`.
#[must_use]
pub fn collect_auto_ignores(repo_root: &Path, extra_ignores: &[String]) -> Vec<String> {
    let mut manifest_ignores: BTreeSet<String> = extra_ignores
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    for dir in AUTO_IGNORE_DIRS {
        if repo_root.join(dir).is_dir() {
            manifest_ignores.insert(format!("{dir}/**"));
        }
    }
    let initial_filter =
        effective_ignore_filter(&manifest_ignores.iter().cloned().collect::<Vec<_>>());
    manifest_ignores.extend(
        repo_source_files(repo_root)
            .into_iter()
            .filter(|file| !initial_filter.is_ignored(file))
            .filter_map(|file| suggested_ignore_for_path(&file)),
    );
    manifest_ignores.into_iter().collect()
}

/// Initialize `.ael/` (`kcl.mod`, `.gitignore`, `.gen/`) with auto-detected fixture/generated/vendored
/// ignores merged with `extra_ignores`.
///
/// # Errors
/// Returns an error if `.ael/kcl.mod` already exists or writing workspace files fails.
pub fn init_workspace_with_auto_ignores(
    repo_root: &Path,
    name: Option<&str>,
    packs: &[PackId],
    extra_ignores: &[String],
) -> Result<InitReport> {
    let manifest_ignores = collect_auto_ignores(repo_root, extra_ignores);
    init_workspace_with_ignores(repo_root, name, packs, &manifest_ignores)
}

const SKIP_WALK_DIRS: &[&str] = &[
    ".git",
    ".ael",
    "target",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".cache",
    "__pycache__",
    ".zig-cache",
    "zig-out",
];

/// True when `path` (repo-relative, `/` separated) is a genuine test file, including non-indexed
/// test suites (`.tcl`, `.bats`, files under `tests/`, `test/`, `__tests__/`, `spec/`).
#[must_use]
pub(crate) fn is_test_path(path: &str) -> bool {
    let norm = normalize_repo_path(path);
    let mut parts = norm.split('/').peekable();
    while let Some(part) = parts.next() {
        let is_dir = parts.peek().is_some();
        if is_dir && matches!(part, "tests" | "test" | "__tests__" | "spec") {
            return true;
        }
        if !is_dir {
            if part.ends_with(".tcl") || part.ends_with(".bats") {
                return true;
            }
            if part.starts_with("test_") && part.contains('.') {
                return true;
            }
            if let Some((stem, _ext)) = part.rsplit_once('.')
                && (stem.ends_with("_test") || stem.ends_with(".test") || stem.ends_with(".spec"))
            {
                return true;
            }
        }
    }
    false
}

/// True when `path` should be treated as a co-changed test partner: it is a genuine test path
/// and is NOT excluded by the user's `[ael] ignore` patterns.
#[must_use]
pub(crate) fn is_cochanged_test_candidate(path: &str, custom_ignore: &IgnoreFilter) -> bool {
    is_test_path(path) && !custom_ignore.is_ignored(path)
}

/// Collect the repo-relative file set passed to Git behavioral analysis: all indexed production
/// files plus genuine test files (both AST-indexed and non-indexed test suites like `.tcl`/`.bats`)
/// that are not excluded by user-configured `[ael] ignore` patterns.
#[must_use]
pub(crate) fn collect_git_behavior_files(
    repo_root: &Path,
    index: &SymbolIndex,
    custom_ignore: &IgnoreFilter,
) -> BTreeSet<String> {
    let mut files: BTreeSet<String> = index.parsed_files().map(str::to_owned).collect();
    for vf in index.verification_files() {
        if !index.contains_file(vf) && is_cochanged_test_candidate(vf, custom_ignore) {
            files.insert(vf.to_owned());
        }
    }
    walk_test_files(repo_root, repo_root, custom_ignore, &mut files);
    files
}

fn walk_test_files(
    repo_root: &Path,
    dir: &Path,
    custom_ignore: &IgnoreFilter,
    out: &mut BTreeSet<String>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let path = entry.path();
        if kind.is_dir() {
            if SKIP_WALK_DIRS.contains(&name_str) {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(repo_root) {
                let rel_lossy = rel.to_string_lossy();
                let rel_str = normalize_repo_path(&rel_lossy);
                if custom_ignore.is_ignored(&format!("{rel_str}/__probe__"))
                    && !matches!(name_str, "tests" | "test" | "__tests__" | "spec")
                {
                    continue;
                }
            }
            walk_test_files(repo_root, &path, custom_ignore, out);
        } else if kind.is_file()
            && let Ok(rel) = path.strip_prefix(repo_root)
        {
            let rel_lossy = rel.to_string_lossy();
            let rel_str = normalize_repo_path(&rel_lossy);
            if is_cochanged_test_candidate(rel_str.as_ref(), custom_ignore) {
                out.insert(rel_str.into_owned());
            }
        }
    }
}
