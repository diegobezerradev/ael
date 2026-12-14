//! Neutral, bounded, section-paginated repository fact queries (`ael scan`) and `--jsonl` export.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use ael_ast::model::{TypeScriptBindings, TypeScriptExports};
use ael_ast::paths::dir_of;
use ael_ast::{ImportRef, LanguageId, SymbolIndex, SymbolSpan, normalize_repo_path};
use serde::{Deserialize, Serialize};

use crate::bound::BoundWorkspace;
use crate::drift::effective_ignore_filter;
use crate::error::{EngineError, EngineResult};
use crate::git::{DEFAULT_GIT_WINDOW, GitBehaviorReport, GitHistoryStatus};
use crate::ignore::suggested_ignore_for_path;
use crate::manifests::{BuildUnit, ManifestFacts};
use crate::reconcile::{EdgePrecision, PagedSection, instability, tarjan_sccs};
use crate::render::code_list;
use crate::shell::quote;

const SUMMARY_DIRECTORY_LIMIT: usize = 5;

/// Default row cap per ranked table in `ael scan`.
pub const DEFAULT_SCAN_LIMIT: usize = 15;

/// Valid `--section` values for `ael scan`.
pub const SCAN_SECTIONS: &[&str] = &[
    "units", "groups", "one-way", "external", "hotspots", "cochange", "symbols", "tests",
];

/// Grouping granularity for `ael scan`.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    strum::Display,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum ScanGroupBy {
    /// Use `unit` when a multi-unit manifest exists, otherwise `dir`.
    #[default]
    Auto,
    Unit,
    Dir,
    File,
}

impl ScanGroupBy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Unit => "unit",
            Self::Dir => "dir",
            Self::File => "file",
        }
    }
}

impl PartialEq<str> for ScanGroupBy {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for ScanGroupBy {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// Options controlling `Engine::scan_report`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanOptions {
    #[serde(default)]
    pub group_by: ScanGroupBy,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub section: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_scan_limit")]
    pub limit: usize,
    #[serde(default)]
    pub symbols: bool,
    #[serde(default)]
    pub internal: bool,
    #[serde(default)]
    pub tests: bool,
    #[serde(default = "default_git_window")]
    pub git_window: usize,
}

const fn default_scan_limit() -> usize {
    DEFAULT_SCAN_LIMIT
}

const fn default_git_window() -> usize {
    DEFAULT_GIT_WINDOW
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            group_by: ScanGroupBy::Auto,
            path: None,
            section: None,
            offset: 0,
            limit: DEFAULT_SCAN_LIMIT,
            symbols: false,
            internal: false,
            tests: false,
            git_window: DEFAULT_GIT_WINDOW,
        }
    }
}

/// A bounded inventory of indexed production source, without inferred architecture.
#[derive(Debug)]
pub struct ScanSummary {
    pub file_count: usize,
    pub language_count: usize,
    pub symbol_count: usize,
    pub directory_count: usize,
    /// Distinct directed pairs of directories connected by a resolved import.
    pub edge_count: usize,
    /// Up to five directories ordered by descending file count, then path.
    pub top_directories: Vec<(String, usize)>,
}

/// Summarize the live AST index without compiling or writing a workspace.
#[must_use]
pub fn scan_summary(root: &Path) -> ScanSummary {
    let filter = effective_ignore_filter(&[]);
    let index = SymbolIndex::build(root, filter.patterns());
    let mut directories = BTreeMap::<_, Vec<_>>::new();
    let mut file_count = 0;
    for file in index.parsed_files() {
        directories.entry(dir_of(file)).or_default().push(file);
        file_count += 1;
    }
    let mut edge_count = 0;
    let mut destinations = BTreeSet::new();
    for (&source, files) in &directories {
        for span in files.iter().flat_map(|file| index.file_imports(file)) {
            for target in index.resolve_import_targets_detailed(span) {
                if LanguageId::from_path(Path::new(span.file.as_str())) == Some(LanguageId::C)
                    && target.via_reexport.is_some()
                {
                    continue;
                }
                let target = normalize_repo_path(&target.file);
                let destination = dir_of(&target);
                if source != destination
                    && let Some((&directory, _)) = directories.get_key_value(destination)
                {
                    destinations.insert(directory);
                }
            }
        }
        edge_count += destinations.len();
        destinations.clear();
    }
    let symbol_count = index
        .spans()
        .iter()
        .filter(|span| !span.is_import() && !span.is_module())
        .count();
    let directory_count = directories.len();
    let mut top: Vec<_> = directories
        .into_iter()
        .map(|(dir, files)| (dir, files.len()))
        .collect();
    top.sort_unstable_by_key(|&(path, count)| (Reverse(count), path));
    ScanSummary {
        file_count,
        language_count: index.indexed_languages().len(),
        symbol_count,
        directory_count,
        edge_count,
        top_directories: top
            .into_iter()
            .take(SUMMARY_DIRECTORY_LIMIT)
            .map(|(path, count)| (path.to_owned(), count))
            .collect(),
    }
}

/// Normalize and validate `--section` for `ael scan`.
pub fn normalize_scan_section(raw: &str) -> EngineResult<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "units" | "build-units" | "build_units" => Ok("units"),
        "groups" => Ok("groups"),
        "one-way" | "one_way" | "one-way-edges" => Ok("one-way"),
        "external" | "external-imports" | "external_imports" => Ok("external"),
        "hotspots" => Ok("hotspots"),
        "cochange" | "co-change" => Ok("cochange"),
        "symbols" => Ok("symbols"),
        "tests" => Ok("tests"),
        other => Err(EngineError::InvalidInput(format!(
            "unknown --section `{other}`; expected one of: {}",
            SCAN_SECTIONS.join(", ")
        ))),
    }
}

/// Metrics for one grouped slice (unit, directory, or file).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GroupScanRow {
    pub group: String,
    pub files: usize,
    pub loc: usize,
    pub public_types: usize,
    pub public_fns: usize,
    pub fan_in: usize,
    pub fan_out: usize,
    pub instability: f64,
    pub in_cycle: bool,
    pub commits: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
}

/// Strongly connected component (import cycle) of 2+ groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GroupCycle {
    pub groups: Vec<String>,
    pub crossing_edges: usize,
}

/// Neutral one-way directed import edge between two groups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NeutralOneWayEdge {
    pub from: String,
    pub to: String,
    pub importing_files: usize,
    pub samples: Vec<String>,
    pub precision: EdgePrecision,
}

/// Raw external package/module/header imports observed in a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GroupExternalImports {
    pub group: String,
    pub imports: Vec<String>,
    #[serde(default)]
    pub total_imports: usize,
}

/// Git churn hotspot ranked by `commits * loc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GitHotspotRow {
    pub file: String,
    pub loc: usize,
    pub commits: usize,
    pub score: usize,
}

/// Git co-change pair with `has_import` indicator (`false` listed first).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ScanCoChangeRow {
    pub file_a: String,
    pub file_b: String,
    pub shared_commits: usize,
    pub jaccard: f64,
    pub has_import: bool,
}

/// Ranked public (or internal) declaration surfaced via `--symbols`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ScanSymbolRow {
    pub file: String,
    pub symbol: String,
    pub kind: String,
    pub line: usize,
    pub internal: bool,
    pub importer_count: usize,
    pub precision: String,
}

/// Detected test file and its linked production targets surfaced via `--tests`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ScanTestLinkRow {
    pub test_file: String,
    pub test_symbols: usize,
    pub sample_symbols: Vec<String>,
    pub imports_prod: Vec<String>,
}

/// Bounded, neutral repository scan report (`ael scan`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RepoScan {
    pub group_by: ScanGroupBy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_section: Option<String>,
    pub languages: Vec<String>,
    pub file_count: usize,
    pub total_lines: usize,
    pub public_type_count: usize,
    pub public_fn_count: usize,
    pub has_c_files: bool,
    pub git: GitHistoryStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configured_ignores: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_ignores: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_summary: Option<String>,
    pub manifests: ManifestFacts,
    pub build_units: PagedSection<BuildUnit>,
    pub groups: PagedSection<GroupScanRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cycles: Vec<GroupCycle>,
    pub one_way_edges: PagedSection<NeutralOneWayEdge>,
    pub external_imports: PagedSection<GroupExternalImports>,
    pub hotspots: PagedSection<GitHotspotRow>,
    pub cochanges: PagedSection<ScanCoChangeRow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbols: Option<PagedSection<ScanSymbolRow>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tests: Option<PagedSection<ScanTestLinkRow>>,
}

fn matches_prefix(file: &str, prefix: Option<&str>) -> bool {
    let Some(prefix) = prefix
        .map(|p| p.trim_end_matches('/'))
        .filter(|p| !p.is_empty())
    else {
        return true;
    };
    file == prefix
        || file
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn resolve_group_label(
    file: &str,
    resolved_mode: ScanGroupBy,
    manifests: &ManifestFacts,
) -> String {
    match resolved_mode {
        ScanGroupBy::File => file.to_owned(),
        ScanGroupBy::Unit => manifests
            .unit_for_file(file)
            .map(|u| {
                if u.root == "." {
                    dir_of(file).to_owned()
                } else {
                    u.root.clone()
                }
            })
            .unwrap_or_else(|| dir_of(file).to_owned()),
        ScanGroupBy::Dir | ScanGroupBy::Auto => dir_of(file).to_owned(),
    }
}

fn format_scan_extra_flags(opts: &ScanOptions) -> String {
    let mut out = String::new();
    if opts.group_by != ScanGroupBy::Auto {
        out.push_str(" --group-by ");
        out.push_str(opts.group_by.as_str());
    }
    if let Some(path) = opts.path.as_deref().filter(|p| !p.is_empty()) {
        out.push_str(" --path ");
        out.push_str(&quote(path));
    }
    if opts.symbols {
        out.push_str(" --symbols");
    }
    if opts.internal {
        out.push_str(" --internal");
    }
    if opts.tests {
        out.push_str(" --tests");
    }
    if opts.git_window != DEFAULT_GIT_WINDOW {
        out.push_str(&format!(" --git-window {}", opts.git_window));
    }
    out
}

const MAX_SHOWN_CONFIGURED_IGNORES: usize = 8;

fn build_ignore_summary(configured: &[String], suggested: &[String]) -> Option<String> {
    let mut parts = Vec::new();
    if !configured.is_empty() {
        let shown = code_list(configured.iter().take(MAX_SHOWN_CONFIGURED_IGNORES));
        let more = configured
            .len()
            .checked_sub(MAX_SHOWN_CONFIGURED_IGNORES)
            .filter(|&n| n > 0)
            .map(|n| format!(" (+{n} more)"))
            .unwrap_or_default();
        parts.push(format!("configured `[ael] ignore`: {shown}{more}"));
    }
    if !suggested.is_empty() {
        let shown = code_list(suggested.iter().take(4));
        let more = suggested
            .len()
            .checked_sub(4)
            .filter(|&n| n > 0)
            .map(|n| format!(" (+{n} more)"))
            .unwrap_or_default();
        parts.push(format!("suggested ignores: {shown}{more}"));
    }
    (!parts.is_empty()).then(|| parts.join(" | "))
}

/// Whether scan lists `span`: a non-test symbol of a scoped file that no tool generated.
fn is_listed(index: &SymbolIndex, scoped: &BTreeSet<&str>, span: &SymbolSpan) -> bool {
    let file = span.file.as_str();
    scoped.contains(file) && !span.is_test() && !index.is_generated(file)
}

/// Append the count of generated files, whose symbols scan leaves out, to the ignore summary.
fn with_generated_note(summary: Option<String>, generated: usize) -> Option<String> {
    if generated == 0 {
        return summary;
    }
    let files = if generated == 1 { "file" } else { "files" };
    let note = format!(
        "{generated} generated {files} (`// Code generated ... DO NOT EDIT.`) owned and checked, \
         symbols not counted or listed"
    );
    Some(match summary {
        Some(summary) => format!("{summary} | {note}"),
        None => note,
    })
}

fn is_restricted_internal(span: &SymbolSpan) -> bool {
    span.as_decl().is_some_and(|d| {
        !d.is_public
            && d.kind.is_coverage_symbol()
            && d.signature
                .as_deref()
                .is_some_and(|s| s.contains("pub(") || s.contains("internal "))
    })
}

fn import_mentions(import: &SymbolSpan, name: &str) -> (bool, bool) {
    // Returns (matches, is_symbol_level_precise)
    match import.import_ref() {
        Some(ImportRef::TypeScriptPath {
            bindings: Some(bindings),
            ..
        }) => match bindings {
            TypeScriptBindings::Import(names) => {
                let is_glob = names.iter().any(|n| n == "*");
                let matches = is_glob || names.iter().any(|n| n == name);
                (matches, !is_glob)
            }
            TypeScriptBindings::Reexport(TypeScriptExports::Named(names)) => (
                names
                    .iter()
                    .any(|n| n.source.as_deref().is_none_or(|source| source == name)),
                true,
            ),
            TypeScriptBindings::Reexport(TypeScriptExports::Star) => (true, false),
        },
        Some(ImportRef::RustPath(path)) => match path.rsplit("::").next() {
            Some("*") => (true, false),
            Some(last) => (last == name, true),
            None => (false, true),
        },
        _ => (true, false),
    }
}

/// Discover verification-only test files that import a given production file (never self-pairing
/// and never treating production files that happen to contain inline `#[cfg(test)]` as test files).
pub(crate) fn test_to_prod_import_links(index: &SymbolIndex) -> BTreeMap<String, BTreeSet<String>> {
    let mut by_test: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for test_file in index.verification_files() {
        // Production files with inline `#[cfg(test)]` are NOT external verifiers for other files.
        if index.contains_file(test_file) {
            continue;
        }
        let has_test = index
            .file_verification_spans(test_file)
            .iter()
            .any(SymbolSpan::is_test);
        if !has_test {
            continue;
        }
        let imports = index.file_verification_imports(test_file);
        for import in imports {
            for target in index.resolve_import_targets_detailed(import) {
                if LanguageId::from_path(Path::new(test_file)) == Some(LanguageId::C)
                    && target.via_reexport.is_some()
                {
                    continue;
                }
                let prod_file = normalize_repo_path(&target.file);
                if prod_file != test_file && index.contains_file(&prod_file) {
                    by_test
                        .entry(test_file.to_owned())
                        .or_default()
                        .insert(prod_file.into_owned());
                }
            }
        }
    }
    by_test
}

/// Non-self sibling test filenames matching `file` (never returning `file` itself).
pub(crate) fn sibling_test_files(index: &SymbolIndex, file: &str) -> Vec<String> {
    let Some((stem, ext)) = file.rsplit_once('.') else {
        return Vec::new();
    };
    let (dir, basename) = stem.rsplit_once('/').unwrap_or(("", stem));
    let prefix = if dir.is_empty() {
        String::new()
    } else {
        format!("{dir}/")
    };
    let candidates = [
        format!("{stem}.test.{ext}"),
        format!("{stem}.spec.{ext}"),
        format!("{stem}_test.{ext}"),
        format!("{prefix}test_{basename}.{ext}"),
    ];
    let verif_set: BTreeSet<&str> = index.verification_files().collect();
    candidates
        .into_iter()
        .filter(|c| c != file && verif_set.contains(c.as_str()))
        .collect()
}

impl RepoScan {
    /// Simple convenience builder for unit tests without manifests/Git.
    #[must_use]
    pub fn from_index(index: &SymbolIndex) -> Self {
        Self::build(
            index,
            &ManifestFacts::default(),
            &GitBehaviorReport::default(),
            None,
            &[],
            &ScanOptions::default(),
        )
        .expect("default scan options are valid")
    }

    /// Build a bounded, neutral repository scan from the live index, manifests, Git behavior, and
    /// optional compiled ownership.
    pub fn build(
        index: &SymbolIndex,
        manifests: &ManifestFacts,
        git: &GitBehaviorReport,
        bound: Option<&BoundWorkspace<'_>>,
        configured_ignores: &[String],
        opts: &ScanOptions,
    ) -> EngineResult<Self> {
        let selected_section = opts
            .section
            .as_deref()
            .map(normalize_scan_section)
            .transpose()?
            .map(str::to_owned);
        let path_prefix = opts
            .path
            .as_deref()
            .map(|p| normalize_repo_path(p).trim_end_matches('/').to_owned())
            .filter(|p| !p.is_empty());

        let resolved_mode = match opts.group_by {
            ScanGroupBy::Auto => {
                if manifests.units.len() > 1 {
                    ScanGroupBy::Unit
                } else {
                    ScanGroupBy::Dir
                }
            }
            explicit => explicit,
        };

        let line_counts = index.file_line_counts();
        let scoped_files: Vec<&str> = index
            .parsed_files()
            .filter(|f| matches_prefix(f, path_prefix.as_deref()))
            .collect();
        let scoped_set: BTreeSet<&str> = scoped_files.iter().copied().collect();

        let mut languages_set = BTreeSet::new();
        let mut total_lines = 0usize;
        let mut suggested_set = BTreeSet::new();
        let mut file_to_group: BTreeMap<&str, String> = BTreeMap::new();
        let mut group_files: BTreeMap<String, Vec<&str>> = BTreeMap::new();

        for &file in &scoped_files {
            if let Some(lang) = LanguageId::from_path(Path::new(file)) {
                languages_set.insert(lang.display_name().to_owned());
            }
            total_lines += line_counts.get(file).copied().unwrap_or(0);
            if let Some(glob) = suggested_ignore_for_path(file) {
                suggested_set.insert(glob);
            }
            let grp = resolve_group_label(file, resolved_mode, manifests);
            file_to_group.insert(file, grp.clone());
            group_files.entry(grp).or_default().push(file);
        }

        let has_c_files = scoped_files
            .iter()
            .any(|f| LanguageId::from_path(Path::new(f)) == Some(LanguageId::C));
        let edge_precision = EdgePrecision::for_c_presence(has_c_files);

        // Public type & fn counts per group + overall.
        let mut public_type_count = 0usize;
        let mut public_fn_count = 0usize;
        let mut group_types: BTreeMap<String, usize> = BTreeMap::new();
        let mut group_fns: BTreeMap<String, usize> = BTreeMap::new();
        for span in index.spans() {
            if !is_listed(index, &scoped_set, span) || !span.is_public_declaration() {
                continue;
            }
            let grp = &file_to_group[span.file.as_str()];
            if span.kind().is_callable() {
                public_fn_count += 1;
                *group_fns.entry(grp.clone()).or_insert(0) += 1;
            } else {
                public_type_count += 1;
                *group_types.entry(grp.clone()).or_insert(0) += 1;
            }
        }

        // Directed group-to-group imports (file-level; direct-include only on C),
        // undirected direct file links for co-change `has_import`, and raw external imports per group.
        let mut group_edges: BTreeMap<(String, String), (BTreeSet<String>, Vec<String>)> =
            BTreeMap::new();
        let mut direct_file_links: BTreeSet<(String, String)> = BTreeSet::new();
        let mut group_externals: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for &file in &scoped_files {
            let is_c = LanguageId::from_path(Path::new(file)) == Some(LanguageId::C);
            let src_grp = &file_to_group[file];
            for span in index.file_imports(file) {
                let res = index.resolve_import(span);
                for ext in &res.external {
                    if is_c && ext.via_reexport.is_some() {
                        continue;
                    }
                    group_externals
                        .entry(src_grp.clone())
                        .or_default()
                        .insert(ext.import.specifier().to_owned());
                }
                for target in &res.files {
                    if is_c && target.via_reexport.is_some() {
                        continue;
                    }
                    let target_file = normalize_repo_path(&target.file);
                    if target_file == file {
                        continue;
                    }
                    let pair = if file < target_file.as_ref() {
                        (file.to_owned(), target_file.as_ref().to_owned())
                    } else {
                        (target_file.as_ref().to_owned(), file.to_owned())
                    };
                    direct_file_links.insert(pair);

                    if let Some(dst_grp) = file_to_group.get(target_file.as_ref())
                        && dst_grp != src_grp
                    {
                        let entry = group_edges
                            .entry((src_grp.clone(), dst_grp.clone()))
                            .or_default();
                        entry.0.insert(file.to_owned());
                        if entry.1.len() < 3 && !entry.1.contains(&file.to_owned()) {
                            entry.1.push(file.to_owned());
                        }
                    }
                }
            }
        }

        // Adjacency, fan-in, fan-out, and Tarjan SCCs.
        let all_groups: BTreeSet<String> = group_files.keys().cloned().collect();
        let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut rev_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (from, to) in group_edges.keys() {
            adj.entry(from.clone()).or_default().insert(to.clone());
            rev_adj.entry(to.clone()).or_default().insert(from.clone());
        }
        let raw_sccs = tarjan_sccs(&all_groups, &adj);
        let mut cycle_members = BTreeSet::new();
        let mut cycles = Vec::new();
        for scc in raw_sccs {
            let scc_set: BTreeSet<&str> = scc.iter().map(String::as_str).collect();
            let crossing_edges = group_edges
                .keys()
                .filter(|(f, t)| scc_set.contains(f.as_str()) && scc_set.contains(t.as_str()))
                .count();
            for g in &scc {
                cycle_members.insert(g.clone());
            }
            cycles.push(GroupCycle {
                groups: scc,
                crossing_edges,
            });
        }

        // Group rows ranked by descending LOC, then files, then name.
        let mut group_rows = Vec::new();
        for (grp, files) in &group_files {
            let loc: usize = files
                .iter()
                .map(|f| line_counts.get(f).copied().unwrap_or(0))
                .sum();
            let commits: usize = if git.status.has_usable_history() {
                files
                    .iter()
                    .map(|f| git.file_commits.get(*f).copied().unwrap_or(0))
                    .sum()
            } else {
                0
            };
            let fan_in = rev_adj.get(grp).map_or(0, BTreeSet::len);
            let fan_out = adj.get(grp).map_or(0, BTreeSet::len);
            let instability = instability(fan_in, fan_out);
            let mut owners_set = BTreeSet::new();
            if let Some(bound) = bound {
                for f in files {
                    for owner in bound.file_components(f) {
                        owners_set.insert(owner.id.as_str().to_owned());
                    }
                }
            }
            group_rows.push(GroupScanRow {
                group: grp.clone(),
                files: files.len(),
                loc,
                public_types: group_types.get(grp).copied().unwrap_or(0),
                public_fns: group_fns.get(grp).copied().unwrap_or(0),
                fan_in,
                fan_out,
                instability,
                in_cycle: cycle_members.contains(grp),
                commits,
                owners: owners_set.into_iter().collect(),
            });
        }
        group_rows.sort_by(|a, b| {
            Reverse(a.loc)
                .cmp(&Reverse(b.loc))
                .then_with(|| Reverse(a.files).cmp(&Reverse(b.files)))
                .then_with(|| a.group.cmp(&b.group))
        });

        // Neutral one-way edges.
        let mut one_way = Vec::new();
        for ((from, to), (files, samples)) in &group_edges {
            if !group_edges.contains_key(&(to.clone(), from.clone())) {
                one_way.push(NeutralOneWayEdge {
                    from: from.clone(),
                    to: to.clone(),
                    importing_files: files.len(),
                    samples: samples.clone(),
                    precision: edge_precision,
                });
            }
        }
        one_way.sort_by(|a, b| {
            Reverse(a.importing_files)
                .cmp(&Reverse(b.importing_files))
                .then_with(|| (&a.from, &a.to).cmp(&(&b.from, &b.to)))
        });

        // Raw external imports per group (capped to 8 displayed targets per row when bounded).
        const MAX_EXTERNAL_TARGETS_PER_ROW: usize = 8;
        let mut external_rows: Vec<GroupExternalImports> = group_externals
            .into_iter()
            .filter(|(_, imps)| !imps.is_empty())
            .map(|(group, imps)| {
                let total_imports = imps.len();
                let imports = if opts.limit == 0 {
                    imps.into_iter().collect()
                } else {
                    imps.into_iter()
                        .take(MAX_EXTERNAL_TARGETS_PER_ROW)
                        .collect()
                };
                GroupExternalImports {
                    group,
                    imports,
                    total_imports,
                }
            })
            .collect();
        external_rows.sort_by(|a, b| {
            Reverse(a.total_imports)
                .cmp(&Reverse(b.total_imports))
                .then_with(|| a.group.cmp(&b.group))
        });

        // Git hotspots & co-change (hidden coupling `has_import = false` first!).
        let mut hotspots = Vec::new();
        let mut cochanges = Vec::new();
        if git.status.has_usable_history() {
            for &file in &scoped_files {
                let commits = git.file_commits.get(file).copied().unwrap_or(0);
                if commits == 0 {
                    continue;
                }
                let loc = line_counts.get(file).copied().unwrap_or(0);
                hotspots.push(GitHotspotRow {
                    file: file.to_owned(),
                    loc,
                    commits,
                    score: commits.saturating_mul(loc.max(1)),
                });
            }
            hotspots.sort_by(|a, b| {
                Reverse(a.score)
                    .cmp(&Reverse(b.score))
                    .then_with(|| Reverse(a.commits).cmp(&Reverse(b.commits)))
                    .then_with(|| a.file.cmp(&b.file))
            });

            for pair in &git.cochanges {
                if !scoped_set.contains(pair.file_a.as_str())
                    || !scoped_set.contains(pair.file_b.as_str())
                {
                    continue;
                }
                let key = if pair.file_a < pair.file_b {
                    (pair.file_a.clone(), pair.file_b.clone())
                } else {
                    (pair.file_b.clone(), pair.file_a.clone())
                };
                let has_import = direct_file_links.contains(&key);
                cochanges.push(ScanCoChangeRow {
                    file_a: pair.file_a.clone(),
                    file_b: pair.file_b.clone(),
                    shared_commits: pair.shared_commits,
                    jaccard: pair.jaccard,
                    has_import,
                });
            }
            cochanges.sort_by(|a, b| {
                a.has_import
                    .cmp(&b.has_import)
                    .then_with(|| Reverse(a.shared_commits).cmp(&Reverse(b.shared_commits)))
                    .then_with(|| b.jaccard.total_cmp(&a.jaccard))
                    .then_with(|| (&a.file_a, &a.file_b).cmp(&(&b.file_a, &b.file_b)))
            });
        }

        let extra = format_scan_extra_flags(opts);
        let section_offset = |name: &str| -> usize {
            if selected_section.as_deref() == Some(name) {
                opts.offset
            } else {
                0
            }
        };

        // Opt-in `--symbols`.
        let symbols = if opts.symbols || selected_section.as_deref() == Some("symbols") {
            let mut decls: BTreeMap<&str, Vec<&SymbolSpan>> = BTreeMap::new();
            for span in index.spans() {
                if !is_listed(index, &scoped_set, span) {
                    continue;
                }
                let is_pub = span.is_public_declaration();
                let is_int = opts.internal && is_restricted_internal(span);
                if is_pub || is_int {
                    decls.entry(span.file.as_str()).or_default().push(span);
                }
            }
            let mut importers: BTreeMap<(&str, &str), (BTreeSet<&str>, bool)> = BTreeMap::new();
            for file in index.parsed_files() {
                let is_c = LanguageId::from_path(Path::new(file)) == Some(LanguageId::C);
                for imp in index.file_imports(file) {
                    let resolution = index.resolve_import(imp);
                    for target in resolution.files {
                        if is_c && target.via_reexport.is_some() {
                            continue;
                        }
                        if target.file == file {
                            continue;
                        }
                        let names = resolution.names.get(&target.file);
                        for &decl in decls.get(target.file.as_str()).into_iter().flatten() {
                            // Go and Python imports read package-level names: `store.Get` is
                            // not `Client::Get`.
                            let (matched, precise) = names.map_or_else(
                                || import_mentions(imp, &decl.name),
                                |names| (names.contains(&decl.qualified), true),
                            );
                            if matched {
                                let entry = importers
                                    .entry((decl.file.as_str(), decl.qualified.as_str()))
                                    .or_insert_with(|| (BTreeSet::new(), true));
                                entry.0.insert(file);
                                if !precise {
                                    entry.1 = false;
                                }
                            }
                        }
                    }
                }
            }
            let mut rows = Vec::new();
            for (file, spans) in decls {
                let lang = LanguageId::from_path(Path::new(file));
                let supports_symbol_level = matches!(
                    lang,
                    Some(
                        LanguageId::Rust
                            | LanguageId::TypeScript
                            | LanguageId::Go
                            | LanguageId::Python
                            | LanguageId::Zig
                    )
                );
                for span in spans {
                    let (count, all_precise) = importers
                        .get(&(file, span.qualified.as_str()))
                        .map_or((0, supports_symbol_level), |(s, p)| (s.len(), *p));
                    let precision = if supports_symbol_level && all_precise {
                        "symbol-level".to_owned()
                    } else if supports_symbol_level {
                        "file-level (glob fallback)".to_owned()
                    } else {
                        "file-level".to_owned()
                    };
                    rows.push(ScanSymbolRow {
                        file: file.to_owned(),
                        symbol: span.qualified.clone(),
                        kind: format!("{:?}", span.kind()).to_ascii_lowercase(),
                        line: span.start_line(),
                        internal: is_restricted_internal(span),
                        importer_count: count,
                        precision,
                    });
                }
            }
            rows.sort_by(|a, b| {
                Reverse(a.importer_count)
                    .cmp(&Reverse(b.importer_count))
                    .then_with(|| (&a.file, &a.symbol).cmp(&(&b.file, &b.symbol)))
            });
            Some(PagedSection::paginate(
                rows,
                section_offset("symbols"),
                opts.limit,
                "symbols",
                "ael scan",
                &extra,
            ))
        } else {
            None
        };

        // Opt-in `--tests` (no test dump by default!).
        let tests = if opts.tests || selected_section.as_deref() == Some("tests") {
            let links = test_to_prod_import_links(index);
            let mut rows = Vec::new();
            for test_file in index.verification_files() {
                let test_spans: Vec<&SymbolSpan> = index
                    .file_verification_spans(test_file)
                    .iter()
                    .filter(|s| s.is_test())
                    .collect();
                if test_spans.is_empty() {
                    continue;
                }
                let linked_prods: Vec<String> = links
                    .get(test_file)
                    .into_iter()
                    .flatten()
                    .filter(|p| scoped_set.contains(p.as_str()))
                    .cloned()
                    .collect();
                if path_prefix.is_some()
                    && !matches_prefix(test_file, path_prefix.as_deref())
                    && linked_prods.is_empty()
                {
                    continue;
                }
                let sample_symbols = test_spans
                    .iter()
                    .take(3)
                    .map(|s| s.canonical_name().into_owned())
                    .collect();
                rows.push(ScanTestLinkRow {
                    test_file: test_file.to_owned(),
                    test_symbols: test_spans.len(),
                    sample_symbols,
                    imports_prod: linked_prods,
                });
            }
            rows.sort_by(|a, b| {
                Reverse(a.imports_prod.len())
                    .cmp(&Reverse(b.imports_prod.len()))
                    .then_with(|| Reverse(a.test_symbols).cmp(&Reverse(b.test_symbols)))
                    .then_with(|| a.test_file.cmp(&b.test_file))
            });
            Some(PagedSection::paginate(
                rows,
                section_offset("tests"),
                opts.limit,
                "tests",
                "ael scan",
                &extra,
            ))
        } else {
            None
        };

        let suggested_ignores: Vec<String> = suggested_set.into_iter().collect();
        let generated = scoped_files
            .iter()
            .filter(|file| index.is_generated(file))
            .count();
        let ignore_summary = with_generated_note(
            build_ignore_summary(configured_ignores, &suggested_ignores),
            generated,
        );

        Ok(Self {
            group_by: resolved_mode,
            path_prefix,
            selected_section: selected_section.clone(),
            languages: languages_set.into_iter().collect(),
            file_count: scoped_files.len(),
            total_lines,
            public_type_count,
            public_fn_count,
            has_c_files,
            git: git.status.clone(),
            configured_ignores: configured_ignores.to_vec(),
            suggested_ignores,
            ignore_summary,
            manifests: manifests.clone(),
            build_units: PagedSection::paginate(
                manifests.units.clone(),
                section_offset("units"),
                opts.limit,
                "units",
                "ael scan",
                &extra,
            ),
            groups: PagedSection::paginate(
                group_rows,
                section_offset("groups"),
                opts.limit,
                "groups",
                "ael scan",
                &extra,
            ),
            cycles,
            one_way_edges: PagedSection::paginate(
                one_way,
                section_offset("one-way"),
                opts.limit,
                "one-way",
                "ael scan",
                &extra,
            ),
            external_imports: PagedSection::paginate(
                external_rows,
                section_offset("external"),
                opts.limit,
                "external",
                "ael scan",
                &extra,
            ),
            hotspots: PagedSection::paginate(
                hotspots,
                section_offset("hotspots"),
                opts.limit,
                "hotspots",
                "ael scan",
                &extra,
            ),
            cochanges: PagedSection::paginate(
                cochanges,
                section_offset("cochange"),
                opts.limit,
                "cochange",
                "ael scan",
                &extra,
            ),
            symbols,
            tests,
        })
    }
}

#[derive(Serialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
enum ScanJsonlRecord<'a> {
    Unit {
        name: &'a str,
        kind: crate::manifests::BuildUnitKind,
        root: &'a str,
        exports: &'a [String],
    },
    File {
        file: &'a str,
        dir: &'a str,
        unit: Option<&'a str>,
        language: &'a str,
        loc: usize,
        commits: usize,
    },
    Ownership {
        file: &'a str,
        component: &'a str,
    },
    Import {
        from: &'a str,
        to: &'a str,
        line: usize,
        via_reexport: bool,
    },
    ExternalImport {
        file: &'a str,
        target: &'a str,
        line: usize,
    },
    Symbol {
        file: &'a ael_ast::RepoPath,
        symbol: &'a str,
        kind: &'static str,
        line: usize,
        internal: bool,
    },
    TestLink {
        test_file: &'a str,
        prod_file: &'a str,
        kind: &'static str,
    },
    Cochange {
        file_a: &'a str,
        file_b: &'a str,
        shared_commits: usize,
        jaccard: f64,
    },
}

/// Stream normalized relational rows as NDJSON (`--jsonl`) for ad-hoc `jq`/Python/SQLite slicing.
///
/// Emits `record_type` ∈ `unit`, `file`, `import`, `external_import`, `symbol`, `test_link`,
/// `cochange`, `ownership`.
#[must_use]
pub fn render_scan_jsonl(
    index: &SymbolIndex,
    manifests: &ManifestFacts,
    git: &GitBehaviorReport,
    bound: Option<&BoundWorkspace<'_>>,
    opts: &ScanOptions,
) -> String {
    use std::fmt::Write as _;

    let path_prefix = opts
        .path
        .as_deref()
        .map(|p| normalize_repo_path(p).trim_end_matches('/').to_owned())
        .filter(|p| !p.is_empty());
    let line_counts = index.file_line_counts();
    let scoped_files: Vec<&str> = index
        .parsed_files()
        .filter(|f| matches_prefix(f, path_prefix.as_deref()))
        .collect();
    let scoped_set: BTreeSet<&str> = scoped_files.iter().copied().collect();

    let mut out = String::new();
    let mut emit = |record: ScanJsonlRecord<'_>| {
        let line = serde_json::to_string(&record).expect("scan JSONL record is serializable");
        let _ = writeln!(out, "{line}");
    };

    // 1. unit
    for unit in &manifests.units {
        emit(ScanJsonlRecord::Unit {
            name: &unit.name,
            kind: unit.kind,
            root: &unit.root,
            exports: &unit.exports,
        });
    }

    // 2. file + 3. import + 4. external_import + 8. ownership
    for &file in &scoped_files {
        let lang = LanguageId::from_path(Path::new(file))
            .map(LanguageId::display_name)
            .unwrap_or("unknown");
        let loc = line_counts.get(file).copied().unwrap_or(0);
        let commits = git.file_commits.get(file).copied().unwrap_or(0);
        let unit = manifests.unit_for_file(file).map(|u| u.name.as_str());
        emit(ScanJsonlRecord::File {
            file,
            dir: dir_of(file),
            unit,
            language: lang,
            loc,
            commits,
        });

        if let Some(bound) = bound {
            for owner in bound.file_components(file) {
                emit(ScanJsonlRecord::Ownership {
                    file,
                    component: owner.id.as_str(),
                });
            }
        }

        let is_c = LanguageId::from_path(Path::new(file)) == Some(LanguageId::C);
        let mut seen_imports: BTreeSet<(String, usize, bool)> = BTreeSet::new();
        let mut seen_externals: BTreeSet<(String, usize)> = BTreeSet::new();
        for span in index.file_imports(file) {
            let res = index.resolve_import(span);
            let line = span.start_line();
            for target in &res.files {
                let transitive = target.via_reexport.is_some();
                if is_c && transitive {
                    continue;
                }
                let dst = normalize_repo_path(&target.file);
                if dst != file && seen_imports.insert((dst.as_ref().to_owned(), line, transitive)) {
                    emit(ScanJsonlRecord::Import {
                        from: file,
                        to: dst.as_ref(),
                        line,
                        via_reexport: transitive,
                    });
                }
            }
            for ext in &res.external {
                if is_c && ext.via_reexport.is_some() {
                    continue;
                }
                let spec = ext.import.specifier();
                if seen_externals.insert((spec.to_owned(), line)) {
                    emit(ScanJsonlRecord::ExternalImport {
                        file,
                        target: spec,
                        line,
                    });
                }
            }
        }
    }

    // 5. symbol
    for span in index.spans() {
        if !is_listed(index, &scoped_set, span) {
            continue;
        }
        let is_pub = span.is_public_declaration();
        let is_int = opts.internal && is_restricted_internal(span);
        if is_pub || is_int {
            emit(ScanJsonlRecord::Symbol {
                file: &span.file,
                symbol: &span.qualified,
                kind: span.kind().as_str(),
                line: span.start_line(),
                internal: is_restricted_internal(span),
            });
        }
    }

    // 6. test_link
    let links = test_to_prod_import_links(index);
    for (test_file, prods) in &links {
        for prod in prods {
            if scoped_set.contains(prod.as_str()) {
                emit(ScanJsonlRecord::TestLink {
                    test_file,
                    prod_file: prod,
                    kind: "import",
                });
            }
        }
    }

    // 7. cochange
    if git.status.has_usable_history() {
        for pair in &git.cochanges {
            if scoped_set.contains(pair.file_a.as_str())
                && scoped_set.contains(pair.file_b.as_str())
            {
                emit(ScanJsonlRecord::Cochange {
                    file_a: &pair.file_a,
                    file_b: &pair.file_b,
                    shared_commits: pair.shared_commits,
                    jaccard: pair.jaccard,
                });
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::build_ignore_summary;

    #[test]
    fn build_ignore_summary_truncates_long_configured_ignore_lists() {
        let configured: Vec<String> = (1..=12).map(|i| format!("src/ignored_{i:02}.c")).collect();
        let summary = build_ignore_summary(&configured, &[]).expect("summary");
        assert!(summary.contains("`src/ignored_01.c`"), "{summary}");
        assert!(summary.contains("`src/ignored_08.c`"), "{summary}");
        assert!(summary.contains("(+4 more)"), "{summary}");
        assert!(!summary.contains("src/ignored_09.c"), "{summary}");
        assert!(!summary.contains("src/ignored_12.c"), "{summary}");
    }
}
