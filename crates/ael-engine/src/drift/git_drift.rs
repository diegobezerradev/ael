//! Git-backed code drift and base-protected lock analysis across two revisions or against
//! the working tree.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ael_ast::{IgnoreFilter, SymbolIndex, SymbolKind, SymbolSpan, symbols_touching_lines};
use ael_model::{
    Diagnostic, EdgeRel, EntityKey, ForbiddenOrigin, Graph, Lockfile, Rule, Severity, SourceLoc,
    SymbolRef, VerifierRef,
};
use anyhow::{Context, Result};
use itertools::Itertools as _;
use serde::{Deserialize, Serialize};

use crate::bound::{AnchorResolution, BoundWorkspace};
use crate::drift::lock::{
    LOCK_REL_PATH, blake3_hex, find_locked_symbol, is_relocation, lock_signature_entry,
    lock_symbol_entry,
};
use crate::drift::tiers::effective_ignore_filter;
use crate::drift::workspace::{CodeDriftComparer, ForbiddenImports};
use crate::git::{
    DiffTarget, GitRepo, GitRev, join_repo_prefix, read_tree_blob_bytes, resolve_commit_tree,
    strip_repo_prefix,
};
use crate::spec_fs::SpecDir;

/// Kind of locked item (signature, verifier or label) tracked across revisions.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LockedChangeKind {
    Signature,
    VerifierSymbol,
    VerifierFile,
    Label,
}

impl LockedChangeKind {
    pub(crate) const fn noun(self) -> &'static str {
        match self {
            Self::Signature => "signature of",
            Self::VerifierSymbol => "verifier symbol",
            Self::VerifierFile => "verifier file",
            Self::Label => "label",
        }
    }
}

/// Classification of an advisory locked change (`review required`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LockedChangeStatus {
    /// The item changed and was re-locked in `.ael/ael.lock` to match the live head source.
    Relocked,
    /// A base-locked verifier or label binding was removed or repointed in `.ael/`.
    RemovedOrRepointed,
}

/// Advisory change to a locked signature, verifier or label surfaced in `ael diff`
/// (`review required`, non-blocking).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct LockedChange {
    pub kind: LockedChangeKind,
    pub status: LockedChangeStatus,
    pub entity: EntityKey,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(required)]
    pub file: Option<String>,
    pub detail: String,
}

/// Combined code-drift diagnostics and advisory locked changes returned by revision comparison.
#[derive(Debug, Default)]
pub(crate) struct DiffDriftResult {
    pub findings: Vec<Diagnostic>,
    pub forbidden_imports: ForbiddenImports,
    pub locked_changes: Vec<LockedChange>,
}

type SignatureCounts<'a> = BTreeMap<&'a str, usize>;
type Signatures<'a> = BTreeMap<(SymbolKind, String), SignatureCounts<'a>>;

/// Return spans in `new_spans` whose own signature count increased relative to `old_spans`
/// for a `(SymbolKind, canonical_name)` key that also lost at least one prior signature.
pub(crate) fn changed_signature_spans<'a>(
    old_spans: &[SymbolSpan],
    new_spans: &'a [SymbolSpan],
) -> Vec<(&'a SymbolSpan, (SymbolKind, String))> {
    let old = signatures(old_spans);
    let new = signatures(new_spans);
    let has_unmatched = |a: &SignatureCounts<'_>, b: &SignatureCounts<'_>| {
        a.iter()
            .any(|(signature, count)| *count > b.get(signature).copied().unwrap_or(0))
    };

    let mut out = Vec::new();
    for span in new_spans {
        let Some(sig) = span.signature() else {
            continue;
        };
        let key = (span.kind(), span.canonical_name().into_owned());
        if let Some(before) = old.get(&key)
            && let Some(after) = new.get(&key)
            && has_unmatched(before, after)
            && after.get(sig).copied().unwrap_or(0) > before.get(sig).copied().unwrap_or(0)
        {
            out.push((span, key));
        }
    }
    out
}

fn signatures(spans: &[SymbolSpan]) -> Signatures<'_> {
    let mut signatures = Signatures::new();
    for span in spans {
        if let Some(signature) = span.signature() {
            *signatures
                .entry((span.kind(), span.canonical_name().into_owned()))
                .or_default()
                .entry(signature)
                .or_default() += 1;
        }
    }
    signatures
}

#[derive(Default)]
pub(crate) struct InvariantProvenance {
    /// Changed source file -> triggering concrete symbol canonical names (empty for module-only).
    files: BTreeMap<String, BTreeSet<String>>,
    /// First triggering location in a changed source file, preferring concrete declarations over
    /// file-level module spans.
    loc: Option<(bool, SourceLoc)>,
}

impl InvariantProvenance {
    fn record(&mut self, file: &str, symbol: Option<String>, is_decl: bool, loc: SourceLoc) {
        let entry = self.files.entry(file.to_string()).or_default();
        if let Some(sym) = symbol {
            entry.insert(sym);
        }
        match &self.loc {
            None => self.loc = Some((is_decl, loc)),
            Some((prev_is_decl, _)) if !*prev_is_decl && is_decl => {
                self.loc = Some((true, loc));
            }
            Some(_) => {}
        }
    }

    fn format_triggers(&self) -> String {
        self.files
            .iter()
            .map(|(file, symbols)| {
                if symbols.is_empty() {
                    file.clone()
                } else {
                    format!("{file} ({})", symbols.iter().join(", "))
                }
            })
            .join(", ")
    }
}

fn read_lock_at_rev(git: GitRepo<'_>, rev: &GitRev) -> Option<Lockfile> {
    let repo = git.open_repo().ok()?;
    let prefix = git.repo_prefix(&repo);
    let tree = resolve_commit_tree(&repo, rev.as_str()).ok()?;
    let lock_repo_path = join_repo_prefix(prefix.as_deref(), LOCK_REL_PATH);
    let bytes = read_tree_blob_bytes(&tree, &lock_repo_path).ok()??;
    serde_json::from_slice(&bytes).ok()
}

fn read_lock_at_target(git: GitRepo<'_>, target: &DiffTarget) -> Option<Lockfile> {
    match target {
        DiffTarget::Revision(rev) => read_lock_at_rev(git, rev),
        DiffTarget::Worktree => SpecDir::new(git.root()).read_lock().ok().flatten(),
    }
}

fn resolve_base_to_head_entities(
    before_graph: &Graph,
    after_graph: &Graph,
) -> BTreeMap<EntityKey, EntityKey> {
    let mut map = BTreeMap::new();
    let mut matched_new = BTreeSet::new();
    for key in before_graph.entities.keys() {
        if after_graph.entities.contains_key(key) {
            map.insert(key.clone(), key.clone());
            matched_new.insert(key.clone());
        }
    }
    for (new_key, after_entity) in &after_graph.entities {
        if matched_new.contains(new_key) {
            continue;
        }
        for alias in &after_entity.aliases {
            let candidate_old = EntityKey::from_id(new_key.kind, alias.clone());
            if let std::collections::btree_map::Entry::Vacant(entry) = map.entry(candidate_old) {
                entry.insert(new_key.clone());
                matched_new.insert(new_key.clone());
                break;
            }
        }
    }
    map
}

fn symbol_ref_matches_canonical(sym: &SymbolRef, canonical: &str, locked_file: &str) -> bool {
    if let Some(file) = sym.file.as_deref()
        && file != locked_file
    {
        return false;
    }
    let normalized = sym.name.replace('.', "::");
    canonical == normalized
        || canonical
            .strip_suffix(normalized.as_str())
            .is_some_and(|prefix| prefix.ends_with("::"))
}

fn evaluate_base_locked_items(
    git: GitRepo<'_>,
    head: &DiffTarget,
    before_graph: &Graph,
    after_bound: &BoundWorkspace<'_>,
    base_lock: &Lockfile,
    head_lock: Option<&Lockfile>,
    out: &mut DiffDriftResult,
) -> BTreeSet<(EntityKey, String)> {
    let findings = &mut out.findings;
    let locked_changes = &mut out.locked_changes;
    let after_graph = after_bound.graph();
    let base_to_head = resolve_base_to_head_entities(before_graph, after_graph);
    let mut covered_head_labels: BTreeSet<(EntityKey, String)> = BTreeSet::new();

    for (base_key, base_entry) in &base_lock.entities {
        let head_key = base_to_head.get(base_key).or_else(|| {
            after_graph
                .entities
                .contains_key(base_key)
                .then_some(base_key)
        });
        let display_key = head_key.cloned().unwrap_or_else(|| base_key.clone());
        let head_locked_entry = head_key.and_then(|hk| head_lock.and_then(|l| l.entities.get(hk)));

        let head_check_refs: &[VerifierRef] =
            head_key.map_or(&[], |hk| after_graph.verifier_refs(hk));
        let head_resolved_check_syms: Vec<(&SymbolRef, &SymbolSpan)> = head_check_refs
            .iter()
            .filter_map(|c| match c {
                VerifierRef::Symbol(sym) => match after_bound.resolve_verification_symbol(sym).0 {
                    AnchorResolution::Unique(span) => Some((sym, span)),
                    _ => None,
                },
                _ => None,
            })
            .collect();

        // 1. Base-locked verifier symbols.
        for (base_canonical, base_sym) in &base_entry.verifier_symbols {
            let matched_span = head_resolved_check_syms
                .iter()
                .find(|(_, span)| span.canonical_name().as_ref() == base_canonical.as_str())
                .or_else(|| {
                    let relocated: Vec<_> = head_resolved_check_syms
                        .iter()
                        .filter(|(_, span)| is_relocation(base_canonical, &base_sym.file, span))
                        .collect();
                    match relocated.as_slice() {
                        [single] => Some(*single),
                        _ => None,
                    }
                })
                .map(|(_, span)| *span);

            if let Some(span) = matched_span {
                let (live_canonical, live_locked) = lock_symbol_entry(span);
                if live_locked == *base_sym {
                    // Unchanged or clean restoration to the base lock fingerprint.
                    continue;
                }
                let head_locked_sym = head_locked_entry.and_then(|e| {
                    find_locked_symbol(&e.verifier_symbols, &live_canonical, span)
                        .map(|(_, sym)| sym)
                        .or_else(|| e.verifier_symbols.get(base_canonical))
                });
                let verified_relock =
                    head_locked_sym.is_some_and(|hs| hs != base_sym && *hs == live_locked);
                if verified_relock {
                    locked_changes.push(LockedChange {
                        kind: LockedChangeKind::VerifierSymbol,
                        status: LockedChangeStatus::Relocked,
                        entity: display_key.clone(),
                        target: live_canonical.clone(),
                        file: Some(live_locked.file.clone()),
                        detail: format!(
                            "bound verifier `{live_canonical}` modified and re-locked in `{LOCK_REL_PATH}`"
                        ),
                    });
                } else {
                    findings.push(
                        Diagnostic::with_severity(
                            Severity::Error,
                            Rule::DriftVerifierModified,
                            format!(
                                "verifier `{base_canonical}` for {display_key} modified in `{}` without a matching re-lock in `{LOCK_REL_PATH}`",
                                span.file
                            ),
                        )
                        .with_entity(display_key.clone())
                        .with_loc(Some(SourceLoc {
                            file: PathBuf::from(span.file.as_str()),
                            line: span.start_line() as u64,
                        })),
                    );
                }
                continue;
            }

            let still_bound_in_head = head_check_refs.iter().any(|c| {
                matches!(
                    c,
                    VerifierRef::Symbol(sym)
                        if symbol_ref_matches_canonical(sym, base_canonical, &base_sym.file)
                )
            });
            if still_bound_in_head {
                findings.push(
                    Diagnostic::with_severity(
                        Severity::Error,
                        Rule::DriftVerifierModified,
                        format!(
                            "verifier `{base_canonical}` for {display_key} is missing or unresolved vs base `{LOCK_REL_PATH}` (was in `{}`)",
                            base_sym.file
                        ),
                    )
                    .with_entity(display_key.clone())
                    .with_loc(Some(SourceLoc {
                        file: PathBuf::from(&base_sym.file),
                        line: 1,
                    })),
                );
            } else {
                let reason = if head_key.is_none() {
                    format!(
                        "entity `{base_key}` removed; base verifier `{base_canonical}` no longer bound"
                    )
                } else {
                    format!(
                        "base verifier `{base_canonical}` removed or repointed on `{display_key}`"
                    )
                };
                locked_changes.push(LockedChange {
                    kind: LockedChangeKind::VerifierSymbol,
                    status: LockedChangeStatus::RemovedOrRepointed,
                    entity: display_key.clone(),
                    target: base_canonical.clone(),
                    file: Some(base_sym.file.clone()),
                    detail: reason,
                });
            }
        }

        // 2. Base-locked verifier files.
        for (rel_path, base_file) in &base_entry.verifier_files {
            let still_bound = head_check_refs
                .iter()
                .any(|c| matches!(c, VerifierRef::File(f) if f.path == *rel_path));
            if !still_bound {
                let reason = if head_key.is_none() {
                    format!(
                        "entity `{base_key}` removed; base verifier file `{rel_path}` no longer bound"
                    )
                } else {
                    format!(
                        "base verifier file `{rel_path}` removed or repointed on `{display_key}`"
                    )
                };
                locked_changes.push(LockedChange {
                    kind: LockedChangeKind::VerifierFile,
                    status: LockedChangeStatus::RemovedOrRepointed,
                    entity: display_key.clone(),
                    target: rel_path.clone(),
                    file: Some(rel_path.clone()),
                    detail: reason,
                });
                continue;
            }

            let live_hash = git
                .read_file_at_target(head, rel_path)
                .map(|bytes| blake3_hex(&bytes));
            if live_hash.as_deref() == Some(base_file.content_hash.as_str()) {
                continue;
            }
            let head_locked_file = head_locked_entry.and_then(|e| e.verifier_files.get(rel_path));
            let verified_relock = live_hash.as_deref().is_some_and(|lh| {
                head_locked_file.is_some_and(|hf| hf != base_file && hf.content_hash.as_str() == lh)
            });
            if verified_relock {
                locked_changes.push(LockedChange {
                    kind: LockedChangeKind::VerifierFile,
                    status: LockedChangeStatus::Relocked,
                    entity: display_key.clone(),
                    target: rel_path.clone(),
                    file: Some(rel_path.clone()),
                    detail: format!(
                        "bound verifier file `{rel_path}` modified and re-locked in `{LOCK_REL_PATH}`"
                    ),
                });
            } else {
                findings.push(
                    Diagnostic::with_severity(
                        Severity::Error,
                        Rule::DriftVerifierModified,
                        format!(
                            "verifier file `{rel_path}` for {display_key} modified without a matching re-lock in `{LOCK_REL_PATH}`"
                        ),
                    )
                    .with_entity(display_key.clone())
                    .with_loc(Some(SourceLoc {
                        file: PathBuf::from(rel_path),
                        line: 1,
                    })),
                );
            }
        }

        // 3. Base-locked `@ael-label` sections.
        for (tag, base_label) in &base_entry.labels {
            if base_label.scope_hashes.is_empty() {
                continue;
            }
            let head_has_label = head_key
                .is_some_and(|hk| after_graph.label_refs(hk).iter().any(|lr| lr.tag == *tag));
            if !head_has_label {
                let reason = if head_key.is_none() {
                    format!(
                        "entity `{base_key}` removed; base label `@ael-label {tag}` no longer bound"
                    )
                } else {
                    format!("base label `@ael-label {tag}` removed or repointed on `{display_key}`")
                };
                locked_changes.push(LockedChange {
                    kind: LockedChangeKind::Label,
                    status: LockedChangeStatus::RemovedOrRepointed,
                    entity: display_key.clone(),
                    target: tag.clone(),
                    file: None,
                    detail: reason,
                });
                continue;
            }

            let hk = head_key.expect("head_has_label implies head_key is Some");
            covered_head_labels.insert((hk.clone(), tag.clone()));

            let scoped = after_bound.verifier_scoped_files(hk);
            let all_live = after_bound.index().resolve_label(&scoped, tag);
            let mut live_sorted: Vec<&str> = all_live
                .iter()
                .filter_map(|l| l.scope_hash.as_deref())
                .collect();
            live_sorted.sort_unstable();

            let mut base_sorted: Vec<&str> =
                base_label.scope_hashes.iter().map(String::as_str).collect();
            base_sorted.sort_unstable();

            if live_sorted == base_sorted {
                continue;
            }

            let head_sorted: Option<Vec<&str>> =
                head_locked_entry.and_then(|e| e.labels.get(tag)).map(|hl| {
                    let mut v: Vec<&str> = hl.scope_hashes.iter().map(String::as_str).collect();
                    v.sort_unstable();
                    v
                });
            let verified_relock = !live_sorted.is_empty()
                && head_sorted
                    .as_deref()
                    .is_some_and(|hs| hs != base_sorted.as_slice() && hs == live_sorted.as_slice());

            if verified_relock {
                locked_changes.push(LockedChange {
                    kind: LockedChangeKind::Label,
                    status: LockedChangeStatus::Relocked,
                    entity: display_key.clone(),
                    target: tag.clone(),
                    file: all_live.first().map(|l| l.file.as_str().to_string()),
                    detail: format!(
                        "label `@ael-label {tag}` modified and re-locked in `{LOCK_REL_PATH}`"
                    ),
                });
            } else {
                let loc = all_live
                    .first()
                    .map(|l| SourceLoc {
                        file: PathBuf::from(l.file.as_str()),
                        line: l.line as u64,
                    })
                    .or_else(|| after_graph.entities.get(hk).and_then(|e| e.loc.clone()));
                findings.push(
                    Diagnostic::with_severity(
                        Severity::Error,
                        Rule::DriftLabelModified,
                        format!(
                            "labeled critical section `@ael-label {tag}` for {display_key} modified vs base `{LOCK_REL_PATH}` without a matching re-lock"
                        ),
                    )
                    .with_entity(display_key.clone())
                    .with_loc(loc),
                );
            }
        }
    }

    covered_head_labels
}

impl CodeDriftComparer<'_> {
    /// Inspect changed source and symbol ownership between Git revisions or against the working
    /// tree, building `before` and `after` [`SymbolIndex`] snapshots automatically.
    ///
    /// # Errors
    /// Returns an error if Git cannot read the requested comparison.
    pub fn check_drift(
        repo_root: &Path,
        graph: &Graph,
        custom_ignore: &[String],
        requested_base: &GitRev,
        requested_head: &DiffTarget,
    ) -> Result<Vec<Diagnostic>> {
        let checkout = repo_root
            .canonicalize()
            .context("resolving checkout root")?;
        let repo_root = checkout.as_path();
        let git = GitRepo::new(repo_root);
        let base = GitRev::from_resolved_oid(git.resolve_rev(requested_base)?);
        let head = match requested_head {
            DiffTarget::Revision(rev) => {
                DiffTarget::Revision(GitRev::from_resolved_oid(git.resolve_rev(rev)?))
            }
            DiffTarget::Worktree => DiffTarget::Worktree,
        };
        let ignore = effective_ignore_filter(custom_ignore);
        let before = SymbolIndex::at_revision(repo_root, ignore.patterns(), base.as_str())?;
        let after = match &head {
            DiffTarget::Revision(rev) => {
                SymbolIndex::at_revision(repo_root, ignore.patterns(), rev.as_str())?
            }
            DiffTarget::Worktree => SymbolIndex::build(repo_root, ignore.patterns()),
        };
        let before_bound = git.bind_revision(graph, &before, &base)?;
        let after_bound = git.bind_diff_target(graph, &after, &head)?;
        let mut result =
            CodeDriftComparer::for_revisions(repo_root, &base, &before_bound, &after_bound)
                .diff_revisions_detailed(graph, &ignore, &head)?;
        after_bound.dedup_signature_diagnostics(&mut result.findings);
        result.forbidden_imports.dedup(graph, &mut result.findings);
        Ok(result.findings)
    }

    /// Compare two pre-bound revisions (`self.before_bound` at `self.base` vs `self.after` at
    /// `head`) and return all code-drift diagnostics plus base-protected locked changes.
    pub(crate) fn diff_revisions_detailed(
        &self,
        before_graph: &Graph,
        ignore: &IgnoreFilter,
        head: &DiffTarget,
    ) -> Result<DiffDriftResult> {
        let git = GitRepo::new(self.repo_root);
        let mut result = DiffDriftResult::default();

        // Always evaluate base-locked items (`verifier_symbols`, `verifier_files`, `labels`) even
        // when no production source files changed (e.g., PRs editing only locked test files or
        // removing/repointing verifier bindings in `.ael/`).
        let base_lock = read_lock_at_rev(git, self.base);
        let head_lock = read_lock_at_target(git, head);
        let covered_head_labels = if let Some(base_lock) = base_lock.as_ref() {
            evaluate_base_locked_items(
                git,
                head,
                before_graph,
                self.after,
                base_lock,
                head_lock.as_ref(),
                &mut result,
            )
        } else {
            BTreeSet::new()
        };
        let findings = &mut result.findings;

        let raw_changed = git
            .changed_files(self.base, head)
            .context("listing changed files")?;
        let manifest_changed = |name| {
            raw_changed
                .iter()
                .any(|file| Path::new(file).file_name().is_some_and(|file| file == name))
        };
        let before = self.before_index();
        let ts_changed = manifest_changed("package.json")
            || !before.has_same_ts_package_types(self.after.index());
        let go_changed = manifest_changed("go.mod")
            || manifest_changed("go.work")
            || !before.has_same_go_modules(self.after.index());
        let python_changed = manifest_changed("pyproject.toml")
            || !before.has_same_python_projects(self.after.index());
        let zig_changed = manifest_changed("build.zig.zon")
            || manifest_changed("build.zig")
            || !before.has_same_zig_manifests(self.after.index());
        let mut path_set: BTreeSet<String> = raw_changed
            .into_iter()
            .filter(|file| ignore.is_source_in_scope(file))
            .collect();
        let mut untracked_worktree_files: BTreeSet<String> = BTreeSet::new();
        if matches!(head, DiffTarget::Worktree) {
            for file in self.after.index().parsed_files() {
                if !before.contains_file(file)
                    && ignore.is_source_in_scope(file)
                    && !path_set.contains(file)
                {
                    path_set.insert(file.to_owned());
                    untracked_worktree_files.insert(file.to_owned());
                }
            }
        }
        let paths: Vec<String> = path_set.into_iter().collect();
        if paths.is_empty() && !ts_changed && !go_changed && !python_changed && !zig_changed {
            return Ok(result);
        }

        let tracked_paths: Vec<String> = paths
            .iter()
            .filter(|file| !untracked_worktree_files.contains(file.as_str()))
            .cloned()
            .collect();
        let changed_lines_by_file = git
            .changed_lines_for_files(self.base, head, &tracked_paths)
            .context("reading changed line ranges")?;

        let graph = self.after.graph();
        let owned_before_bound;
        let before_bound = match self.mode {
            crate::drift::workspace::DriftMode::Revisions { before } => before,
            crate::drift::workspace::DriftMode::Workspace { before, .. } => {
                owned_before_bound = BoundWorkspace::new(self.repo_root, graph, before);
                &owned_before_bound
            }
        };
        let forbidden_map = graph.forbidden_component_origins();
        let mut touched: BTreeMap<&EntityKey, InvariantProvenance> = BTreeMap::new();
        let changed_set: BTreeSet<&str> = paths.iter().map(String::as_str).collect();

        for file in &paths {
            let file = file.as_str();
            let new_spans = self.after.index().file(file);
            let owners = self.after.file_components(file);
            if owners.is_empty() && before_bound.file_components(file).is_empty() {
                let is_barrel = self.after.index().contains_file(file)
                    && !new_spans.iter().any(|span| span.as_decl().is_some());
                let msg = if is_barrel {
                    format!(
                        "changed source file `{file}` has no component ownership glob (pure re-export/barrel file with no concrete declarations; exclude via `[ael] ignore` in `.ael/kcl.mod` if intentional)"
                    )
                } else {
                    format!("changed source file `{file}` has no component ownership glob")
                };
                findings.push(Diagnostic::new(Rule::BindUnownedFile, msg).with_loc(Some(
                    SourceLoc {
                        file: PathBuf::from(file),
                        line: 1,
                    },
                )));
            }

            let (old_lines, new_lines) = if untracked_worktree_files.contains(file) {
                let max_line = new_spans
                    .iter()
                    .map(|span| span.span.end_line())
                    .max()
                    .unwrap_or(0);
                (BTreeSet::new(), (1..=max_line).collect())
            } else {
                changed_lines_by_file.get(file).cloned().unwrap_or_default()
            };
            before_bound.touched_invariants_for_lines(file, &old_lines, &mut touched);
            self.after
                .touched_invariants_for_lines(file, &new_lines, &mut touched);

            if !new_spans.is_empty() {
                self.diff_signatures(
                    file,
                    head_lock.as_ref(),
                    &mut result.locked_changes,
                    findings,
                );
                self.after.check_import_boundaries(
                    file,
                    &forbidden_map,
                    &owners,
                    &new_lines,
                    &mut result.forbidden_imports,
                    findings,
                );
            }
        }

        if ts_changed || go_changed || python_changed || zig_changed {
            for file in self.after.index().parsed_files() {
                let routing_changed = match ael_ast::LanguageId::from_path(Path::new(file)) {
                    Some(ael_ast::LanguageId::TypeScript) => ts_changed,
                    Some(ael_ast::LanguageId::Go) => go_changed,
                    Some(ael_ast::LanguageId::Python) => python_changed,
                    Some(ael_ast::LanguageId::Zig) => zig_changed,
                    _ => false,
                };
                if changed_set.contains(file)
                    || !ignore.is_source_in_scope(file)
                    || !routing_changed
                {
                    continue;
                }
                let owners = self.after.file_components(file);
                if owners.is_empty() {
                    continue;
                }
                let before_owners = before_bound.file_components(file);
                let before_hits: BTreeSet<_> = before_bound
                    .file_forbidden_imports(
                        file,
                        before_bound
                            .index()
                            .file(file)
                            .iter()
                            .filter(|span| span.is_import()),
                        &before_owners,
                        &forbidden_map,
                        None,
                    )
                    .into_iter()
                    .map(|(diag, _)| (diag.entity, diag.loc, diag.message))
                    .collect();
                for (diagnostic, boundary) in self.after.file_forbidden_imports(
                    file,
                    self.after
                        .index()
                        .file(file)
                        .iter()
                        .filter(|span| span.is_import()),
                    &owners,
                    &forbidden_map,
                    None,
                ) {
                    let key = (
                        diagnostic.entity.clone(),
                        diagnostic.loc.clone(),
                        diagnostic.message.clone(),
                    );
                    if !before_hits.contains(&key) {
                        result.forbidden_imports.insert(&diagnostic, boundary);
                        findings.push(diagnostic);
                    }
                }
            }
        }

        for (key, provenance) in touched {
            let Some(invariant) = graph.entities.get(key) else {
                continue;
            };
            let verifiers = graph.verifiers_for(&invariant.key);
            let hint = if verifiers.is_empty() {
                "no `impl.Bind` verifier linked".to_string()
            } else {
                let formatted: Vec<_> = verifiers
                    .iter()
                    .map(|c| format!("{}:{}", c.kind, c.target))
                    .collect();
                format!("verified by: {}", formatted.join(", "))
            };
            let triggers = provenance.format_triggers();
            let message = if triggers.is_empty() {
                format!("code anchored to {key} changed ({hint})")
            } else {
                format!("code anchored to {key} changed in {triggers} ({hint})")
            };
            let loc = provenance
                .loc
                .map(|(_, loc)| loc)
                .or_else(|| invariant.loc.clone());
            findings.push(
                Diagnostic::new(Rule::DriftInvariantChanged, message)
                    .with_entity(invariant.key.clone())
                    .with_loc(loc),
            );
        }

        self.check_label_drift(&changed_set, true, Some(&covered_head_labels), findings);
        Ok(result)
    }

    /// Report each anchored signature in `file` that changed vs the base: re-locked in the head
    /// `.ael/ael.lock` is review-required, anything else is a blocking finding.
    fn diff_signatures(
        &self,
        file: &str,
        head_lock: Option<&Lockfile>,
        deltas: &mut Vec<LockedChange>,
        findings: &mut Vec<Diagnostic>,
    ) {
        for (span, canonical, owner) in self.changed_signature_owners(file) {
            let (_, live) = lock_signature_entry(span);
            let relocked = head_lock
                .and_then(|lock| lock.entities.get(owner))
                .and_then(|entry| find_locked_symbol(&entry.signatures, &canonical, span))
                .is_some_and(|(_, locked)| *locked == live);
            if relocked {
                deltas.push(LockedChange {
                    kind: LockedChangeKind::Signature,
                    status: LockedChangeStatus::Relocked,
                    entity: owner.clone(),
                    target: canonical.clone(),
                    file: Some(file.to_string()),
                    detail: format!(
                        "signature of `{canonical}` changed and is re-locked in `{LOCK_REL_PATH}`"
                    ),
                });
            } else {
                findings.push(self.signature_changed_vs_base(file, span, &canonical, owner));
            }
        }
    }
}

impl GitRepo<'_> {
    pub(crate) fn bind_revision<'a>(
        &self,
        graph: &'a Graph,
        index: &'a SymbolIndex,
        rev: &GitRev,
    ) -> Result<BoundWorkspace<'a>> {
        let repo = self.open_repo()?;
        let prefix = self.repo_prefix(&repo);
        let tree = resolve_commit_tree(&repo, rev.as_str())?;
        let files = tree
            .traverse()
            .breadthfirst
            .files()?
            .into_iter()
            .filter(|entry| entry.mode.is_blob_or_symlink())
            .filter_map(|entry| {
                let path = std::str::from_utf8(entry.filepath.as_slice()).ok()?;
                strip_repo_prefix(path, prefix.as_deref()).map(str::to_owned)
            })
            .collect();
        Ok(BoundWorkspace::for_revision_snapshot(graph, index, files))
    }

    pub(crate) fn bind_diff_target<'a>(
        &'a self,
        graph: &'a Graph,
        index: &'a SymbolIndex,
        target: &DiffTarget,
    ) -> Result<BoundWorkspace<'a>> {
        match target {
            DiffTarget::Revision(rev) => self.bind_revision(graph, index, rev),
            DiffTarget::Worktree => Ok(BoundWorkspace::new(self.root(), graph, index)),
        }
    }
}

impl<'a> BoundWorkspace<'a> {
    pub(crate) fn touched_invariants_for_lines(
        &self,
        file: &str,
        lines: &BTreeSet<usize>,
        out: &mut BTreeMap<&'a EntityKey, InvariantProvenance>,
    ) {
        let graph = self.graph();
        let spans = self.index().file(file);
        for span in symbols_touching_lines(spans, lines) {
            let is_decl = span.as_decl().is_some();
            let symbol = is_decl.then(|| span.canonical_name().into_owned());
            let line = if is_decl {
                span.start_line()
            } else {
                lines.iter().next().copied().unwrap_or(span.start_line())
            };
            let loc = SourceLoc {
                file: PathBuf::from(file),
                line: line as u64,
            };
            for owner in self.owners(span) {
                let component_without_owns = self
                    .component(owner)
                    .filter(|key| *key != owner && graph.owned_globs(key).is_empty());
                let entities = std::iter::once(owner).chain(component_without_owns);
                for dst in entities
                    .flat_map(|key| graph.outgoing(key))
                    .filter(|edge| matches!(edge.rel, EdgeRel::Preserves | EdgeRel::Sanitizes))
                    .map(|edge| &edge.dst)
                {
                    out.entry(dst)
                        .or_default()
                        .record(file, symbol.clone(), is_decl, loc.clone());
                }
            }
        }
    }

    pub(crate) fn check_import_boundaries(
        &self,
        file: &str,
        forbidden_map: &BTreeMap<EntityKey, BTreeMap<EntityKey, ForbiddenOrigin>>,
        owners: &BTreeSet<&EntityKey>,
        lines: &BTreeSet<usize>,
        imports: &mut ForbiddenImports,
        findings: &mut Vec<Diagnostic>,
    ) {
        let spans = self.index().file(file);
        for (diagnostic, boundary) in self.file_forbidden_imports(
            file,
            spans.iter().filter(|span| span.is_import()),
            owners,
            forbidden_map,
            None,
        ) {
            imports.insert(&diagnostic, boundary);
            findings.push(diagnostic);
        }

        let graph = self.graph();
        for &source in owners {
            let forbids = forbidden_map.get(source);
            let uses: BTreeSet<_> = graph
                .outgoing(source)
                .iter()
                .filter(|edge| edge.rel == EdgeRel::Uses)
                .map(|edge| &edge.dst)
                .collect();
            if uses.is_empty() {
                continue;
            }
            let mut reported = BTreeSet::new();
            for span in spans
                .iter()
                .filter(|span| span.is_import() && span.span.intersects(lines))
            {
                for (target, precedence) in self.import_components(span) {
                    if target == source
                        || forbids.is_some_and(|map| map.contains_key(target))
                        || !precedence.is_primary()
                        || uses.contains(target)
                    {
                        continue;
                    }
                    if reported.insert(target) {
                        findings.push(
                            Diagnostic::with_severity(
                                Severity::Warning,
                                Rule::ArchUndeclaredCall,
                                format!(
                                    "`{file}` ({source}) imports `{}` ({target}), which is missing from `{source}.uses`",
                                    span.imported_module()
                                ),
                            )
                            .with_entity(source.clone())
                            .with_loc(Some(SourceLoc {
                                file: PathBuf::from(file),
                                line: span.start_line() as u64,
                            })),
                        );
                    }
                }
            }
        }
    }
}
