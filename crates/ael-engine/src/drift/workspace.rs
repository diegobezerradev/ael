//! Live workspace code-to-spec verification and unified two-snapshot [`CodeDriftComparer`].

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ael_ast::{IgnoreFilter, ImportRef, SymbolIndex, SymbolSpan, language_for_path, parse_tree};
use ael_model::{
    Diagnostic, EdgeRel, EntityKey, EntityKind, ForbiddenOrigin, GoverningDecision, Graph,
    Lockfile, Rule, Severity, SourceLoc,
};
use anyhow::Result;

use crate::bound::{BoundWorkspace, CleanSources, ImportComponentHit, ImportPrecedence};
use crate::drift::anchors::{diff_label_scope_hashes, governing_decision};
use crate::drift::git_drift::changed_signature_spans;
use crate::drift::lock::{LOCK_REL_PATH, LockedCoverage, find_locked_symbol};
use crate::git::{DiffTarget, GitRepo, GitRev};

/// Comparison base for live signature and `@ael-label` critical-section drift checks.
#[derive(Debug, Clone, Copy)]
pub struct DriftBase<'a> {
    pub rev: &'a GitRev,
    pub display_rev: &'a GitRev,
    pub cached_index: Option<&'a SymbolIndex>,
}

impl<'a> DriftBase<'a> {
    /// Construct a comparison base against `rev`.
    #[must_use]
    pub const fn new(rev: &'a GitRev) -> Self {
        Self {
            rev,
            display_rev: rev,
            cached_index: None,
        }
    }
}

/// Detailed code-verification output including the forbidden-import boundaries behind
/// `arch/forbidden-dep` diagnostics.
#[derive(Debug, Default)]
pub(crate) struct CodeVerifyOutcome {
    pub diagnostics: Vec<Diagnostic>,
    pub forbidden_imports: ForbiddenImports,
}

/// Mode distinguishing live-workspace drift checks against a base `SymbolIndex` + `LockedCoverage`
/// from two-revision `ael diff` checks that already hold a bound `before` workspace.
pub(crate) enum DriftMode<'a> {
    Workspace {
        before: &'a SymbolIndex,
        locked_coverage: &'a LockedCoverage,
    },
    Revisions {
        before: &'a BoundWorkspace<'a>,
    },
}

/// Two-snapshot drift comparator unifying live workspace drift checks against `base` and
/// revision-to-revision `ael diff` code drift checks.
pub struct CodeDriftComparer<'a> {
    pub(crate) repo_root: &'a Path,
    pub(crate) base: &'a GitRev,
    pub(crate) mode: DriftMode<'a>,
    pub(crate) after: &'a BoundWorkspace<'a>,
}

impl<'a> CodeDriftComparer<'a> {
    /// Construct a comparator for live workspace drift checks against `base`.
    pub(crate) const fn for_workspace(
        repo_root: &'a Path,
        base: &'a GitRev,
        before: &'a SymbolIndex,
        after: &'a BoundWorkspace<'a>,
        locked_coverage: &'a LockedCoverage,
    ) -> Self {
        Self {
            repo_root,
            base,
            mode: DriftMode::Workspace {
                before,
                locked_coverage,
            },
            after,
        }
    }

    /// Construct a comparator for two-revision `diff` analysis with pre-built `before` and
    /// `after` bound workspaces.
    pub(crate) const fn for_revisions(
        repo_root: &'a Path,
        base: &'a GitRev,
        before_bound: &'a BoundWorkspace<'a>,
        after_bound: &'a BoundWorkspace<'a>,
    ) -> Self {
        Self {
            repo_root,
            base,
            mode: DriftMode::Revisions {
                before: before_bound,
            },
            after: after_bound,
        }
    }

    pub(crate) const fn before_index(&self) -> &'a SymbolIndex {
        match self.mode {
            DriftMode::Workspace { before, .. } => before,
            DriftMode::Revisions { before } => before.index(),
        }
    }

    const fn locked_coverage(&self) -> Option<&'a LockedCoverage> {
        match self.mode {
            DriftMode::Workspace {
                locked_coverage, ..
            } => Some(locked_coverage),
            DriftMode::Revisions { .. } => None,
        }
    }

    /// Run live workspace signature and `@ael-label` drift checks for `changed_files` relative
    /// to `self.base`.
    pub(crate) fn check_base_drift(
        &self,
        changed_files: &[String],
        lock: Option<&Lockfile>,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        for file in changed_files {
            self.check_signature_drift_vs_base(file, lock, diagnostics);
        }

        let changed_set: BTreeSet<&str> = changed_files.iter().map(String::as_str).collect();
        self.check_label_drift(&changed_set, false, None, diagnostics);
    }

    fn has_potential_base_drift(&self, ignore: &IgnoreFilter, lock: Option<&Lockfile>) -> bool {
        let has_labels = self.after.graph().impl_bindings.values().any(|binding| {
            binding.code_label_refs().next().is_some()
                || binding
                    .verified_by
                    .iter()
                    .any(|check| matches!(check, ael_model::VerifierRef::Label(_)))
        });
        let mut files: BTreeSet<_> = self.after.concrete_files().collect();
        if has_labels {
            files.extend(
                self.before_index()
                    .labels()
                    .iter()
                    .chain(self.after.index().labels())
                    .map(|label| label.file.as_str()),
            );
        }
        let files: Vec<_> = files
            .into_iter()
            .filter(|file| ignore.is_source_in_scope(file))
            .map(str::to_owned)
            .collect();
        if files.is_empty() {
            return false;
        }
        let mut potential = Vec::new();
        self.check_base_drift(&files, lock, &mut potential);
        !potential.is_empty()
    }

    /// Anchored symbols in `file` whose signature changed vs `self.base`, one entry per
    /// concrete owner: `(span, canonical_name, owner)`.
    pub(super) fn changed_signature_owners(
        &self,
        file: &str,
    ) -> Vec<(&'a SymbolSpan, String, &'a EntityKey)> {
        let mut reported = BTreeSet::new();
        let mut out = Vec::new();
        for (span, key) in changed_signature_spans(
            self.before_index().file(file),
            self.after.index().file(file),
        ) {
            if !self.after.has_concrete_owner(span) || !reported.insert(key.clone()) {
                continue;
            }
            for owner in self.after.concrete_owners(span) {
                out.push((span, key.1.clone(), owner));
            }
        }
        out
    }

    pub(super) fn signature_changed_vs_base(
        &self,
        file: &str,
        span: &SymbolSpan,
        canonical: &str,
        owner: &EntityKey,
    ) -> Diagnostic {
        Diagnostic::new(
            Rule::DriftSignatureChanged,
            format!(
                "signature of concretely anchored symbol `{canonical}` changed vs {} in `{file}` ({owner})",
                self.base
            ),
        )
        .with_entity(owner.clone())
        .with_loc(Some(SourceLoc {
            file: PathBuf::from(file),
            line: span.start_line() as u64,
        }))
    }

    fn check_signature_drift_vs_base(
        &self,
        file: &str,
        lock: Option<&Lockfile>,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        for (span, canonical, owner) in self.changed_signature_owners(file) {
            // Lock verification already reports owners whose signature is in the lock.
            if lock
                .and_then(|lock| lock.entities.get(owner))
                .and_then(|entry| find_locked_symbol(&entry.signatures, &canonical, span))
                .is_some()
            {
                continue;
            }
            diagnostics.push(self.signature_changed_vs_base(file, span, &canonical, owner));
        }
    }

    /// Detect modifications or deletions of AST scopes marked by bound `@ael-label <tag>` anchors
    /// between `self.before` (`self.base`) and `self.after`.
    pub(crate) fn check_label_drift(
        &self,
        changed_files: &BTreeSet<&str>,
        report_complete_deletion: bool,
        skip_labels: Option<&BTreeSet<(EntityKey, String)>>,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        let graph = self.after.graph();
        let mut lazy_before_bound: Option<BoundWorkspace<'_>> = None;
        let mut reported = BTreeSet::new();

        for entity in graph.entities.values() {
            let labels = graph.label_refs(&entity.key);
            if labels.is_empty() {
                continue;
            }
            let after_scoped = self.after.verifier_scoped_files(&entity.key);
            let before_scoped = match self.mode {
                DriftMode::Revisions { before } => before.verifier_scoped_files(&entity.key),
                DriftMode::Workspace { before, .. } => lazy_before_bound
                    .get_or_insert_with(|| BoundWorkspace::new(self.repo_root, graph, before))
                    .verifier_scoped_files(&entity.key),
            };

            for label in labels {
                let query = label.as_str();
                if self.locked_coverage().is_some_and(|covered| {
                    covered
                        .labels
                        .contains(&(entity.key.clone(), query.to_string()))
                }) {
                    continue;
                }
                if skip_labels.is_some_and(|skipped| {
                    skipped.contains(&(entity.key.clone(), query.to_string()))
                }) {
                    continue;
                }
                let after_labels = self.after.index().resolve_label(&after_scoped, query);
                let before_labels = self.before_index().resolve_label(&before_scoped, query);
                if before_labels.is_empty() {
                    continue;
                }
                let any_changed = after_labels
                    .iter()
                    .chain(before_labels.iter())
                    .any(|l| changed_files.contains(l.file.as_str()));
                if !any_changed {
                    continue;
                }
                if after_labels.is_empty() {
                    if report_complete_deletion {
                        let deleted = before_labels[0];
                        if reported.insert((
                            entity.key.clone(),
                            deleted.file.as_str().to_string(),
                            deleted.tag.clone(),
                            deleted.line,
                        )) {
                            diagnostics.push(
                                Diagnostic::new(
                                    Rule::DriftLabelModified,
                                    format!(
                                        "labeled critical section `@ael-label {}` for {} removed vs {} (was in `{}`)",
                                        deleted.tag, entity.key, self.base, deleted.file
                                    ),
                                )
                                .with_entity(entity.key.clone())
                                .with_loc(Some(SourceLoc {
                                    file: PathBuf::from(deleted.file.as_str()),
                                    line: deleted.line as u64,
                                })),
                            );
                        }
                    }
                    continue;
                }
                let before_hashes: Vec<&str> = before_labels
                    .iter()
                    .filter_map(|l| l.scope_hash.as_deref())
                    .collect();
                if before_hashes.is_empty() {
                    continue;
                }
                let live_hashed: Vec<_> = after_labels
                    .iter()
                    .copied()
                    .filter(|l| l.scope_hash.is_some())
                    .collect();
                let diff = diff_label_scope_hashes(before_hashes, &live_hashed);
                for live_label in &diff.modified {
                    if reported.insert((
                        entity.key.clone(),
                        live_label.file.as_str().to_string(),
                        live_label.tag.clone(),
                        live_label.line,
                    )) {
                        diagnostics.push(
                            Diagnostic::new(
                                Rule::DriftLabelModified,
                                format!(
                                    "labeled critical section `@ael-label {}` for {} modified vs {} in `{}`",
                                    live_label.tag, entity.key, self.base, live_label.file
                                ),
                            )
                            .with_entity(entity.key.clone())
                            .with_loc(Some(SourceLoc {
                                file: PathBuf::from(live_label.file.as_str()),
                                line: live_label.line as u64,
                            })),
                        );
                    }
                }
                if diff.modified.is_empty() && diff.has_missing_occurrences {
                    let loc_label = live_hashed.first().copied().unwrap_or(after_labels[0]);
                    if reported.insert((
                        entity.key.clone(),
                        loc_label.file.as_str().to_string(),
                        loc_label.tag.clone(),
                        loc_label.line,
                    )) {
                        diagnostics.push(
                            Diagnostic::new(
                                Rule::DriftLabelModified,
                                format!(
                                    "labeled critical section `@ael-label {}` for {} has fewer occurrences than {}",
                                    loc_label.tag, entity.key, self.base
                                ),
                            )
                            .with_entity(entity.key.clone())
                            .with_loc(Some(SourceLoc {
                                file: PathBuf::from(loc_label.file.as_str()),
                                line: loc_label.line as u64,
                            })),
                        );
                    }
                }
            }
        }
    }
}

pub(super) fn primary_symbol_owner<'a>(owners: &BTreeSet<&'a EntityKey>) -> &'a EntityKey {
    owners
        .iter()
        .copied()
        .find(|key| key.kind != EntityKind::Component)
        .unwrap_or_else(|| {
            *owners
                .first()
                .expect("concretely anchored symbol has an owner")
        })
}

pub(super) fn append_other_bindings(diagnostic: &mut Diagnostic, owners: BTreeSet<&EntityKey>) {
    let extra: Vec<_> = owners
        .into_iter()
        .filter(|key| Some(*key) != diagnostic.entity.as_ref())
        .map(ToString::to_string)
        .collect();
    if !extra.is_empty() {
        diagnostic
            .message
            .push_str(&format!(" (also bound to {})", extra.join(", ")));
    }
}

struct NamedImport<'a> {
    span: &'a SymbolSpan,
    symbol: String,
    specifier: String,
}

/// What the forbidden-import precedent search reads about each file and import, kept across
/// diagnostics so that many forbidden imports do not each reread the whole repository. A cache
/// holds for one workspace and one set of violating files.
#[derive(Default)]
pub(crate) struct PrecedentCache<'a> {
    forbidden: Option<ForbiddenMap>,
    /// The named imports of each file that imports nothing forbidden.
    named: Option<BTreeMap<&'a str, Vec<NamedImport<'a>>>>,
    /// Each lowercased imported symbol's positions in `named`, in path order.
    by_symbol: BTreeMap<String, Vec<(&'a str, usize)>>,
    owners: BTreeMap<&'a str, BTreeSet<&'a EntityKey>>,
    components: BTreeMap<*const SymbolSpan, BTreeMap<&'a EntityKey, ImportPrecedence>>,
}

type ForbiddenMap = BTreeMap<EntityKey, BTreeMap<EntityKey, ForbiddenOrigin>>;

/// Boundary metadata survives waiver evaluation without changing the diagnostic wire format.
#[derive(Debug, Default)]
pub(crate) struct ForbiddenImports(BTreeMap<SourceLoc, Vec<(Diagnostic, ForbiddenBoundary)>>);

impl ForbiddenImports {
    pub(super) fn insert(&mut self, diagnostic: &Diagnostic, boundary: ForbiddenBoundary) {
        let loc = diagnostic
            .loc
            .clone()
            .expect("forbidden import has a location");
        self.0
            .entry(loc)
            .or_default()
            .push((diagnostic.clone(), boundary));
    }

    pub(crate) fn boundary(&self, diagnostic: &Diagnostic) -> Option<&ForbiddenBoundary> {
        if diagnostic.rule != Rule::ArchForbiddenDep {
            return None;
        }
        self.0
            .get(diagnostic.loc.as_ref()?)?
            .iter()
            .find_map(|(candidate, boundary)| (candidate == diagnostic).then_some(boundary))
    }

    pub(crate) fn files(&self) -> BTreeSet<&Path> {
        self.0.keys().map(|loc| loc.file.as_path()).collect()
    }

    pub(crate) fn dedup(&self, graph: &Graph, diagnostics: &mut Vec<Diagnostic>) {
        let mut selected = BTreeMap::new();
        for diag in diagnostics.extract_if(.., |diag| self.boundary(diag).is_some()) {
            let boundary = self.boundary(&diag).expect("known forbidden import");
            let loc = diag.loc.clone().expect("forbidden import has a location");
            let source = diag.entity.as_ref().expect("forbidden import has an owner");
            let rank = (
                Reverse(graph.component_ancestors(source).len()),
                source.clone(),
            );
            let key = (
                loc,
                &boundary.origin.declared_by,
                boundary.origin.entry.key(),
            );
            match selected.entry(key) {
                Entry::Vacant(entry) => {
                    entry.insert((rank, diag));
                }
                Entry::Occupied(mut entry) if rank < entry.get().0 => {
                    entry.insert((rank, diag));
                }
                Entry::Occupied(_) => {}
            }
        }
        diagnostics.extend(selected.into_values().map(|(_, diag)| diag));
    }
}

#[derive(Debug)]
pub(crate) struct ForbiddenBoundary {
    origin: ForbiddenOrigin,
}

impl ForbiddenBoundary {
    pub(crate) fn governing_decisions(&self, graph: &Graph) -> Vec<GoverningDecision> {
        let per: Vec<_> = self
            .origin
            .entry
            .per
            .iter()
            .map(ael_model::ForbidRule::key)
            .collect();
        let mut keys: BTreeSet<_> = per
            .iter()
            .flat_map(|target| graph.incoming(target))
            .filter(|edge| {
                matches!(edge.rel, EdgeRel::Governs | EdgeRel::MotivatedBy)
                    && edge.src.kind == EntityKind::Decision
            })
            .map(|edge| &edge.src)
            .chain(per.iter().filter(|key| key.kind == EntityKind::Decision))
            .collect();
        if per.is_empty() {
            // A bare forbid has no cited policy. A decision governing its declared target
            // can explain the boundary when the decision is itself motivated by a constraint.
            keys.extend(
                graph
                    .incoming(&self.origin.entry.key())
                    .iter()
                    .filter(|edge| {
                        edge.rel == EdgeRel::Governs && edge.src.kind == EntityKind::Decision
                    })
                    .filter(|edge| {
                        graph.outgoing(&edge.src).iter().any(|motivation| {
                            motivation.rel == EdgeRel::MotivatedBy
                                && motivation.dst.kind == EntityKind::Constraint
                        })
                    })
                    .map(|edge| &edge.src),
            );
        }
        keys.into_iter()
            .filter_map(|key| governing_decision(graph, key))
            .collect()
    }
}

struct ForbiddenHit<'a> {
    first_line: usize,
    imported: Cow<'a, str>,
    target: EntityKey,
    import: ImportComponentHit,
    lines: BTreeSet<usize>,
}

impl<'a> ForbiddenHit<'a> {
    fn record<K: Ord>(
        entry: Entry<'_, K, Self>,
        span: &'a SymbolSpan,
        target: &EntityKey,
        import: ImportComponentHit,
    ) {
        let line = span.start_line();
        match entry {
            Entry::Occupied(mut entry) => {
                let hit = entry.get_mut();
                hit.lines.insert(line);
                if (line, Reverse(import.precedence), target)
                    < (hit.first_line, Reverse(hit.import.precedence), &hit.target)
                {
                    hit.first_line = line;
                    hit.imported = span.imported_module();
                    hit.target = target.clone();
                    hit.import = import;
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(Self {
                    first_line: line,
                    imported: span.imported_module(),
                    target: target.clone(),
                    import,
                    lines: BTreeSet::from([line]),
                });
            }
        }
    }
}

impl BoundWorkspace<'_> {
    /// Verify workspace source anchors, `.ael/ael.lock`, ownership/drift rules, forbidden source
    /// imports, and signature/label drift relative to `base`.
    #[must_use]
    pub fn verify_code(&self, base: &DriftBase<'_>, ignore: &IgnoreFilter) -> Vec<Diagnostic> {
        let mut outcome = self.verify_code_detailed(base, ignore, false, None);
        self.dedup_signature_diagnostics(&mut outcome.diagnostics);
        outcome
            .forbidden_imports
            .dedup(self.graph(), &mut outcome.diagnostics);
        outcome.diagnostics
    }

    /// Like [`Self::verify_code`], returning the forbidden-import boundaries alongside
    /// diagnostics.
    #[must_use]
    pub(crate) fn verify_code_detailed(
        &self,
        base: &DriftBase<'_>,
        ignore: &IgnoreFilter,
        checks_resolve: bool,
        mut clean: Option<&mut CleanSources>,
    ) -> CodeVerifyOutcome {
        let (loaded_lock, lock_load_diag) = match self.spec_dir() {
            Some(spec_dir) => match spec_dir.read_lock() {
                Ok(lock) => (lock, None),
                Err(err) => (
                    None,
                    Some(
                        Diagnostic::new(
                            Rule::BindBrokenAnchor,
                            format!("failed to load `{LOCK_REL_PATH}`: {err:#}"),
                        )
                        .with_loc(Some(SourceLoc {
                            file: PathBuf::from(LOCK_REL_PATH),
                            line: 1,
                        })),
                    ),
                ),
            },
            None => (None, None),
        };

        let lock_has_source = loaded_lock.as_ref().is_some_and(|lock| {
            lock.entities.values().any(|e| {
                !e.signatures.is_empty() || !e.verifier_symbols.is_empty() || !e.labels.is_empty()
            })
        });
        let expect_source = self.index().has_source()
            || base.cached_index.is_some_and(SymbolIndex::has_source)
            || lock_has_source;

        let mut diagnostics = if expect_source && checks_resolve && self.anchors_resolve() {
            Vec::new()
        } else {
            self.verify_anchors_expecting_source(expect_source)
        };
        let lock_missing =
            self.spec_dir().is_some() && loaded_lock.is_none() && lock_load_diag.is_none();
        if let Some(diag) = lock_load_diag {
            diagnostics.push(diag);
        }

        let locked_coverage = if let Some(lock) = &loaded_lock {
            let outcome = self.verify_lock(lock);
            diagnostics.extend(outcome.diagnostics);
            outcome.coverage
        } else {
            if lock_missing {
                diagnostics.extend(self.missing_lock_diagnostic());
            }
            LockedCoverage::default()
        };

        let mut forbidden_imports = ForbiddenImports::default();
        if expect_source {
            let reuse_imports = clean
                .as_ref()
                .and_then(|cache| cache.import_paths.as_ref())
                .is_some_and(|paths| self.import_paths_match(paths));
            if !reuse_imports {
                let prior_count = diagnostics.len();
                let mut paths = BTreeMap::new();
                self.check_unowned_files(&mut diagnostics);
                self.check_forbidden_imports(
                    &mut forbidden_imports,
                    &mut diagnostics,
                    clean.is_some().then_some(&mut paths),
                );
                if let Some(clean) = clean.as_deref_mut() {
                    clean.import_paths = (prior_count == diagnostics.len()).then_some(paths);
                }
            }
            if self.repo_root().is_some()
                && let Err(err) = self.check_base_code_drift(
                    base,
                    ignore,
                    loaded_lock.as_ref(),
                    &locked_coverage,
                    clean,
                    &mut diagnostics,
                )
            {
                diagnostics.push(Diagnostic::with_severity(
                    Severity::Error,
                    Rule::BindBrokenAnchor,
                    format!(
                        "failed to compare source against Git base `{}`: {err:#}",
                        base.display_rev
                    ),
                ));
            }
        }

        CodeVerifyOutcome {
            diagnostics,
            forbidden_imports,
        }
    }

    /// One `drift/needs-lock` warning when `.ael/ael.lock` is missing but the spec binds
    /// signatures, verifiers, or labels that it would record.
    fn missing_lock_diagnostic(&self) -> Option<Diagnostic> {
        let unlocked = self.verify_lock(&Lockfile::new()).diagnostics.len();
        (unlocked > 0).then(|| {
            Diagnostic::new(
                Rule::DriftNeedsLock,
                format!(
                    "`{LOCK_REL_PATH}` is missing. The spec binds {unlocked} signature(s), verifier(s), or label(s) that are not locked. Run `ael lock`."
                ),
            )
        })
    }

    pub(crate) fn dedup_signature_diagnostics(&self, diagnostics: &mut Vec<Diagnostic>) {
        let mut signatures = BTreeMap::<_, (usize, Vec<Diagnostic>)>::new();
        for (idx, diag) in diagnostics.iter().enumerate() {
            if diag.rule != Rule::DriftSignatureChanged {
                continue;
            }
            let loc = diag
                .loc
                .clone()
                .expect("signature diagnostic has a location");
            let name = self.signature_diagnostic_name(diag);
            signatures
                .entry((loc, name))
                .or_insert_with(|| (idx, Vec::new()))
                .1
                .push(diag.clone());
        }
        if signatures.is_empty() {
            return;
        }
        let mut replacements = BTreeMap::new();
        for (first_idx, group) in signatures.into_values() {
            let owners: BTreeSet<_> = group
                .iter()
                .filter_map(|diag| diag.entity.as_ref())
                .collect();
            let primary = primary_symbol_owner(&owners);
            let mut diagnostic = group
                .iter()
                .find(|diag| diag.entity.as_ref() == Some(primary))
                .expect("signature group contains the primary owner")
                .clone();
            append_other_bindings(&mut diagnostic, owners);
            replacements.insert(first_idx, diagnostic);
        }
        let mut out = Vec::with_capacity(diagnostics.len());
        for (idx, diag) in diagnostics.drain(..).enumerate() {
            if diag.rule != Rule::DriftSignatureChanged {
                out.push(diag);
            } else if let Some(merged) = replacements.remove(&idx) {
                out.push(merged);
            }
        }
        *diagnostics = out;
    }

    fn signature_diagnostic_name(&self, diag: &Diagnostic) -> String {
        if let Some((name, _)) = diag
            .message
            .strip_prefix("signature of concretely anchored symbol `")
            .and_then(|message| message.split_once("` changed vs "))
        {
            return name.to_owned();
        }

        let entity = diag
            .entity
            .as_ref()
            .expect("signature diagnostic has an entity");
        // Resolve lock references to the same canonical name as Git signature findings.
        let (anchor, _) = diag
            .message
            .strip_prefix("signature of anchored symbol `")
            .and_then(|message| message.split_once(&format!("` for {entity} changed since ")))
            .expect("lock signature diagnostic names its anchor");
        let reference = self
            .graph()
            .symbol_refs(entity)
            .into_iter()
            .find(|sym| sym.to_string() == anchor)
            .expect("lock signature diagnostic references a bound symbol");
        let (crate::bound::AnchorResolution::Unique(span), _) =
            self.resolve_symbol_for(entity, reference)
        else {
            unreachable!("lock verification reports signatures for resolved anchors");
        };
        span.canonical_name().into_owned()
    }

    pub(crate) fn check_unowned_files(&self, diagnostics: &mut Vec<Diagnostic>) {
        for file in self.index().parsed_files() {
            if self.file_components(file).is_empty() {
                let has_concrete_decl = self
                    .index()
                    .file(file)
                    .iter()
                    .any(|span| span.as_decl().is_some());
                let message = if has_concrete_decl {
                    format!("source file `{file}` has no component ownership glob")
                } else {
                    format!(
                        "source file `{file}` has no component ownership glob (pure re-export/barrel file with no concrete declarations; exclude via `[ael] ignore` in `.ael/kcl.mod` if intentional)"
                    )
                };
                diagnostics.push(
                    Diagnostic::new(Rule::BindUnownedFile, message).with_loc(Some(SourceLoc {
                        file: PathBuf::from(file),
                        line: 1,
                    })),
                );
            }
        }
    }

    /// Return deduplicated, unwaived forbidden-import violations `(from_component, to_component, loc)`
    /// using the exact same rules, transitive resolution, and active `Change` waivers as `ael check`.
    #[must_use]
    pub(crate) fn forbidden_import_violations(
        &self,
        ws: &ael_model::Workspace,
    ) -> Vec<(String, String, SourceLoc)> {
        let mut imports = ForbiddenImports::default();
        let mut diagnostics = Vec::new();
        self.check_forbidden_imports(&mut imports, &mut diagnostics, None);
        let _ = ws.apply_waivers(&mut diagnostics);
        imports.dedup(self.graph(), &mut diagnostics);
        diagnostics
            .iter()
            .filter_map(|diag| {
                let boundary = imports.boundary(diag)?;
                let from = diag
                    .entity
                    .as_ref()
                    .map(|k| k.id.as_str().to_owned())
                    .unwrap_or_else(|| boundary.origin.declared_by.id.as_str().to_owned());
                let to = boundary.origin.entry.target.key().id.as_str().to_owned();
                let loc = diag.loc.clone()?;
                Some((from, to, loc))
            })
            .collect()
    }

    fn check_forbidden_imports(
        &self,
        imports: &mut ForbiddenImports,
        diagnostics: &mut Vec<Diagnostic>,
        mut paths: Option<&mut BTreeMap<String, bool>>,
    ) {
        let forbidden_map = self.graph().forbidden_component_origins();
        if forbidden_map.is_empty() {
            return;
        }

        for file in self.index().parsed_files() {
            let owners = self.file_components(file);
            for (diagnostic, boundary) in self.file_forbidden_imports(
                file,
                self.index().file_imports(file),
                &owners,
                &forbidden_map,
                paths.as_deref_mut(),
            ) {
                imports.insert(&diagnostic, boundary);
                diagnostics.push(diagnostic);
            }
        }
    }

    pub(super) fn file_forbidden_imports<'s>(
        &self,
        file: &str,
        import_spans: impl Iterator<Item = &'s SymbolSpan>,
        owners: &BTreeSet<&EntityKey>,
        forbidden_map: &ForbiddenMap,
        mut paths: Option<&mut BTreeMap<String, bool>>,
    ) -> Vec<(Diagnostic, ForbiddenBoundary)> {
        let sources: Vec<_> = owners
            .iter()
            .filter_map(|&owner| Some((owner, forbidden_map.get(owner)?)))
            .filter(|(_, forbids)| !forbids.is_empty())
            .collect();
        if sources.is_empty() {
            return Vec::new();
        }

        // Explicit imports emit per line. Inline Rust paths collapse per prohibition and are
        // suppressed when an explicit import already reported that prohibition.
        let mut explicit_pairs = BTreeSet::new();
        let mut explicit_hits = BTreeMap::new();
        let mut inline_hits = BTreeMap::new();
        for span in import_spans {
            let is_rust_inline = span.import_binding().is_none()
                && matches!(span.import_ref(), Some(ImportRef::RustPath(_)));
            for (target, hit) in self.import_components_with_paths(span, paths.as_deref_mut()) {
                for &(source, forbids) in &sources {
                    let Some(origin) = forbids.get(target).filter(|_| source != target) else {
                        continue;
                    };
                    let pair = (source, &origin.declared_by, origin.entry.key());
                    if is_rust_inline {
                        ForbiddenHit::record(inline_hits.entry(pair), span, target, hit.clone());
                    } else {
                        explicit_pairs.insert(pair.clone());
                        ForbiddenHit::record(
                            explicit_hits.entry((pair, span.start_line())),
                            span,
                            target,
                            hit.clone(),
                        );
                    }
                }
            }
        }

        let explicit = explicit_hits
            .into_iter()
            .map(|((pair, _), hit)| (pair, hit));
        let inline = inline_hits
            .into_iter()
            .filter(|(pair, _)| !explicit_pairs.contains(pair));
        let mut findings = Vec::new();
        for ((source, _, _), hit) in explicit.chain(inline) {
            let target = &hit.target;
            let origin = &forbidden_map[source][target];
            let via_suffix = hit.import.route.map_or_else(String::new, |route| {
                format!(
                    ", re-exported at `{}:{}` from `{}`",
                    route.reexport_file, route.reexport_line, route.origin_file
                )
            });
            let extra = hit.lines.len() - 1;
            let count_suffix = if extra > 0 {
                format!(" (+{extra} more in file)")
            } else {
                String::new()
            };
            let detail = origin.format_detail(source);
            let diagnostic = Diagnostic::new(
                    Rule::ArchForbiddenDep,
                    format!(
                        "`{file}` ({source}) imports `{}` ({target}{via_suffix}), which is forbidden by `{source}`{detail}{count_suffix}",
                        hit.imported
                    ),
                )
                .with_entity(source.clone())
                .with_loc(Some(SourceLoc {
                    file: PathBuf::from(file),
                    line: hit.first_line as u64,
                }));
            let boundary = ForbiddenBoundary {
                origin: origin.clone(),
            };
            findings.push((diagnostic, boundary));
        }
        findings
    }

    /// Find a production import in the source component's family that uses the same named
    /// symbol through a permitted dependency. Eligible files are considered in path order.
    #[must_use]
    pub fn forbidden_dep_precedent(&self, diagnostic: &Diagnostic) -> Option<String> {
        if diagnostic.rule != Rule::ArchForbiddenDep {
            return None;
        }
        let mut imports = ForbiddenImports::default();
        self.check_forbidden_imports(&mut imports, &mut Vec::new(), None);
        self.forbidden_dep_precedent_excluding(
            diagnostic,
            &imports.files(),
            &mut PrecedentCache::default(),
        )
    }

    /// [`Self::forbidden_dep_precedent`] skipping `violating_files`. Pass one `cache` to every
    /// call for the same violating files, so each file's imports are read once.
    pub(crate) fn forbidden_dep_precedent_excluding<'s>(
        &'s self,
        diagnostic: &Diagnostic,
        violating_files: &BTreeSet<&Path>,
        cache: &mut PrecedentCache<'s>,
    ) -> Option<String> {
        if diagnostic.rule != Rule::ArchForbiddenDep {
            return None;
        }
        let source = diagnostic.entity.as_ref()?;
        let loc = diagnostic.loc.as_ref()?;
        let file = loc.file.to_str()?;
        let graph = self.graph();
        let PrecedentCache {
            forbidden,
            named,
            by_symbol,
            owners,
            components,
        } = cache;
        let forbids = forbidden
            .get_or_insert_with(|| graph.forbidden_component_origins())
            .get(source)?;
        let violating: Vec<_> = self
            .named_imports(file)
            .into_iter()
            .filter(|import| import.span.start_line() as u64 == loc.line)
            .filter(|import| {
                self.import_components(import.span)
                    .keys()
                    .any(|target| *target != source && forbids.contains_key(*target))
            })
            .collect();
        let matching_names: BTreeSet<_> = violating
            .iter()
            .map(|import| import.symbol.to_lowercase())
            .collect();
        if matching_names.is_empty() {
            return None;
        }
        // A Go import reads many names from one package, and short names such as `New` or
        // `Exemplar` recur across packages. Another package stands in for the forbidden one only
        // when it declares every name the forbidden import reads, as a facade does.
        let is_go =
            ael_ast::LanguageId::from_path(Path::new(file)) == Some(ael_ast::LanguageId::Go);
        let facade_names: BTreeSet<&str> = violating
            .iter()
            .filter(|_| is_go)
            .map(|import| import.symbol.as_str())
            .collect();

        let named = named.get_or_insert_with(|| {
            let mut named = BTreeMap::new();
            for candidate in self.index().parsed_files() {
                if violating_files.contains(Path::new(candidate)) {
                    continue;
                }
                let imports = self.named_imports(candidate);
                for (position, import) in imports.iter().enumerate() {
                    by_symbol
                        .entry(import.symbol.to_lowercase())
                        .or_default()
                        .push((candidate, position));
                }
                named.insert(candidate, imports);
            }
            named
        });
        // Candidates in path order, then in import order, as a walk of every file would meet them.
        let mut candidates: Vec<(&str, usize)> = matching_names
            .iter()
            .filter_map(|name| by_symbol.get(name))
            .flatten()
            .copied()
            .collect();
        candidates.sort_unstable();
        candidates.dedup();

        let mut family = graph.component_subtree(source);
        family.extend(graph.component_ancestors(source));
        for (candidate, position) in candidates {
            if candidate == file {
                continue;
            }
            let owners = owners
                .entry(candidate)
                .or_insert_with(|| self.file_components(candidate));
            if !owners.iter().any(|key| family.contains(*key)) {
                continue;
            }
            let import = &named[candidate][position];
            let targets = components
                .entry(std::ptr::from_ref(import.span))
                .or_insert_with(|| self.import_components(import.span));
            if targets
                .keys()
                .any(|key| *key != source && forbids.contains_key(*key))
                || !self.declares_all(import.span, &facade_names)
            {
                continue;
            }
            if let Some((target, _)) = targets.iter().find(|(target, precedence)| {
                **target != source && !owners.contains(**target) && precedence.is_primary()
            }) {
                return Some(format!(
                    "precedent: {candidate}:{} imports `{}` from `{}` ({target}).",
                    import.span.start_line(),
                    import.symbol,
                    import.specifier
                ));
            }
        }
        None
    }

    /// Whether the files `import` reaches declare each of `names` at package level.
    fn declares_all(&self, import: &SymbolSpan, names: &BTreeSet<&str>) -> bool {
        if names.is_empty() {
            return true;
        }
        let index = self.index();
        let declared: BTreeSet<&str> = index
            .resolve_import(import)
            .files
            .iter()
            .flat_map(|target| index.file(&target.file))
            .filter(|span| !span.is_module() && span.is_definition() && span.qualified == span.name)
            .map(|span| span.name.as_str())
            .collect();
        names.is_subset(&declared)
    }

    fn named_imports(&self, file: &str) -> Vec<NamedImport<'_>> {
        let spans = self.index().file_imports(file);
        let path = Path::new(file);
        let mut imports = match language_for_path(path).map(ael_ast::LanguageSpec::language_id) {
            Some(ael_ast::LanguageId::TypeScript) => self.named_typescript_imports(path, spans),
            Some(ael_ast::LanguageId::Rust) => spans
                .filter_map(|span| {
                    let ImportRef::RustPath(specifier) = span.import_ref()? else {
                        return None;
                    };
                    let (module, symbol) = specifier.rsplit_once("::")?;
                    (span.import_binding().is_some() && !matches!(symbol, "*" | "self")).then(
                        || NamedImport {
                            span,
                            specifier: module.to_string(),
                            symbol: symbol.to_string(),
                        },
                    )
                })
                .collect(),
            // A Go import names a package and a Python/Zig one a module; the symbols are the names
            // the file reads through it.
            Some(
                ael_ast::LanguageId::Go | ael_ast::LanguageId::Python | ael_ast::LanguageId::Zig,
            ) => spans
                .flat_map(|span| {
                    let specifier = match span.import_ref() {
                        Some(ImportRef::GoPackage(path)) => path.clone(),
                        Some(ImportRef::PythonModule(module)) => module.dotted(),
                        Some(ImportRef::ZigImport(zig)) => zig.specifier().to_owned(),
                        _ => String::new(),
                    };
                    let names = self.index().import_names(span).unwrap_or_default();
                    names.into_iter().map(move |symbol| NamedImport {
                        span,
                        specifier: specifier.clone(),
                        symbol,
                    })
                })
                .collect(),
            _ => Vec::new(),
        };
        imports.sort_by(|a, b| {
            (a.span.start_line(), &a.specifier, &a.symbol).cmp(&(
                b.span.start_line(),
                &b.specifier,
                &b.symbol,
            ))
        });
        imports
    }

    fn named_typescript_imports<'s>(
        &self,
        path: &Path,
        spans: impl Iterator<Item = &'s SymbolSpan>,
    ) -> Vec<NamedImport<'s>> {
        // The index intentionally carries module paths for TypeScript, even for destructured
        // imports. Read only indexed files and recover original names from their import syntax.
        let spans: BTreeMap<_, _> = spans
            .filter_map(|span| {
                let raw = match span.import_ref()? {
                    ImportRef::RelativePath { raw, .. } | ImportRef::TypeScriptPath { raw, .. } => {
                        raw
                    }
                    _ => return None,
                };
                Some(((span.start_line(), raw.as_str()), span))
            })
            .collect();
        if spans.is_empty() {
            return Vec::new();
        }

        let Some((source, tree)) = (|| {
            let language = language_for_path(path)?.ts_language(path);
            let path = self.spec_dir()?.resolve_local_file(path.to_str()?).ok()?;
            let source = std::fs::read_to_string(path).ok()?;
            let tree = parse_tree(&language, &source)?;
            Some((source, tree))
        })() else {
            return Vec::new();
        };

        let mut imports = Vec::new();
        let root = tree.root_node();
        for stmt in root.named_children(&mut root.walk()) {
            if stmt.kind() != "import_statement" {
                continue;
            }
            let Some(specifier) = stmt
                .child_by_field_name("source")
                .and_then(|node| node.utf8_text(source.as_bytes()).ok())
                .map(|literal| literal.trim_matches(['\'', '"']))
            else {
                continue;
            };
            let Some(&span) = spans.get(&(stmt.start_position().row + 1, specifier)) else {
                continue;
            };
            for clause in stmt
                .named_children(&mut stmt.walk())
                .filter(|node| node.kind() == "import_clause")
            {
                for named in clause
                    .named_children(&mut clause.walk())
                    .filter(|node| node.kind() == "named_imports")
                {
                    for item in named.named_children(&mut named.walk()) {
                        if let Some(symbol) = item
                            .child_by_field_name("name")
                            .and_then(|node| node.utf8_text(source.as_bytes()).ok())
                        {
                            imports.push(NamedImport {
                                span,
                                specifier: specifier.to_string(),
                                symbol: symbol.trim_matches(['\'', '"']).to_string(),
                            });
                        }
                    }
                }
            }
        }
        imports
    }

    fn check_base_code_drift(
        &self,
        base: &DriftBase<'_>,
        ignore: &IgnoreFilter,
        lock: Option<&Lockfile>,
        locked_coverage: &LockedCoverage,
        clean: Option<&mut CleanSources>,
        diagnostics: &mut Vec<Diagnostic>,
    ) -> Result<()> {
        let repo_root = self.repo_root().expect("drift check has a worktree");
        let git = GitRepo::new(repo_root);
        if base.rev.as_str() == "HEAD" && base.cached_index.is_none() && !git.has_drift_head()? {
            return Ok(());
        }
        let owned_before;
        let before = match base.cached_index {
            Some(idx) => idx,
            None => {
                owned_before =
                    SymbolIndex::at_revision(repo_root, ignore.patterns(), base.rev.as_str())?;
                &owned_before
            }
        };

        let comparer = CodeDriftComparer::for_workspace(
            repo_root,
            base.display_rev,
            before,
            self,
            locked_coverage,
        );
        // A worktree status can only select which source files to compare. When the complete
        // set of relevant anchor files cannot produce drift, no subset from Git can produce it.
        if base.cached_index.is_some() {
            if clean
                .as_ref()
                .and_then(|cache| cache.base_drift.as_ref())
                .is_some_and(|(rev, cached_lock)| rev == base.rev && cached_lock.as_ref() == lock)
            {
                return Ok(());
            }
            if !comparer.has_potential_base_drift(ignore, lock) {
                if let Some(clean) = clean {
                    clean.base_drift = Some((base.rev.clone(), lock.cloned()));
                }
                return Ok(());
            }
        }
        let changed_files: Vec<String> = git
            .changed_files(base.rev, &DiffTarget::Worktree)?
            .into_iter()
            .filter(|file| ignore.is_source_in_scope(file))
            .collect();
        if changed_files.is_empty() {
            return Ok(());
        }

        comparer.check_base_drift(&changed_files, lock, diagnostics);
        Ok(())
    }
}
