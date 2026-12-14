//! Language-agnostic [`BoundWorkspace`] joining [`ael_model::Graph`] entities with
//! [`ael_ast::SymbolIndex`] spans and memoized ownership bindings.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

use ael_ast::langs::typescript::ts_import_candidates;
use ael_ast::model::ExternalImport;
use ael_ast::{
    CompiledGlobSet, IgnoreFilter, ImportRef, RepoFiles, ResolvedImportTarget, SymbolIndex,
    SymbolSpan, glob_specificity, normalize_repo_path,
};
use ael_model::{EdgeRel, Entity, EntityKey, EntityKind, Graph, SymbolRef, VerifierRef};

use crate::drift::CoverageSummary;
use crate::git::GitRepo;
use crate::spec_fs::SpecDir;

/// Outcome of resolving a single entity code anchor within its component scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorResolution<'a> {
    Unique(&'a SymbolSpan),
    Missing,
    Ambiguous,
}

impl<'a> AnchorResolution<'a> {
    fn classify(matches: &[&'a SymbolSpan]) -> Self {
        match matches {
            [] => Self::Missing,
            [single] => Self::Unique(single),
            many => {
                let defs: Vec<&'a SymbolSpan> = many
                    .iter()
                    .copied()
                    .filter(|span| span.is_definition())
                    .collect();
                match defs.as_slice() {
                    [single_def] => Self::Unique(single_def),
                    _ => go_build_variant(&defs).map_or(Self::Ambiguous, Self::Unique),
                }
            }
        }
    }

    /// Resolve a single code anchor scoped to `owned_files`, returning both the classification
    /// and all matched spans.
    ///
    /// When multiple spans match (for example a C header prototype in `server.h` plus its
    /// implementation in `db.c`, or a static forward declaration plus definition in the same
    /// file), prefer a unique concrete definition (`span.is_definition()`).
    #[must_use]
    pub fn resolve_scoped(
        index: &'a SymbolIndex,
        owned_files: &BTreeSet<String>,
        anchor: &str,
    ) -> (Self, Vec<&'a SymbolSpan>) {
        let matches = index.resolve_scoped(owned_files, anchor);
        let resolution = Self::classify(&matches);
        (resolution, matches)
    }

    /// Structurally resolve a [`SymbolRef`] scoped to `owned_files` without `file#name`
    /// round-tripping.
    #[must_use]
    pub fn resolve_scoped_ref(
        index: &'a SymbolIndex,
        owned_files: &BTreeSet<String>,
        sym: &SymbolRef,
    ) -> (Self, Vec<&'a SymbolSpan>) {
        let matches = index.resolve_scoped_in(owned_files, sym.file.as_deref(), &sym.name);
        let resolution = Self::classify(&matches);
        (resolution, matches)
    }

    /// Structurally resolve a verification [`SymbolRef`] (`impl.Bind.verified_by`) repo-wide to a
    /// unique callable declaration (`Function` or `Method`), classifying `Missing`, `Unique`,
    /// or `Ambiguous`.
    #[must_use]
    pub fn resolve_verification(
        index: &'a SymbolIndex,
        sym: &SymbolRef,
    ) -> (Self, Vec<&'a SymbolSpan>) {
        let matches: Vec<&'a SymbolSpan> = index
            .resolve_verification_target_in(sym.file.as_deref(), &sym.name)
            .into_iter()
            .filter(|span| span.kind().is_callable())
            .collect();
        let resolution = Self::classify(&matches);
        (resolution, matches)
    }

    /// Compute the shortest unique `::`-aligned suffix (at least as specific as `qualified`)
    /// for each candidate in an ambiguous match set, falling back to
    /// `impl.symbol(..., file = ...)` when canonical names still collide.
    #[must_use]
    fn shortest_unique_suffixes(matches: &[&SymbolSpan]) -> Vec<String> {
        matches
            .iter()
            .enumerate()
            .map(|(idx, span)| {
                for cand in span.anchor_suffixes() {
                    let unique = matches
                        .iter()
                        .enumerate()
                        .all(|(other_idx, other)| other_idx == idx || !other.matches_anchor(&cand));
                    if unique {
                        return cand;
                    }
                }
                format!(
                    "impl.symbol(\"{}\", file = \"{}\")",
                    span.qualified, span.file
                )
            })
            .collect()
    }

    /// Format an ambiguous candidate list with disambiguating anchor suggestions and locations.
    #[must_use]
    pub fn format_ambiguity(matches: &[&SymbolSpan]) -> String {
        let suggestions = Self::shortest_unique_suffixes(matches);
        let locations: Vec<_> = matches
            .iter()
            .zip(suggestions)
            .map(|(span, suggestion)| format!("{suggestion} ({}:{})", span.file, span.start_line()))
            .collect();
        format!("is ambiguous across {}", locations.join(", "))
    }
}

/// The declaration an anchor means when every match declares the same name in one Go package,
/// one per file. A package declares a name once per build, so these are build-constrained
/// variants (`binding.go` and `binding_nomsgpack.go`); the variant with the shortest file name
/// stands for them.
fn go_build_variant<'a>(matches: &[&'a SymbolSpan]) -> Option<&'a SymbolSpan> {
    let first = matches.first()?;
    let decl = first.as_decl()?;
    let same_package = |span: &&SymbolSpan| {
        span.language() == Some(ael_ast::LanguageId::Go)
            && span.qualified == first.qualified
            && span.kind() == first.kind()
            && ael_ast::dir_of(span.file.as_str()) == ael_ast::dir_of(first.file.as_str())
            && span
                .as_decl()
                .is_some_and(|other| other.package_paths == decl.package_paths)
    };
    let files: BTreeSet<&str> = matches.iter().map(|span| span.file.as_str()).collect();
    if files.len() != matches.len() || !matches.iter().all(same_package) {
        return None;
    }
    matches
        .iter()
        .copied()
        .min_by_key(|span| (span.file.as_str().len(), span.file.as_str()))
}

/// Precedence of an import's resolved target component owner.
///
/// All owners enforce `forbids`; positive `uses` checks target `Primary` owners so importing
/// a leaf component does not also require declaring an outer facade component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ImportPrecedence {
    Secondary,
    Primary,
}

impl ImportPrecedence {
    /// True if this owner is a primary (concrete or most-specific) import target.
    #[must_use]
    pub const fn is_primary(self) -> bool {
        matches!(self, Self::Primary)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BindingScope {
    Module(usize),
    Concrete,
    Both { module_specificity: usize },
}

impl BindingScope {
    fn insert_module(map: &mut BTreeMap<EntityKey, Self>, key: EntityKey, spec: usize) {
        map.entry(key)
            .and_modify(|scope| {
                *scope = match *scope {
                    Self::Module(prev) => Self::Module(prev.max(spec)),
                    Self::Concrete => Self::Both {
                        module_specificity: spec,
                    },
                    Self::Both { module_specificity } => Self::Both {
                        module_specificity: module_specificity.max(spec),
                    },
                };
            })
            .or_insert(Self::Module(spec));
    }

    fn insert_concrete(map: &mut BTreeMap<EntityKey, Self>, key: EntityKey) {
        map.entry(key)
            .and_modify(|scope| {
                *scope = match *scope {
                    Self::Concrete => Self::Concrete,
                    Self::Module(spec) => Self::Both {
                        module_specificity: spec,
                    },
                    Self::Both { module_specificity } => Self::Both { module_specificity },
                };
            })
            .or_insert(Self::Concrete);
    }

    const fn is_concrete(self) -> bool {
        matches!(self, Self::Concrete | Self::Both { .. })
    }

    const fn module_specificity(self) -> Option<usize> {
        match self {
            Self::Module(s)
            | Self::Both {
                module_specificity: s,
            } => Some(s),
            Self::Concrete => None,
        }
    }
}

/// Ownership tables depend on the graph and production paths. Source edits that preserve
/// those paths only need to resolve the concrete symbol anchors again.
#[derive(Debug, Clone)]
pub(crate) struct ComponentOwnership {
    globs: Vec<(EntityKey, usize, CompiledGlobSet)>,
    scopes: BTreeMap<String, BTreeMap<EntityKey, BindingScope>>,
    component_files: BTreeMap<EntityKey, BTreeSet<String>>,
    all_globs_match: bool,
}

impl ComponentOwnership {
    pub(crate) fn new(graph: &Graph, index: &SymbolIndex) -> Self {
        let components: Vec<_> = graph
            .entities
            .keys()
            .filter(|key| key.kind == EntityKind::Component)
            .collect();
        let globs: Vec<_> = components
            .iter()
            .flat_map(|&key| {
                graph.owned_globs(key).iter().map(|pattern| {
                    (
                        key.clone(),
                        glob_specificity(pattern),
                        CompiledGlobSet::compile(std::slice::from_ref(pattern)),
                    )
                })
            })
            .collect();

        let mut matched = vec![false; globs.len()];
        let mut direct_files = BTreeMap::<&EntityKey, BTreeSet<String>>::new();
        let mut scopes = BTreeMap::new();
        for file in index.parsed_files() {
            let mut owners = BTreeMap::new();
            for (position, (key, specificity, glob)) in globs.iter().enumerate() {
                if glob.is_match(file) {
                    matched[position] = true;
                    direct_files.entry(key).or_default().insert(file.to_owned());
                    BindingScope::insert_module(&mut owners, key.clone(), *specificity);
                }
            }
            scopes.insert(file.to_owned(), owners);
        }

        let component_files = components
            .into_iter()
            .map(|key| {
                let files = graph
                    .component_ancestors(key)
                    .into_iter()
                    .find(|ancestor| !graph.owned_globs(ancestor).is_empty())
                    .and_then(|ancestor| direct_files.get(&ancestor))
                    .cloned()
                    .unwrap_or_default();
                (key.clone(), files)
            })
            .collect();

        Self {
            globs,
            scopes,
            component_files,
            all_globs_match: matched.into_iter().all(|matched| matched),
        }
    }

    fn glob_scopes(&self, path: &str) -> BTreeMap<EntityKey, BindingScope> {
        let mut scopes = BTreeMap::new();
        for (key, specificity, glob) in &self.globs {
            if glob.is_match(path) {
                BindingScope::insert_module(&mut scopes, key.clone(), *specificity);
            }
        }
        scopes
    }

    fn component_files(&self, key: &EntityKey) -> &BTreeSet<String> {
        static EMPTY: BTreeSet<String> = BTreeSet::new();
        self.component_files.get(key).unwrap_or(&EMPTY)
    }
}

/// Positive checks for the current graph and source index. Unindexed path probes are
/// revalidated before reusing a result, since the source index need not see those files.
#[derive(Debug, Clone, Default)]
pub(crate) struct CleanSources {
    pub(crate) import_paths: Option<BTreeMap<String, bool>>,
    pub(crate) base_drift: Option<(crate::git::GitRev, Option<ael_model::Lockfile>)>,
}

/// Resolved workspace binding a semantic [`Graph`] to one [`SymbolIndex`] snapshot (and optional
/// repository root) with memoized component ownership and concrete anchor tables.
pub struct BoundWorkspace<'a> {
    repo_root: Option<&'a Path>,
    snapshot_files: Option<BTreeSet<String>>,
    path_ignore: Option<&'a IgnoreFilter>,
    graph: &'a Graph,
    index: &'a SymbolIndex,
    ownership: Cow<'a, ComponentOwnership>,
    /// Lazily computed by [`Self::repo_files`]. Kept out of [`ComponentOwnership`], which is cached
    /// across checks keyed only by parsed production paths.
    repo_files: OnceLock<RepoFiles>,
    concrete_owners: BTreeMap<&'a SymbolSpan, BTreeSet<&'a EntityKey>>,
    concrete_file_scopes: BTreeMap<&'a str, BTreeMap<EntityKey, BindingScope>>,
    symbol_anchors_resolve: bool,
}

impl<'a> BoundWorkspace<'a> {
    /// Bind `graph` and `index` for live/repository-backed operations rooted at `repo_root`.
    #[must_use]
    pub fn new(repo_root: &'a Path, graph: &'a Graph, index: &'a SymbolIndex) -> Self {
        Self::build_internal(
            Some(repo_root),
            graph,
            index,
            Cow::Owned(ComponentOwnership::new(graph, index)),
        )
    }

    /// Bind `graph` and `index` without a backing repository directory (e.g. in-memory tests).
    #[must_use]
    pub fn in_memory(graph: &'a Graph, index: &'a SymbolIndex) -> Self {
        Self::build_internal(
            None,
            graph,
            index,
            Cow::Owned(ComponentOwnership::new(graph, index)),
        )
    }

    pub(crate) fn for_check(
        repo_root: &'a Path,
        graph: &'a Graph,
        index: &'a SymbolIndex,
        ownership: &'a ComponentOwnership,
    ) -> Self {
        Self::build_internal(Some(repo_root), graph, index, Cow::Borrowed(ownership))
    }

    pub(crate) fn for_revision_snapshot(
        graph: &'a Graph,
        index: &'a SymbolIndex,
        snapshot_files: BTreeSet<String>,
    ) -> Self {
        Self {
            snapshot_files: Some(snapshot_files),
            ..Self::in_memory(graph, index)
        }
    }

    pub(crate) const fn with_path_ignore(mut self, ignore: &'a IgnoreFilter) -> Self {
        self.path_ignore = Some(ignore);
        self
    }

    fn build_internal(
        repo_root: Option<&'a Path>,
        graph: &'a Graph,
        index: &'a SymbolIndex,
        ownership: Cow<'a, ComponentOwnership>,
    ) -> Self {
        let mut concrete_owners = BTreeMap::<&SymbolSpan, BTreeSet<&EntityKey>>::new();
        let mut concrete_file_scopes = BTreeMap::<&str, BTreeMap<EntityKey, BindingScope>>::new();
        let mut symbol_anchors_resolve = true;
        let empty_files = BTreeSet::new();
        for entity in graph
            .entities
            .values()
            .filter(|entity| entity.key.kind.is_anchorable())
        {
            let owning_cmp = graph
                .owning_component(&entity.key)
                .and_then(|key| graph.entities.get_key_value(&key).map(|(k, _)| k));
            let owned_files = owning_cmp
                .map(|cmp| ownership.component_files(cmp))
                .unwrap_or(&empty_files);

            for sym in graph.symbol_refs(&entity.key) {
                let (AnchorResolution::Unique(span), _) =
                    AnchorResolution::resolve_scoped_ref(index, owned_files, sym)
                else {
                    symbol_anchors_resolve = false;
                    continue;
                };
                concrete_owners.entry(span).or_default().insert(&entity.key);
                if let Some(cmp_key) = owning_cmp {
                    let file = span.file.as_str();
                    let scopes = ownership.scopes.get(file);
                    // A cross-file anchor cannot reassign ownership established by a glob.
                    if scopes.is_none_or(|scopes| scopes.is_empty() || scopes.contains_key(cmp_key))
                    {
                        let scopes = concrete_file_scopes
                            .entry(file)
                            .or_insert_with(|| scopes.cloned().unwrap_or_default());
                        BindingScope::insert_concrete(scopes, cmp_key.clone());
                    }
                }
            }
        }

        Self {
            repo_root,
            snapshot_files: None,
            path_ignore: None,
            graph,
            index,
            ownership,
            repo_files: OnceLock::new(),
            concrete_owners,
            concrete_file_scopes,
            symbol_anchors_resolve,
        }
    }

    /// Borrow the backing repository root, if present.
    #[must_use]
    pub const fn repo_root(&self) -> Option<&'a Path> {
        self.repo_root
    }

    /// Borrow the semantic [`Graph`].
    #[must_use]
    pub const fn graph(&self) -> &'a Graph {
        self.graph
    }

    /// Borrow the bound [`SymbolIndex`].
    #[must_use]
    pub const fn index(&self) -> &'a SymbolIndex {
        self.index
    }

    /// Every repository file this workspace reasons about, classified once.
    ///
    /// Precedence: the tree of a historical snapshot if one is bound; otherwise the live repository
    /// enumerated from `repo_root` (tracked and untracked non-ignored files, including assets with
    /// no language adapter); otherwise the parsed files, for in-memory workspaces.
    ///
    /// Ownership globs, directory ownership, and path resolution use this set. Symbol anchors,
    /// signatures, imports, and labels use [`SymbolIndex::parsed_files`].
    #[must_use]
    pub fn repo_files(&self) -> &RepoFiles {
        self.repo_files.get_or_init(|| {
            if let Some(files) = &self.snapshot_files {
                return RepoFiles::from_paths(files.iter().cloned());
            }
            match self.repo_root {
                Some(root) => ael_ast::repo_files(root),
                None => RepoFiles::from_paths(self.index.parsed_files().map(str::to_owned)),
            }
        })
    }

    /// Whether every component ownership glob matches at least one repository file.
    fn owned_globs_match_repo(&self) -> bool {
        let files = self.repo_files();
        self.graph
            .entities
            .keys()
            .filter(|key| key.kind == EntityKind::Component)
            .all(|key| {
                self.graph
                    .owned_globs(key)
                    .iter()
                    .all(|pattern| files.any_match(pattern))
            })
    }

    /// Construct a [`GitRepo`] handle when this workspace has a backing repository root.
    #[must_use]
    pub fn git(&self) -> Option<GitRepo<'a>> {
        self.repo_root.map(GitRepo::new)
    }

    /// Construct a [`SpecDir`] capability handle when this workspace has a backing repository root.
    #[must_use]
    pub fn spec_dir(&self) -> Option<SpecDir<'a>> {
        self.repo_root.map(SpecDir::new)
    }

    /// Memoized owned files for `cmp_key` (inheriting from `parent` when `owns` is empty).
    #[must_use]
    pub fn owned_files_for_component(&self, cmp_key: &EntityKey) -> &BTreeSet<String> {
        self.ownership.component_files(cmp_key)
    }

    /// Memoized owned files for `entity_key`'s owning component (or empty if unowned).
    #[must_use]
    pub fn owned_files_for_entity(&self, entity_key: &EntityKey) -> &BTreeSet<String> {
        static EMPTY: BTreeSet<String> = BTreeSet::new();
        self.graph
            .owning_component(entity_key)
            .map_or(&EMPTY, |cmp| self.owned_files_for_component(&cmp))
    }

    /// Resolve a [`SymbolRef`] scoped to `owned_files`.
    #[must_use]
    pub fn resolve_scoped_symbol_ref(
        &self,
        owned_files: &BTreeSet<String>,
        sym: &SymbolRef,
    ) -> (AnchorResolution<'a>, Vec<&'a SymbolSpan>) {
        AnchorResolution::resolve_scoped_ref(self.index, owned_files, sym)
    }

    /// Resolve a [`SymbolRef`] automatically scoped to `entity_key`'s memoized owning component
    /// files.
    #[must_use]
    pub fn resolve_symbol_for(
        &self,
        entity_key: &EntityKey,
        sym: &SymbolRef,
    ) -> (AnchorResolution<'a>, Vec<&'a SymbolSpan>) {
        let owned_files = self.owned_files_for_entity(entity_key);
        AnchorResolution::resolve_scoped_ref(self.index, owned_files, sym)
    }

    /// Resolve a verification [`SymbolRef`] (`impl.Bind.verified_by`) repo-wide.
    #[must_use]
    pub fn resolve_verification_symbol(
        &self,
        sym: &SymbolRef,
    ) -> (AnchorResolution<'a>, Vec<&'a SymbolSpan>) {
        AnchorResolution::resolve_verification(self.index, sym)
    }

    pub(crate) fn anchors_resolve(&self) -> bool {
        (self.ownership.all_globs_match || self.owned_globs_match_repo())
            && self.symbol_anchors_resolve
            && self.graph.impl_bindings.iter().all(|(key, binding)| {
                let files = self.owned_files_for_entity(key);
                binding
                    .code_label_refs()
                    .all(|label| !self.index.resolve_label(files, label.as_str()).is_empty())
            })
            && self.file_anchors_resolve()
    }

    /// Compute public symbol coverage using [`ael_ast::SymbolSpan::is_public_declaration`] and
    /// this workspace's memoized ownership bindings.
    #[must_use]
    pub fn coverage(&self) -> CoverageSummary {
        let mut coverage = CoverageSummary::default();
        for (file, scopes) in &self.ownership.scopes {
            let module_owned = !scopes.is_empty();
            for span in self
                .index
                .file(file)
                .iter()
                .filter(|span| span.is_public_declaration())
            {
                coverage.total_public_symbols += 1;
                if module_owned || self.has_concrete_owner(span) {
                    coverage.modeled_public_symbols += 1;
                }
            }
        }
        coverage
    }

    pub(crate) fn concrete_files(&self) -> impl Iterator<Item = &str> {
        self.concrete_owners.keys().map(|span| span.file.as_str())
    }

    fn file_anchors_resolve(&self) -> bool {
        let Some(spec) = self.spec_dir() else {
            return false;
        };
        let Ok(root) = spec.repo_root().canonicalize() else {
            return false;
        };
        self.graph
            .impl_bindings
            .values()
            .flat_map(|binding| {
                binding
                    .file_refs()
                    .chain(binding.verified_by.iter().filter_map(|check| {
                        if let VerifierRef::File(file) = check {
                            Some(file)
                        } else {
                            None
                        }
                    }))
            })
            .all(|file| {
                spec.resolve_local_file_with_canon(&root, &file.path)
                    .is_ok()
            })
    }

    /// Entities with a binding covering this declaration.
    pub fn owners(&self, span: &SymbolSpan) -> impl Iterator<Item = &'a EntityKey> + '_ {
        let file = span.file.as_str();
        let module_owners = self
            .ownership
            .scopes
            .get(file)
            .filter(|scopes| !scopes.is_empty() && self.index.file(file).contains(span))
            .into_iter()
            .flat_map(|scopes| scopes.keys().map(|key| self.graph_key(key)));
        module_owners
            .chain(self.concrete_owners(span))
            .collect::<BTreeSet<_>>()
            .into_iter()
    }

    /// Whether `span` has at least one concrete anchor binding (`Operation`/`Interface`/`State`/`Config`).
    #[must_use]
    pub fn has_concrete_owner(&self, span: &SymbolSpan) -> bool {
        self.concrete_owners.contains_key(span)
    }

    /// Resolve the owning `Component` key for `owner`, if present in the graph.
    #[must_use]
    pub fn component(&self, owner: &'a EntityKey) -> Option<&'a EntityKey> {
        self.graph
            .owning_component(owner)
            .and_then(|key| self.graph.entities.get_key_value(&key).map(|(k, _)| k))
    }

    pub(crate) fn concrete_owners(
        &self,
        span: &SymbolSpan,
    ) -> impl Iterator<Item = &'a EntityKey> + '_ {
        self.concrete_owners
            .get(span)
            .into_iter()
            .flatten()
            .copied()
    }

    fn graph_key(&self, key: &EntityKey) -> &'a EntityKey {
        self.graph
            .entities
            .get_key_value(key)
            .expect("bound component")
            .0
    }

    /// Components whose explicit ownership globs match a repo-relative path, even if unindexed.
    #[must_use]
    pub fn owners_for_any_path(&self, path: &str) -> Vec<&'a EntityKey> {
        self.ownership
            .glob_scopes(path)
            .keys()
            .map(|key| self.graph_key(key))
            .collect()
    }

    fn scopes_for_path(&self, path: &str) -> Cow<'_, BTreeMap<EntityKey, BindingScope>> {
        let norm = normalize_repo_path(path);
        self.concrete_file_scopes
            .get(norm.as_ref())
            .or_else(|| self.ownership.scopes.get(norm.as_ref()))
            .map_or_else(
                || Cow::Owned(self.ownership.glob_scopes(norm.as_ref())),
                Cow::Borrowed,
            )
    }

    /// All components owning a repository-relative source file.
    ///
    /// An explicit glob takes precedence over cross-file anchors. For unindexed paths, ownership
    /// comes directly from glob matches.
    #[must_use]
    pub fn file_components(&self, path: &str) -> BTreeSet<&'a EntityKey> {
        self.scopes_for_path(path)
            .keys()
            .map(|key| self.graph_key(key))
            .collect()
    }

    /// Most-specific (primary) component owner(s) for a repository-relative source file.
    ///
    /// Mirrors [`ImportPrecedence::Primary`]: when a parent owns `src/core/**` and a child owns
    /// `src/core/sub/**`, only the child is returned. Multiple owners are returned only when two
    /// components match at equal specificity.
    #[must_use]
    pub fn primary_file_components(&self, path: &str) -> BTreeSet<&'a EntityKey> {
        let scopes = self.scopes_for_path(path);
        let nearest = scopes
            .values()
            .filter_map(|scope| scope.module_specificity())
            .max();
        scopes
            .iter()
            .filter(|(_, scope)| {
                scope.is_concrete()
                    || scope
                        .module_specificity()
                        .is_some_and(|module| Some(module) == nearest)
            })
            .map(|(key, _)| self.graph_key(key))
            .collect()
    }
}

/// Re-export route explaining how an import reached its defining file via `pub use`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReexportRoute {
    pub reexport_file: String,
    pub reexport_line: usize,
    pub origin_file: String,
}

/// Resolved target component precedence paired with an optional [`ReexportRoute`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImportComponentHit {
    pub precedence: ImportPrecedence,
    pub route: Option<ReexportRoute>,
}

fn external_import_matches(import: &ExternalImport, name: &str) -> bool {
    match import {
        ExternalImport::RustCrate(root) => root.split(['-', '_']).eq(name.split(['-', '_'])),
        ExternalImport::TypeScriptPackage(path) | ExternalImport::GoPackage(path) => path
            .strip_prefix(name)
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/')),
        ExternalImport::PythonModule { path, member } => {
            let mut module = path.split('/').chain(member.iter().map(String::as_str));
            name.split(['.', '/'])
                .all(|part| module.next() == Some(part))
        }
        ExternalImport::CHeader(path) => {
            name.strip_prefix('<')
                .and_then(|name| name.strip_suffix('>'))
                .unwrap_or(name)
                == path
        }
        ExternalImport::ZigModule(root) => root.split(['-', '_']).eq(name.split(['-', '_'])),
    }
}

impl<'a> BoundWorkspace<'a> {
    /// Resolve an import [`SymbolSpan`] to its target component owners and [`ImportPrecedence`].
    #[must_use]
    pub fn import_components(
        &self,
        span: &SymbolSpan,
    ) -> BTreeMap<&'a EntityKey, ImportPrecedence> {
        self.import_components_with_paths(span, None)
            .into_iter()
            .map(|(k, hit)| (k, hit.precedence))
            .collect()
    }

    pub(crate) fn import_components_with_paths(
        &self,
        span: &SymbolSpan,
        paths: Option<&mut BTreeMap<String, bool>>,
    ) -> BTreeMap<&'a EntityKey, ImportComponentHit> {
        let mut components: BTreeMap<&'a EntityKey, ImportComponentHit> = BTreeMap::new();
        let mut resolution = self.index.resolve_import(span);
        if resolution.files.is_empty()
            && resolution.external.is_empty()
            && let Some(target) = self.unindexed_relative_import_target(span, paths)
        {
            resolution.files.push(target);
        }

        for target in resolution.external {
            let route = target
                .via_reexport
                .map(|(reexport_file, reexport_line)| ReexportRoute {
                    reexport_file,
                    reexport_line,
                    origin_file: target.import.specifier().to_owned(),
                });
            for entity in self.graph.entities.values().filter(|entity| {
                entity
                    .as_component()
                    .is_some_and(|component| component.external)
                    && (external_import_matches(&target.import, entity.key.id.as_str())
                        || self
                            .graph
                            .impl_bindings
                            .get(&entity.key)
                            .is_some_and(|bind| {
                                bind.packages
                                    .iter()
                                    .any(|package| external_import_matches(&target.import, package))
                            }))
            }) {
                components
                    .entry(&entity.key)
                    .or_insert_with(|| ImportComponentHit {
                        precedence: ImportPrecedence::Primary,
                        route: route.clone(),
                    });
            }
        }

        for target in resolution.files {
            let norm = normalize_repo_path(&target.file);
            let route = target
                .via_reexport
                .map(|(reexport_file, reexport_line)| ReexportRoute {
                    reexport_file,
                    reexport_line,
                    origin_file: norm.as_ref().to_string(),
                });
            let scopes = self.scopes_for_path(norm.as_ref());
            let nearest = scopes
                .values()
                .filter_map(|scope| scope.module_specificity())
                .max();
            for (key, scope) in scopes.iter() {
                let cmp_key = self.graph_key(key);
                let precedence = if scope.is_concrete()
                    || scope
                        .module_specificity()
                        .is_some_and(|module| Some(module) == nearest)
                {
                    ImportPrecedence::Primary
                } else {
                    ImportPrecedence::Secondary
                };
                components
                    .entry(cmp_key)
                    .and_modify(|prev| {
                        prev.precedence = prev.precedence.max(precedence);
                        if prev.route.is_none() {
                            prev.route = route.clone();
                        }
                    })
                    .or_insert_with(|| ImportComponentHit {
                        precedence,
                        route: route.clone(),
                    });
            }
        }
        components
    }

    pub(crate) fn import_paths_match(&self, paths: &BTreeMap<String, bool>) -> bool {
        if paths.is_empty() {
            return true;
        }
        let Some(spec) = self.spec_dir() else {
            return false;
        };
        let Ok(root) = spec.repo_root().canonicalize() else {
            return false;
        };
        paths
            .iter()
            .all(|(path, prior)| spec.resolve_local_file_with_canon(&root, path).is_ok() == *prior)
    }

    fn unindexed_relative_import_target(
        &self,
        span: &SymbolSpan,
        mut paths: Option<&mut BTreeMap<String, bool>>,
    ) -> Option<ResolvedImportTarget> {
        let path = match span.import_ref()? {
            ImportRef::RelativePath {
                normalized: Some(path),
                ..
            }
            | ImportRef::TypeScriptPath {
                normalized: Some(path),
                ..
            } => path,
            _ => return None,
        };
        let spec = self
            .snapshot_files
            .is_none()
            .then(|| self.spec_dir())
            .flatten();
        ts_import_candidates(path.as_str())
            .into_iter()
            .find(|path| {
                path != span.file.as_str()
                    && match &self.snapshot_files {
                        Some(files) => files.contains(path),
                        None => {
                            let exists = || {
                                spec.as_ref()
                                    .is_some_and(|spec| spec.resolve_local_file(path).is_ok())
                            };
                            if let Some(paths) = paths.as_deref_mut() {
                                *paths.entry(path.clone()).or_insert_with(exists)
                            } else {
                                exists()
                            }
                        }
                    }
            })
            .map(|file| ResolvedImportTarget {
                file,
                via_reexport: None,
            })
    }

    fn path_root_keys(&self, path: &str) -> BTreeSet<&'a EntityKey> {
        let norm = normalize_repo_path(path);
        let explicit_directory = norm.ends_with('/') || norm.is_empty();
        let norm = norm.trim_end_matches('/');
        let ignored = |path| {
            self.path_ignore
                .is_some_and(|ignore| ignore.is_ignored(path))
        };
        if ignored(norm) {
            return BTreeSet::new();
        }
        let prefix = if norm.is_empty() {
            String::new()
        } else {
            format!("{norm}/")
        };
        let repo = self.repo_files();
        let mut keys = BTreeSet::new();
        if explicit_directory
            || (!self.index.contains_file(norm)
                && (repo.with_prefix(&prefix).next().is_some()
                    || (Path::new(norm)
                        .components()
                        .all(|part| matches!(part, std::path::Component::Normal(_)))
                        && self.repo_root.is_some_and(|root| root.join(norm).is_dir()))))
        {
            for file in repo.with_prefix(&prefix) {
                keys.extend(self.path_owners(file));
            }
            let probe = format!("{prefix}__probe__");
            if !ignored(&probe) {
                keys.extend(self.owners_for_any_path(&probe));
            }
        } else {
            keys.extend(self.path_owners(norm));
        }
        let components: Vec<_> = keys.iter().filter_map(|key| self.component(key)).collect();
        keys.extend(components);
        keys
    }

    fn path_owners(&self, path: &str) -> impl Iterator<Item = &'a EntityKey> {
        self.index
            .file(path)
            .iter()
            .flat_map(|span| self.owners(span))
            .chain(self.file_components(path))
    }

    /// Find owners of a path and the invariants those owners preserve or fall under.
    #[must_use]
    pub fn entities_for_path(&self, path: &str) -> Vec<&'a Entity> {
        let mut keys = self.path_root_keys(path);
        let invariants: Vec<_> = keys
            .iter()
            .flat_map(|key| {
                let preserved = self
                    .graph
                    .outgoing(key)
                    .iter()
                    .filter(|edge| {
                        edge.rel == EdgeRel::Preserves && edge.dst.kind == EntityKind::Invariant
                    })
                    .map(|edge| &edge.dst);
                let scoped = self
                    .graph
                    .incoming(key)
                    .iter()
                    .filter(|edge| {
                        edge.rel == EdgeRel::Scope && edge.src.kind == EntityKind::Invariant
                    })
                    .map(|edge| &edge.src);
                preserved.chain(scoped)
            })
            .collect();
        keys.extend(invariants);
        keys.into_iter()
            .filter_map(|key| self.graph.entities.get(key))
            .collect()
    }

    /// Find entities whose `impl.Bind.verified_by` reference `path` via an exact `File` path, a
    /// `Symbol` resolved in `verification_index`, or an `@ael-label` found in `path`.
    #[must_use]
    pub fn entities_for_verifier_path(
        &self,
        path: &str,
        verification_index: &SymbolIndex,
    ) -> Vec<&'a Entity> {
        let norm = normalize_repo_path(path);
        let norm_str = norm.as_ref();
        let mut keys: BTreeSet<&'a EntityKey> = BTreeSet::new();

        for (entity_key, bind) in &self.graph.impl_bindings {
            if !bind.has_verifiers() {
                continue;
            }
            let mut matched = false;
            for check in &bind.verified_by {
                match check {
                    VerifierRef::File(file_ref) => {
                        if normalize_repo_path(&file_ref.path).as_ref() == norm_str {
                            matched = true;
                            break;
                        }
                    }
                    VerifierRef::Symbol(sym) => {
                        let (resolution, matches) =
                            AnchorResolution::resolve_verification(verification_index, sym);
                        let hit = match resolution {
                            AnchorResolution::Unique(span) => span.file.as_str() == norm_str,
                            AnchorResolution::Ambiguous => {
                                matches.iter().any(|span| span.file.as_str() == norm_str)
                            }
                            AnchorResolution::Missing => sym
                                .file
                                .as_deref()
                                .is_some_and(|f| normalize_repo_path(f).as_ref() == norm_str),
                        };
                        if hit {
                            matched = true;
                            break;
                        }
                    }
                    VerifierRef::Label(label_ref) => {
                        let scoped_files = self.verifier_scoped_files(entity_key);
                        if verification_index
                            .resolve_label(&scoped_files, label_ref.as_str())
                            .iter()
                            .any(|label| label.file.as_str() == norm_str)
                        {
                            matched = true;
                            break;
                        }
                    }
                }
            }
            if matched {
                keys.insert(entity_key);
            }
        }

        keys.into_iter()
            .filter_map(|key| self.graph.entities.get(key))
            .collect()
    }

    /// Human-readable coverage label describing the indexed source language(s).
    #[must_use]
    pub fn coverage_label(&self) -> String {
        let langs = self.index.indexed_languages();
        if langs.len() == 1
            && let Some(lang) = langs.iter().next().copied()
        {
            format!(
                "public {} symbols covered by component ownership or explicit anchors",
                lang.display_name()
            )
        } else {
            "public source symbols covered by component ownership or explicit anchors".to_string()
        }
    }
}
