//! Repository-wide symbol, label, import, and decoupled verification indices.

use std::borrow::{Borrow, Cow};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result, ensure};
use fs_err as fs;
use rayon::prelude::*;

use crate::git::{discover_repo_and_prefix, repo_source_files};
use crate::langs::ts_resolver::{
    TsPackageManifest, TsWorkspaceResolver, parse_pnpm_workspace_packages,
};
use crate::langs::typescript::{TypeScriptLang, TypeScriptModule};
use crate::langs::{
    c, extract_file, extract_symbols, go, language_for_id, python, rust, typescript, zig,
};
use crate::model::{
    AnchorTarget, CHeader, DeclKind, ExternalImport, ImportDestination, ImportRef,
    ImportResolution, LabelSpan, LanguageId, ResolvedImportTarget, SymbolKind, SymbolSpan,
};
use crate::paths::{CompiledGlobSet, EXCLUDED_DIRS, normalize_repo_path, supported_source};

/// Mode controlling how a [`FileUpdate`] is applied to a [`SymbolIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileUpdateMode {
    /// Insert a newly observed production source file into both the production and verification indices.
    InsertProduction,
    /// Insert a newly observed ignored/test file into the verification index only.
    InsertVerificationOnly,
    /// Replace an existing indexed file, preserving its production vs verification-only membership.
    Replace,
}

/// Single file change passed into [`SymbolIndex::apply_batch`].
#[derive(Debug, Clone)]
pub struct FileUpdate {
    pub path: String,
    pub bytes: Vec<u8>,
    pub mode: FileUpdateMode,
}

/// Context passed into [`crate::langs::LanguageSpec::resolve_import`] for language-agnostic
/// import target resolution without allocating per-import file sets.
pub struct ImportResolveCtx<'a> {
    pub from_file: &'a str,
    pub module_path: &'a str,
    pub index: &'a SymbolIndex,
}

/// Keep file slices stable and materialize the whole-index view only for callers that ask for it.
#[derive(Debug, Clone)]
struct FileItems<T> {
    by_file: BTreeMap<String, Vec<T>>,
    all: OnceLock<Vec<T>>,
}

impl<T> Default for FileItems<T> {
    fn default() -> Self {
        Self {
            by_file: BTreeMap::new(),
            all: OnceLock::new(),
        }
    }
}

impl<T: Clone> FileItems<T> {
    fn insert(&mut self, file: String, items: Vec<T>) {
        self.all.take();
        self.by_file.insert(file, items);
    }

    fn remove(&mut self, file: &str) -> Option<Vec<T>> {
        let items = self.by_file.remove(file)?;
        self.all.take();
        Some(items)
    }

    fn file(&self, file: &str) -> &[T] {
        self.by_file.get(file).map_or(&[], Vec::as_slice)
    }

    fn all(&self) -> &[T] {
        self.all
            .get_or_init(|| self.by_file.values().flatten().cloned().collect())
    }
}

/// Positions are local to each file, so a change cannot shift any other file's postings.
#[derive(Debug, Clone, Default)]
struct ItemNames(BTreeMap<String, BTreeMap<String, Vec<usize>>>);

impl ItemNames {
    fn insert(&mut self, key: String, file: &str, position: usize) {
        self.0
            .entry(key)
            .or_default()
            .entry(file.to_owned())
            .or_default()
            .push(position);
    }

    fn remove(&mut self, key: String, file: &str) {
        if let std::collections::btree_map::Entry::Occupied(mut entry) = self.0.entry(key) {
            entry.get_mut().remove(file);
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }

    fn resolve<'a, T: Clone>(
        &'a self,
        key: &str,
        items: &'a FileItems<T>,
    ) -> impl Iterator<Item = &'a T> + use<'a, T> {
        self.0
            .get(key)
            .into_iter()
            .flatten()
            .flat_map(move |(file, positions)| {
                positions
                    .iter()
                    .map(move |&position| &items.file(file)[position])
            })
    }

    fn insert_spans(&mut self, file: &str, spans: &[SymbolSpan]) {
        for (position, span) in spans
            .iter()
            .enumerate()
            .filter(|(_, span)| !span.is_import())
        {
            for key in span_names(span) {
                self.insert(key, file, position);
            }
        }
    }

    fn remove_spans(&mut self, file: &str, spans: &[SymbolSpan]) {
        for key in spans
            .iter()
            .filter(|span| !span.is_import())
            .flat_map(span_names)
        {
            self.remove(key, file);
        }
    }
}

/// Decoupled repo-wide index of verification functions (`impl.Bind.verified_by` symbols),
/// independent of production ignore globs so `tests/**` and `benches/**` always resolve.
#[derive(Debug, Clone, Default)]
pub struct VerificationIndex {
    items: FileItems<SymbolSpan>,
    imports: FileItems<SymbolSpan>,
    names: ItemNames,
}

impl VerificationIndex {
    pub(crate) fn insert_spans(&mut self, file: &str, spans: &[SymbolSpan], store_imports: bool) {
        let norm = normalize_repo_path(file);
        if self.items.by_file.contains_key(norm.as_ref()) {
            return;
        }
        let callables: Vec<_> = spans
            .iter()
            .filter(|span| {
                span.as_decl()
                    .is_some_and(|d| matches!(d.kind, DeclKind::Function | DeclKind::Method))
            })
            .cloned()
            .collect();
        self.names.insert_spans(norm.as_ref(), &callables);
        self.items.insert(norm.as_ref().to_owned(), callables);
        if store_imports {
            let imports: Vec<_> = spans
                .iter()
                .filter(|span| span.is_import())
                .cloned()
                .collect();
            if !imports.is_empty() {
                self.imports.insert(norm.into_owned(), imports);
            }
        }
    }

    fn remove(&mut self, file: &str) {
        if let Some(spans) = self.items.remove(file) {
            self.names.remove_spans(file, &spans);
        }
        self.imports.remove(file);
    }

    /// All repo-wide indexed verification callable spans in file order.
    #[must_use]
    pub fn spans(&self) -> &[SymbolSpan] {
        self.items.all()
    }

    /// Structurally resolve a verification target with an optional explicit repo-relative file path.
    #[must_use]
    fn resolve_in(&self, file: Option<&str>, name: &str) -> Vec<&SymbolSpan> {
        if let Some(file) = file {
            matching_anchor(
                self.items.file(normalize_repo_path(file).as_ref()).iter(),
                name,
            )
        } else {
            let key = canonicalize_dot_lookup_key(name);
            matching_anchor(self.names.resolve(key.as_ref(), &self.items), name)
        }
    }
}

/// Cargo target classification for a Rust source file so `lib.rs` and `main.rs` within the same
/// package never cross-resolve `crate::` re-exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum RustTargetScope {
    Lib,
    Bin,
    Shared,
}

impl RustTargetScope {
    #[must_use]
    pub(crate) fn for_file(file: &str) -> Self {
        if file == "src/main.rs" || file.ends_with("/src/main.rs") {
            Self::Bin
        } else if file == "src/lib.rs" || file.ends_with("/src/lib.rs") {
            Self::Lib
        } else {
            Self::Shared
        }
    }
}

/// Indexed Rust `use` binding (private alias or `pub use` re-export) stored lazily for
/// order-independent resolution against the completed [`SymbolIndex`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RustBindingEntry {
    pub(crate) target_scope: RustTargetScope,
    pub(crate) source_module: String,
    pub(crate) raw_target: String,
    pub(crate) from_file: String,
    pub(crate) line: usize,
    pub(crate) is_reexport: bool,
}

/// Rust modules can receive contributions from several files (including ignored barrels).
/// Cache each merged row independently and discard only rows touched by a mutation.
#[derive(Debug, Clone)]
struct RoutingRow<V> {
    files: BTreeMap<String, V>,
    merged: OnceLock<V>,
}

impl<V> Default for RoutingRow<V> {
    fn default() -> Self {
        Self {
            files: BTreeMap::new(),
            merged: OnceLock::new(),
        }
    }
}

fn routing_row<'a, K: Ord + Borrow<Q>, Q: Ord + ?Sized, V: Default>(
    rows: &'a BTreeMap<K, RoutingRow<V>>,
    key: &Q,
    merge: impl Fn(&mut V, &V),
) -> Option<&'a V> {
    let row = rows.get(key)?;
    Some(row.merged.get_or_init(|| {
        let mut merged = V::default();
        for values in row.files.values() {
            merge(&mut merged, values);
        }
        merged
    }))
}

fn union<T: Clone + Ord>(out: &mut BTreeSet<T>, values: &BTreeSet<T>) {
    out.extend(values.iter().cloned());
}

macro_rules! rust_routing_tables {
    ($($name:ident: $key:ty => $value:ty),* $(,)?) => {
        #[derive(Debug, Clone, Default)]
        struct RustFileRouting {
            $($name: BTreeMap<$key, $value>,)*
        }

        #[derive(Debug, Clone, Default)]
        struct RustRouting {
            $($name: BTreeMap<$key, RoutingRow<$value>>,)*
        }

        impl RustRouting {
            fn insert(&mut self, file: &str, facts: &RustFileRouting) {
                $(for (key, values) in &facts.$name {
                    let row = self.$name.entry(key.clone()).or_default();
                    row.files.insert(file.to_owned(), values.clone());
                    row.merged.take();
                })*
            }

            fn remove(&mut self, file: &str, facts: RustFileRouting) {
                $(for key in facts.$name.into_keys() {
                    let std::collections::btree_map::Entry::Occupied(mut row) = self.$name.entry(key) else {
                        unreachable!("indexed routing row");
                    };
                    row.get_mut().files.remove(file);
                    if row.get().files.is_empty() {
                        row.remove();
                    } else {
                        row.get_mut().merged.take();
                    }
                })*
            }
        }
    };
}

rust_routing_tables! {
    files_by_module: String => Vec<String>,
    routing_modules: String => (),
    crate_roots: String => Vec<String>,
    has_lib_root: String => (),
    root_mod_decls: (String, RustTargetScope) => BTreeSet<String>,
    file_idents: String => BTreeSet<String>,
    inline_modules: String => BTreeSet<String>,
    routing_decls: (String, String) => BTreeSet<RustTargetScope>,
    bindings: (String, String) => Vec<RustBindingEntry>,
    reexport_names_by_mod: String => BTreeSet<String>,
    globs: String => Vec<RustBindingEntry>,
}

/// Source symbols indexed by repository-relative file and anchor name, with decoupled
/// repo-wide verification-target indexing, `@ael-label` comment indexing, and
/// language-agnostic import target resolution.
#[derive(Debug, Clone, Default)]
pub struct SymbolIndex {
    pub(crate) workspace_root: Option<PathBuf>,
    indexed_languages: BTreeSet<LanguageId>,
    language_counts: BTreeMap<LanguageId, usize>,
    spans: FileItems<SymbolSpan>,
    by_name: ItemNames,
    rust: RustRouting,
    rust_files: BTreeMap<String, RustFileRouting>,
    pub(crate) ts_modules: BTreeMap<String, TypeScriptModule>,
    pub(crate) ts_package_manifests: BTreeMap<String, TsPackageManifest>,
    pub(crate) ts_configs: BTreeMap<String, String>,
    pub(crate) pnpm_workspace_globs: Option<Vec<String>>,
    ts_resolver: OnceLock<Arc<TsWorkspaceResolver>>,
    go_modules: BTreeMap<String, go::GoManifest>,
    /// `go.work` files by directory.
    go_workspaces: BTreeMap<String, go::GoWork>,
    pub(crate) python_modules: BTreeMap<String, python::PythonModule>,
    pub(crate) go_files: BTreeMap<String, go::GoFile>,
    /// Directories holding a `pyproject.toml`, each the import root of one Python project.
    python_projects: BTreeSet<String>,
    /// The projects providing each top-level Python name, built on first use.
    python_providers: OnceLock<BTreeMap<String, BTreeSet<(String, String)>>>,
    pub(crate) zig_files: BTreeMap<String, zig::ZigFile>,
    zig_builds: BTreeMap<String, zig::ZigBuildManifest>,
    zig_packages: BTreeMap<String, zig::ZigZonManifest>,
    pub(crate) c_includes: BTreeMap<String, Vec<c::Include>>,
    verification: VerificationIndex,
    labels: FileItems<LabelSpan>,
    labels_by_tag: ItemNames,
}

impl SymbolIndex {
    /// Set the checkout path used to interpret absolute imports against indexed files.
    /// The caller can supply a canonical root without consulting the filesystem here.
    pub fn set_workspace_root(&mut self, root: impl Into<PathBuf>) {
        self.workspace_root = Some(root.into());
    }

    /// Index live source files and their enclosing package manifests.
    #[must_use]
    pub fn build(repo_root: &Path, ignore_paths: &[String]) -> Self {
        let mut index = Self::for_checkout(repo_root);
        let ignore_set = CompiledGlobSet::compile(ignore_paths);
        let files = Self::source_inputs(repo_root);
        if files.len() <= 1 {
            for file in &files {
                if let Ok(bytes) = fs::read(repo_root.join(file)) {
                    index.insert_discovered_file(
                        file,
                        &String::from_utf8_lossy(&bytes),
                        &ignore_set,
                    );
                }
            }
            return index;
        }
        let prepared: Vec<_> = files
            .par_iter()
            .filter_map(|file| {
                let bytes = fs::read(repo_root.join(file)).ok()?;
                let source = String::from_utf8_lossy(&bytes);
                prepare_discovered_file(file, &source, &ignore_set)
            })
            .collect();
        for item in prepared {
            index.insert_prepared(item, false);
        }
        index
    }

    /// Parse a batch of [`FileUpdate`]s in parallel and insert them deterministically in input order.
    pub fn apply_batch(&mut self, updates: &[FileUpdate]) {
        if updates.len() <= 1 {
            for update in updates {
                let source = String::from_utf8_lossy(&update.bytes);
                match update.mode {
                    FileUpdateMode::Replace => self.replace_file(&update.path, &source),
                    FileUpdateMode::InsertProduction => self.insert(&update.path, &source),
                    FileUpdateMode::InsertVerificationOnly => {
                        self.insert_verification_only(&update.path, &source);
                    }
                }
            }
            return;
        }
        let prepared: Vec<_> = updates
            .par_iter()
            .filter_map(|update| {
                let source = String::from_utf8_lossy(&update.bytes);
                let (effective_production, is_replace) = match update.mode {
                    FileUpdateMode::Replace => (
                        self.contains_file(&update.path)
                            || !self.verification.items.by_file.contains_key(&update.path),
                        true,
                    ),
                    FileUpdateMode::InsertProduction => (true, false),
                    FileUpdateMode::InsertVerificationOnly => (false, false),
                };
                prepare_with_scope(&update.path, &source, effective_production)
                    .map(|item| (item, is_replace))
            })
            .collect();
        for (item, replace) in prepared {
            self.insert_prepared(item, replace);
        }
    }

    fn for_checkout(repo_root: &Path) -> Self {
        Self {
            workspace_root: std::path::absolute(repo_root).ok(),
            ..Self::default()
        }
    }

    /// Discover live source paths and the manifests that affect their import resolution.
    #[must_use]
    pub fn source_inputs(repo_root: &Path) -> Vec<String> {
        let mut files = repo_source_files(repo_root);
        let mut manifests = Vec::new();
        let mut visited = BTreeSet::new();
        for file in &files {
            let path = Path::new(file);
            match LanguageId::from_path(path) {
                Some(LanguageId::TypeScript) => {
                    for dir in path
                        .ancestors()
                        .skip(1)
                        .take_while(|dir| visited.insert(("ts", *dir)))
                    {
                        let pkg_manifest = dir.join("package.json");
                        if fs::symlink_metadata(repo_root.join(&pkg_manifest))
                            .is_ok_and(|meta| meta.is_file())
                        {
                            manifests.push(
                                pkg_manifest
                                    .into_os_string()
                                    .into_string()
                                    .expect("UTF-8 source path"),
                            );
                        }
                        if dir.as_os_str().is_empty()
                            && fs::symlink_metadata(repo_root.join("pnpm-workspace.yaml"))
                                .is_ok_and(|meta| meta.is_file())
                        {
                            manifests.push("pnpm-workspace.yaml".to_owned());
                        }
                        if let Ok(entries) = fs::read_dir(repo_root.join(dir)) {
                            let mut tsconfigs: Vec<String> = entries
                                .filter_map(Result::ok)
                                .filter_map(|entry| {
                                    let file_name = entry.file_name();
                                    let name = file_name.to_str()?;
                                    if !is_ts_config_filename(name) {
                                        return None;
                                    }
                                    entry.file_type().ok().filter(|ft| ft.is_file())?;
                                    dir.join(name).into_os_string().into_string().ok()
                                })
                                .collect();
                            tsconfigs.sort();
                            manifests.extend(tsconfigs);
                        }
                    }
                }
                Some(LanguageId::Go) => {
                    for name in ["go.mod", "go.work"] {
                        for dir in path
                            .ancestors()
                            .skip(1)
                            .take_while(|dir| visited.insert((name, *dir)))
                        {
                            let manifest = dir.join(name);
                            if fs::symlink_metadata(repo_root.join(&manifest))
                                .is_ok_and(|meta| meta.is_file())
                            {
                                manifests.push(
                                    manifest
                                        .into_os_string()
                                        .into_string()
                                        .expect("UTF-8 source path"),
                                );
                            }
                        }
                    }
                }
                Some(LanguageId::Python) => {
                    for dir in path
                        .ancestors()
                        .skip(1)
                        .take_while(|dir| visited.insert(("pyproject.toml", *dir)))
                    {
                        let manifest = dir.join("pyproject.toml");
                        if fs::symlink_metadata(repo_root.join(&manifest))
                            .is_ok_and(|meta| meta.is_file())
                        {
                            manifests.push(
                                manifest
                                    .into_os_string()
                                    .into_string()
                                    .expect("UTF-8 source path"),
                            );
                        }
                    }
                }
                Some(LanguageId::Zig) => {
                    for dir in path
                        .ancestors()
                        .skip(1)
                        .take_while(|dir| visited.insert(("build.zig.zon", *dir)))
                    {
                        let manifest = dir.join("build.zig.zon");
                        if fs::symlink_metadata(repo_root.join(&manifest))
                            .is_ok_and(|meta| meta.is_file())
                        {
                            manifests.push(
                                manifest
                                    .into_os_string()
                                    .into_string()
                                    .expect("UTF-8 source path"),
                            );
                        }
                    }
                }
                _ => continue,
            }
        }
        files.extend(manifests);
        files
    }

    fn insert_discovered_file(&mut self, file: &str, source: &str, ignore_set: &CompiledGlobSet) {
        if !ignore_set.is_match(file) || manifest_name(file).is_some() {
            self.insert(file, source);
        } else {
            self.insert_verification_only(file, source);
        }
    }

    fn insert_manifest(&mut self, file: &str, source: &str) -> bool {
        let dir = file.rsplit_once('/').map_or("", |(dir, _)| dir);
        match manifest_name(file) {
            Some("package.json") => self.insert_package_json(file, source),
            Some("pnpm-workspace.yaml") => {
                if !file.contains('/') {
                    self.pnpm_workspace_globs = Some(parse_pnpm_workspace_packages(source));
                    self.ts_resolver.take();
                }
            }
            Some("go.mod") => {
                self.go_modules
                    .insert(dir.to_owned(), go::GoManifest::parse(source));
            }
            Some("go.work") => {
                self.go_workspaces
                    .insert(dir.to_owned(), go::GoWork::parse(source));
            }
            Some("pyproject.toml") => {
                self.python_projects.insert(dir.to_owned());
                self.python_providers.take();
            }
            Some("build.zig.zon") => {
                self.zig_packages
                    .insert(dir.to_owned(), zig::ZigZonManifest::parse(source));
            }
            Some(name) if is_ts_config_filename(name) => {
                self.ts_configs.insert(file.to_owned(), source.to_owned());
                self.ts_resolver.take();
            }
            _ => return false,
        }
        true
    }

    pub(crate) fn go_module_for(&self, file: &str) -> Option<(&str, &go::GoManifest)> {
        nearest(&self.go_modules, file)
    }

    pub(crate) fn go_package_files<'a>(&'a self, dir: &'a str) -> impl Iterator<Item = &'a str> {
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        self.spans
            .by_file
            .range(prefix.clone()..)
            .map(|(file, _)| file.as_str())
            .take_while(move |file| file.starts_with(&prefix))
            .filter(move |file| {
                let (parent, name) = file.rsplit_once('/').unwrap_or(("", file));
                parent == dir && name.ends_with(".go") && !name.ends_with("_test.go")
            })
    }

    pub(crate) fn insert_package_json(&mut self, file: &str, source: &str) {
        let dir = file.rsplit_once('/').map_or("", |(dir, _)| dir);
        self.ts_package_manifests
            .insert(dir.to_owned(), TsPackageManifest::parse(source));
        self.ts_resolver.take();
    }

    /// True if both indexes observed identical TypeScript/JavaScript package and workspace manifests.
    #[must_use]
    pub fn has_same_ts_package_types(&self, other: &Self) -> bool {
        self.ts_package_manifests == other.ts_package_manifests
            && self.pnpm_workspace_globs == other.pnpm_workspace_globs
            && self.ts_configs == other.ts_configs
    }

    /// True if both indexes observed identical Go module and replacement routing metadata.
    #[must_use]
    pub fn has_same_go_modules(&self, other: &Self) -> bool {
        self.go_modules == other.go_modules
            && self.go_workspaces == other.go_workspaces
            && self.workspace_root == other.workspace_root
    }

    /// The `go.work` nearest above `file`, with its directory.
    pub(crate) fn go_workspace_for(&self, file: &str) -> Option<(&str, &go::GoWork)> {
        nearest(&self.go_workspaces, file)
    }

    /// The `go.mod` in `dir`, if any.
    pub(crate) fn go_module_at(&self, dir: &str) -> Option<&go::GoManifest> {
        self.go_modules.get(dir)
    }

    /// True if both indexes observed the same Python project roots.
    #[must_use]
    pub fn has_same_python_projects(&self, other: &Self) -> bool {
        self.python_projects == other.python_projects
    }

    /// The Python project directory enclosing `file`, the nearest one holding a `pyproject.toml`.
    pub(crate) fn python_project_for(&self, file: &str) -> Option<&str> {
        enclosing_dirs(file).find_map(|dir| self.python_projects.get(dir).map(String::as_str))
    }

    /// The `(project, root)` pairs whose root holds a top-level Python module or package named
    /// `name`, in path order.
    pub(crate) fn python_providers(&self, name: &str) -> impl Iterator<Item = (&str, &str)> {
        self.python_providers
            .get_or_init(|| python::project_providers(self))
            .get(name)
            .into_iter()
            .flatten()
            .map(|(project, root)| (project.as_str(), root.as_str()))
    }

    /// Every directory holding an indexed `pyproject.toml`, in path order; `""` is the root.
    pub fn python_projects(&self) -> impl Iterator<Item = &str> {
        self.python_projects.iter().map(String::as_str)
    }

    /// Whether `file` declares itself generated, as Go's `// Code generated ... DO NOT EDIT.`
    /// header does. A generated file is still owned, checked and anchorable.
    #[must_use]
    pub fn is_generated(&self, file: &str) -> bool {
        self.go_files
            .get(file)
            .is_some_and(|go_file| go_file.generated)
    }

    /// Every directory holding an indexed `go.mod` that names its module, with that module path,
    /// in path order; `""` is the root.
    pub fn go_modules(&self) -> impl Iterator<Item = (&str, &str)> {
        self.go_modules
            .iter()
            .filter_map(|(dir, manifest)| Some((dir.as_str(), manifest.module_path()?)))
    }

    /// True if both indexes observed identical `build.zig` and `build.zig.zon` manifests.
    #[must_use]
    pub fn has_same_zig_manifests(&self, other: &Self) -> bool {
        self.zig_builds == other.zig_builds && self.zig_packages == other.zig_packages
    }

    /// Every directory holding an indexed `build.zig.zon` that names its package, with that
    /// package name, in path order; `""` is the root.
    pub fn zig_packages(&self) -> impl Iterator<Item = (&str, &str)> {
        self.zig_packages
            .iter()
            .filter_map(|(dir, manifest)| Some((dir.as_str(), manifest.name.as_deref()?)))
    }

    pub(crate) fn zig_build_for(&self, file: &str) -> Option<(&str, &zig::ZigBuildManifest)> {
        nearest(&self.zig_builds, file)
    }

    pub(crate) fn zig_builds_above<'a>(
        &'a self,
        file: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a zig::ZigBuildManifest)> {
        enclosing_dirs(file).filter_map(|dir| {
            self.zig_builds
                .get_key_value(dir)
                .map(|(d, b)| (d.as_str(), b))
        })
    }

    pub(crate) fn zig_build_at(&self, dir: &str) -> Option<&zig::ZigBuildManifest> {
        self.zig_builds.get(dir)
    }

    pub(crate) fn zig_package_for(&self, file: &str) -> Option<(&str, &zig::ZigZonManifest)> {
        nearest(&self.zig_packages, file)
    }

    pub(crate) fn zig_packages_above<'a>(
        &'a self,
        file: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a zig::ZigZonManifest)> {
        enclosing_dirs(file).filter_map(|dir| {
            self.zig_packages
                .get_key_value(dir)
                .map(|(d, p)| (d.as_str(), p))
        })
    }

    pub(crate) fn file_is_esm_package(&self, file: &str) -> bool {
        nearest(&self.ts_package_manifests, file).is_some_and(|(_, manifest)| manifest.is_esm)
    }

    pub(crate) fn resolve_ts_workspace_specifier(
        &self,
        from_file: &str,
        specifier: &str,
        type_only: bool,
    ) -> Option<String> {
        if self.ts_package_manifests.is_empty()
            && self.ts_configs.is_empty()
            && self.pnpm_workspace_globs.is_none()
        {
            return None;
        }
        let resolver = self.ts_resolver.get_or_init(|| {
            let files = self
                .spans
                .by_file
                .keys()
                .chain(self.ts_modules.keys())
                .map(String::as_str);
            Arc::new(TsWorkspaceResolver::new(
                files,
                &self.ts_package_manifests,
                &self.ts_configs,
                self.pnpm_workspace_globs.as_deref(),
            ))
        });
        let resolved = resolver.resolve(from_file, specifier, type_only)?;
        (self.contains_file(&resolved) || self.ts_modules.contains_key(&resolved))
            .then_some(resolved)
    }

    /// Index source files and package metadata at a Git `revision` (e.g. `"HEAD"` or a commit SHA)
    /// directly in-process via `gix`.
    ///
    /// # Errors
    /// Returns an error if `revision` is invalid, `repo_root` is not inside a Git repository,
    /// or the revision/objects cannot be resolved.
    pub fn at_revision(repo_root: &Path, ignore_paths: &[String], revision: &str) -> Result<Self> {
        let rev = revision.trim();
        ensure!(
            !rev.is_empty() && !rev.starts_with('-'),
            "invalid Git revision `{revision}`"
        );

        let (repo, prefix) = discover_repo_and_prefix(repo_root)?;
        let mut index = Self::for_checkout(repo_root);

        let root_tree = repo
            .rev_parse_single(rev)
            .with_context(|| format!("resolving Git revision `{rev}`"))?
            .object()
            .with_context(|| format!("reading Git object for revision `{rev}`"))?
            .peel_to_tree()
            .with_context(|| format!("peeling Git revision `{rev}` to tree"))?;

        let target_tree = match prefix.as_deref() {
            Some(sub) if !sub.is_empty() => {
                let Some(entry) = root_tree
                    .lookup_entry_by_path(sub)
                    .with_context(|| format!("looking up `{sub}` in Git tree at `{rev}`"))?
                else {
                    return Ok(index);
                };
                if !entry.mode().is_tree() {
                    return Ok(index);
                }
                entry
                    .object()
                    .with_context(|| format!("reading subtree `{sub}` at `{rev}`"))?
                    .into_tree()
            }
            Some(_) | None => root_tree,
        };

        let records = target_tree
            .traverse()
            .breadthfirst
            .files()
            .with_context(|| format!("traversing Git tree at `{rev}`"))?;

        let mut entries: Vec<(gix::ObjectId, String)> = records
            .into_iter()
            .filter(|entry| entry.mode.is_blob())
            .filter_map(|entry| {
                let path = std::str::from_utf8(entry.filepath.as_ref()).ok()?;
                let norm = normalize_repo_path(path);
                (supported_source(norm.as_ref()) || manifest_name(norm.as_ref()).is_some())
                    .then(|| (entry.oid, norm.into_owned()))
            })
            .collect();
        if entries.is_empty() {
            return Ok(index);
        }
        entries.sort_by(|a, b| a.1.cmp(&b.1));

        let ignore_set = CompiledGlobSet::compile(ignore_paths);
        let mut blobs = Vec::with_capacity(entries.len());
        for (oid, file) in entries {
            let blob = repo
                .find_blob(oid)
                .with_context(|| format!("reading {file} blob at {rev}"))?;
            blobs.push((file, blob.data.clone()));
        }
        if blobs.len() <= 1 {
            for (file, data) in &blobs {
                index.insert_discovered_file(file, &String::from_utf8_lossy(data), &ignore_set);
            }
            return Ok(index);
        }
        let prepared: Vec<_> = blobs
            .par_iter()
            .filter_map(|(file, data)| {
                let source = String::from_utf8_lossy(data);
                prepare_discovered_file(file, &source, &ignore_set)
            })
            .collect();
        for item in prepared {
            index.insert_prepared(item, false);
        }
        Ok(index)
    }

    /// Parse and insert all production symbols, imports, labels, and verification functions.
    pub fn insert(&mut self, file: &str, source: &str) {
        let file = normalize_repo_path(file);
        if self.insert_manifest(file.as_ref(), source) || self.contains_file(file.as_ref()) {
            return;
        }
        self.remove_file(file.as_ref());
        self.index_source(file.into_owned(), source, true);
    }

    /// Index verification targets and import routing from an ignored file.
    /// Ignored files participate in re-export resolution without entering production coverage.
    pub fn insert_verification_only(&mut self, file: &str, source: &str) {
        let file = normalize_repo_path(file);
        if !self.insert_manifest(file.as_ref(), source)
            && !self.verification.items.by_file.contains_key(file.as_ref())
            && LanguageId::from_path(Path::new(file.as_ref())).is_some()
        {
            self.index_source(file.into_owned(), source, false);
        }
    }

    /// Replace a file's symbols and routing contributions, keeping its current production scope.
    /// A new source file is indexed in production scope. Package manifests update routing directly.
    pub fn replace_file(&mut self, file: &str, source: &str) {
        let file = normalize_repo_path(file);
        if self.insert_manifest(file.as_ref(), source) {
            return;
        }
        let production = self.contains_file(file.as_ref())
            || !self.verification.items.by_file.contains_key(file.as_ref());
        self.remove_file(file.as_ref());
        self.index_source(file.into_owned(), source, production);
    }

    /// Remove all contributions of a source file or package manifest.
    pub fn remove_file(&mut self, file: &str) {
        let file = normalize_repo_path(file);
        let file = file.as_ref();
        if let Some(name) = manifest_name(file) {
            let dir = file.rsplit_once('/').map_or("", |(dir, _)| dir);
            match name {
                "package.json" => {
                    self.ts_package_manifests.remove(dir);
                    self.ts_resolver.take();
                }
                "pnpm-workspace.yaml" => {
                    if !file.contains('/') {
                        self.pnpm_workspace_globs = None;
                        self.ts_resolver.take();
                    }
                }
                "go.mod" => {
                    self.go_modules.remove(dir);
                }
                "go.work" => {
                    self.go_workspaces.remove(dir);
                }
                "pyproject.toml" => {
                    self.python_projects.remove(dir);
                    self.python_providers.take();
                }
                "build.zig.zon" => {
                    self.zig_packages.remove(dir);
                }
                n if is_ts_config_filename(n) => {
                    self.ts_configs.remove(file);
                    self.ts_resolver.take();
                }
                _ => unreachable!("recognized manifest"),
            }
            return;
        }
        if let Some(spans) = self.spans.remove(file) {
            self.by_name.remove_spans(file, &spans);
        }
        if let Some(labels) = self.labels.remove(file) {
            for label in labels {
                self.labels_by_tag.remove(label.tag, file);
            }
        }
        if !self.verification.items.by_file.contains_key(file) {
            return;
        }
        self.verification.remove(file);
        if let Some(language) = LanguageId::from_path(Path::new(file)) {
            let count = self
                .language_counts
                .get_mut(&language)
                .expect("indexed language");
            *count -= 1;
            if *count == 0 {
                self.language_counts.remove(&language);
                self.indexed_languages.remove(&language);
            }
        }
        if let Some(facts) = self.rust_files.remove(file) {
            self.rust.remove(file, facts);
        }
        if self.ts_modules.remove(file).is_some() {
            self.ts_resolver.take();
        }
        if self.python_modules.remove(file).is_some() {
            self.python_providers.take();
        }
        self.go_files.remove(file);
        self.zig_files.remove(file);
        if file == "build.zig" || file.ends_with("/build.zig") {
            let dir = file.rsplit_once('/').map_or("", |(dir, _)| dir);
            self.zig_builds.remove(dir);
        }
        self.c_includes.remove(file);
    }

    fn insert_prepared(&mut self, prepared: PreparedInput, replace: bool) {
        match prepared {
            PreparedInput::Manifest { file, source } => {
                self.insert_manifest(&file, &source);
            }
            PreparedInput::Source(parsed) => {
                if replace {
                    self.remove_file(&parsed.file);
                } else if parsed.production {
                    if self.contains_file(&parsed.file) {
                        return;
                    }
                    self.remove_file(&parsed.file);
                } else if self.verification.items.by_file.contains_key(&parsed.file) {
                    return;
                }
                self.insert_parsed_source(*parsed);
            }
        }
    }

    fn index_source(&mut self, file: String, source: &str, production: bool) {
        let parsed = parse_source_file(file, source, production);
        self.insert_parsed_source(parsed);
    }

    fn insert_parsed_source(&mut self, parsed: ParsedSource) {
        let ParsedSource {
            file,
            language,
            production,
            spans,
            labels,
            ts_module,
            python_module,
            go_file,
            zig_file,
            zig_build,
            rust_facts,
            c_includes,
        } = parsed;
        if let Some(language) = language {
            self.indexed_languages.insert(language);
            *self.language_counts.entry(language).or_default() += 1;
        }
        if let Some(module) = ts_module {
            self.ts_modules.insert(file.clone(), module);
            self.ts_resolver.take();
        }
        if let Some(module) = python_module {
            self.python_modules.insert(file.clone(), module);
            self.python_providers.take();
        }
        if let Some(go_file) = go_file {
            self.go_files.insert(file.clone(), go_file);
        }
        if let Some(zig_file) = zig_file {
            self.zig_files.insert(file.clone(), zig_file);
        }
        if let Some(zig_build) = zig_build {
            let dir = file.rsplit_once('/').map_or("", |(dir, _)| dir);
            self.zig_builds.insert(dir.to_owned(), zig_build);
        }
        if let Some(facts) = rust_facts {
            self.rust.insert(&file, &facts);
            self.rust_files.insert(file.clone(), facts);
        }
        if let Some(includes) = c_includes {
            self.c_includes.insert(file.clone(), includes);
        }
        self.verification.insert_spans(&file, &spans, !production);
        if production {
            self.by_name.insert_spans(&file, &spans);
            for (position, label) in labels.iter().enumerate() {
                self.labels_by_tag
                    .insert(label.tag.clone(), &file, position);
            }
            self.spans.insert(file.clone(), spans);
            self.labels.insert(file, labels);
        }
    }

    /// Whether any supported source file was indexed.
    #[must_use]
    pub fn has_source(&self) -> bool {
        !self.indexed_languages.is_empty()
    }

    /// Distinct built-in languages indexed across the repository.
    #[must_use]
    pub const fn indexed_languages(&self) -> &BTreeSet<LanguageId> {
        &self.indexed_languages
    }

    /// Repository-relative paths of files parsed into this index (eligible, non-ignored source
    /// files only).
    ///
    /// This is not the set of repository files: assets with no language adapter, and files that
    /// are ignored for analysis, are absent. Ownership globs, directory ownership, and path
    /// resolution need the full set, which `BoundWorkspace::repo_files` provides.
    pub fn parsed_files(&self) -> impl Iterator<Item = &str> {
        self.spans.by_file.keys().map(String::as_str)
    }

    /// Maximum 1-based ending line number observed per indexed production file.
    #[must_use]
    pub fn file_line_counts(&self) -> BTreeMap<&str, usize> {
        self.spans
            .by_file
            .iter()
            .filter_map(|(file, spans)| {
                let max_line = spans.iter().map(SymbolSpan::end_line).max()?;
                Some((file.as_str(), max_line))
            })
            .collect()
    }

    /// True iff repository-relative `file` (normalized) is in the indexed production file set.
    #[must_use]
    pub fn contains_file(&self, file: &str) -> bool {
        let norm = normalize_repo_path(file);
        self.spans.by_file.contains_key(norm.as_ref())
    }

    /// Cached Rust source files mapped to `module_path`.
    #[must_use]
    pub(crate) fn rust_files_for_module(&self, module_path: &str) -> Option<&[String]> {
        routing_row(&self.rust.files_by_module, module_path, |out, values| {
            out.extend_from_slice(values)
        })
        .map(Vec::as_slice)
    }

    /// Cached Rust workspace crate root module paths (e.g. `"crates::ael-mcp::src"`) for
    /// `crate_ident` (e.g. `"ael_mcp"`).
    #[must_use]
    pub(crate) fn rust_crate_roots_for(&self, crate_ident: &str) -> Option<&[String]> {
        routing_row(&self.rust.crate_roots, crate_ident, |out, roots| {
            for root in roots {
                if !out.contains(root) {
                    out.push(root.clone());
                }
            }
        })
        .map(Vec::as_slice)
    }

    /// True if `crate_root` (e.g. `"crate"` or `"crates::app::src"`) has a `lib.rs` target.
    #[must_use]
    pub(crate) fn rust_crate_has_lib(&self, crate_root: &str) -> bool {
        self.rust.has_lib_root.contains_key(crate_root)
    }

    /// Effective Cargo target scope for a Rust source file, using `mod <name>;` declarations in
    /// `lib.rs` / `main.rs` so a binary-only submodule (`mod worker;` in `main.rs`) resolves
    /// `crate::` against `main.rs` rather than a sibling `lib.rs`.
    #[must_use]
    pub(crate) fn rust_effective_target_scope(&self, file: &str) -> RustTargetScope {
        let base = RustTargetScope::for_file(file);
        if base != RustTargetScope::Shared {
            return base;
        }
        let file_mod = rust::rust_module(Path::new(file));
        let crate_root = rust::rust_crate_root_for(&file_mod);
        let logical = rust::logical_rust_module_key(&file_mod);
        let Some(top_child) = logical
            .strip_prefix(crate_root)
            .and_then(|s| s.strip_prefix("::"))
            .and_then(|s| s.split("::").next())
        else {
            return RustTargetScope::Shared;
        };
        let declares = |scope| {
            routing_row(
                &self.rust.root_mod_decls,
                &(crate_root.to_string(), scope),
                union,
            )
            .is_some_and(|decls| decls.contains(top_child))
        };
        let in_lib = declares(RustTargetScope::Lib);
        let in_bin = declares(RustTargetScope::Bin);
        match (in_lib, in_bin) {
            (true, false) => RustTargetScope::Lib,
            (false, true) => RustTargetScope::Bin,
            _ => RustTargetScope::Shared,
        }
    }

    /// Identifiers referenced in production code of `file` (populated only for files with a
    /// wildcard `use ...::*;` import).
    #[must_use]
    pub(crate) fn rust_file_idents(&self, file: &str) -> Option<&BTreeSet<String>> {
        self.rust_files.get(file)?.file_idents.get(file)
    }

    /// Outwardly re-exported item names directly bound in `logical_module`.
    #[must_use]
    pub(crate) fn rust_reexport_names_in(&self, logical_module: &str) -> Option<&BTreeSet<String>> {
        routing_row(&self.rust.reexport_names_by_mod, logical_module, union)
    }

    /// True if `logical_module` exists as a known Rust module (including ignored directory barrels
    /// such as `src/tx/mod.rs` or ancestor directories of indexed submodules).
    #[must_use]
    pub(crate) fn rust_has_routing_module(&self, logical_module: &str) -> bool {
        self.rust.routing_modules.contains_key(logical_module)
    }

    /// True if `parent_logical_module` declares an inline `mod <child> { ... }` (including in
    /// ignored barrel files).
    #[must_use]
    pub(crate) fn rust_has_inline_module(&self, parent_logical_module: &str, child: &str) -> bool {
        routing_row(&self.rust.inline_modules, parent_logical_module, union)
            .is_some_and(|children| children.contains(child))
    }

    /// Cargo target scopes that declare concrete item `name` directly in `logical_module`
    /// (including ignored barrel files, so local items always take precedence over glob re-exports).
    #[must_use]
    pub(crate) fn rust_routing_decl_scopes(
        &self,
        logical_module: &str,
        name: &str,
    ) -> Option<&BTreeSet<RustTargetScope>> {
        routing_row(
            &self.rust.routing_decls,
            &(logical_module.to_string(), name.to_string()),
            union,
        )
    }

    /// Named Rust `use` / `pub use` bindings in `logical_module` for `name`.
    #[must_use]
    pub(crate) fn rust_bindings_for(
        &self,
        logical_module: &str,
        name: &str,
    ) -> Option<&[RustBindingEntry]> {
        routing_row(
            &self.rust.bindings,
            &(logical_module.to_string(), name.to_string()),
            |out, values| out.extend_from_slice(values),
        )
        .map(Vec::as_slice)
    }

    /// Glob Rust `use foo::*;` / `pub use foo::*;` bindings in `logical_module`.
    #[must_use]
    pub(crate) fn rust_globs_for(&self, logical_module: &str) -> Option<&[RustBindingEntry]> {
        routing_row(&self.rust.globs, logical_module, |out, values| {
            out.extend_from_slice(values)
        })
        .map(Vec::as_slice)
    }

    /// All spans for a repository-relative file.
    #[must_use]
    pub fn file(&self, path: &str) -> &[SymbolSpan] {
        let norm = normalize_repo_path(path);
        self.spans.file(norm.as_ref())
    }

    /// All import spans for a repository-relative file.
    pub fn file_imports(&self, path: &str) -> impl Iterator<Item = &SymbolSpan> {
        self.file(path).iter().filter(|span| span.is_import())
    }

    /// All production source spans, including imports and file module declarations.
    #[must_use]
    pub fn spans(&self) -> &[SymbolSpan] {
        self.spans.all()
    }

    /// All repo-wide verification function spans (including tests under ignored production paths).
    #[must_use]
    pub fn verification_spans(&self) -> &[SymbolSpan] {
        self.verification.spans()
    }

    /// Repo-wide verification callables indexed for a particular file.
    #[must_use]
    pub fn file_verification_spans(&self, path: &str) -> &[SymbolSpan] {
        self.verification
            .items
            .file(normalize_repo_path(path).as_ref())
    }

    /// Import spans indexed for a verification-only (non-production) file, for discovering
    /// test-to-production import links.
    #[must_use]
    pub fn file_verification_imports(&self, path: &str) -> &[SymbolSpan] {
        self.verification
            .imports
            .file(normalize_repo_path(path).as_ref())
    }

    /// Files in the verification index, including those outside production ownership.
    pub fn verification_files(&self) -> impl Iterator<Item = &str> {
        self.verification.items.by_file.keys().map(String::as_str)
    }

    /// All `@ael-label <tag>` spans extracted from production in-scope files.
    #[must_use]
    pub fn labels(&self) -> &[LabelSpan] {
        self.labels.all()
    }

    /// `@ael-label <tag>` spans for a repository-relative file.
    #[must_use]
    pub fn file_labels(&self, path: &str) -> &[LabelSpan] {
        let norm = normalize_repo_path(path);
        self.labels.file(norm.as_ref())
    }

    /// Resolve an `impl.label("<tag>")` target literally (never splitting on `#`), scoped to
    /// `scoped_files` when non-empty, else repo-wide.
    #[must_use]
    pub fn resolve_label(&self, scoped_files: &BTreeSet<String>, tag: &str) -> Vec<&LabelSpan> {
        if !scoped_files.is_empty() {
            let mut matches = Vec::new();
            for file in scoped_files {
                for label in self.file_labels(file) {
                    if label.tag == tag {
                        matches.push(label);
                    }
                }
            }
            return matches;
        }
        self.labels_by_tag.resolve(tag, &self.labels).collect()
    }

    /// All production declarations matching a canonical or short anchor name.
    pub fn resolve(&self, anchor: &str) -> impl Iterator<Item = &SymbolSpan> {
        let key = canonicalize_dot_lookup_key(anchor);
        matching_anchor(self.by_name.resolve(key.as_ref(), &self.spans), anchor).into_iter()
    }

    /// Structurally resolve a verification target repo-wide with optional explicit file path.
    #[must_use]
    pub fn resolve_verification_target_in(
        &self,
        file: Option<&str>,
        name: &str,
    ) -> Vec<&SymbolSpan> {
        self.verification.resolve_in(file, name)
    }

    /// Resolve a code anchor (`file#symbol` or symbol name), scoped to `owned_files` when
    /// non-empty (falling back to repo-wide resolution only when no component owns globs).
    #[must_use]
    pub fn resolve_scoped(&self, owned_files: &BTreeSet<String>, anchor: &str) -> Vec<&SymbolSpan> {
        match AnchorTarget::parse(anchor) {
            AnchorTarget::FileScoped { file, name } => {
                self.resolve_scoped_in(owned_files, Some(file), name)
            }
            AnchorTarget::Unscoped(sym) => self.resolve_scoped_in(owned_files, None, sym),
        }
    }

    /// Structurally resolve a symbol anchor with an optional explicit file path.
    ///
    /// When `file` is `Some(path)`, looks up `sym` directly in that file (ignoring `owned_files`).
    /// When `file` is `None`, scopes resolution to `owned_files` when non-empty, falling back to
    /// repo-wide resolution only when `owned_files` is empty.
    #[must_use]
    pub fn resolve_scoped_in(
        &self,
        owned_files: &BTreeSet<String>,
        file: Option<&str>,
        sym: &str,
    ) -> Vec<&SymbolSpan> {
        if let Some(file) = file {
            return matching_anchor(self.file(file).iter(), sym);
        }
        self.resolve(sym)
            .filter(|span| owned_files.is_empty() || owned_files.contains(span.file.as_str()))
            .collect()
    }

    /// Resolve an import `SymbolSpan` to [`ResolvedImportTarget`] entries carrying optional first
    /// re-export hop coordinates (`(file, line)`) for diagnostic explanations.
    #[must_use]
    pub fn resolve_import_targets_detailed(&self, span: &SymbolSpan) -> Vec<ResolvedImportTarget> {
        self.resolve_import(span).files
    }

    /// The names a Go or Python import reads from what it imports: `pkg.Name` and the type
    /// `pkg.T` in Go; in Python the names `from m import a` binds, or the attributes read from
    /// the module `import m` binds. `None` when the import can read any name (a dot or star
    /// import, a module object used whole) or its language does not track names.
    #[must_use]
    pub fn import_names(&self, span: &SymbolSpan) -> Option<BTreeSet<String>> {
        let import = span.import_ref()?;
        match import {
            ImportRef::PythonModule(_) => python::import_names(self, span),
            ImportRef::GoPackage(path) => {
                let ctx = ImportResolveCtx {
                    from_file: span.file.as_str(),
                    module_path: &span.module_path,
                    index: self,
                };
                let lang = language_for_id(LanguageId::Go);
                let targets = lang.resolve_import_detailed(&ctx, import);
                go::import_names(self, &span.file, path, &targets)
            }
            ImportRef::ZigImport(_) => zig::import_names(self, span),
            _ => None,
        }
    }

    /// Resolve workspace and external destinations, retaining the first forwarding hop.
    #[must_use]
    pub fn resolve_import(&self, span: &SymbolSpan) -> ImportResolution {
        let Some(import_ref) = span.import_ref() else {
            return ImportResolution::default();
        };
        let ctx = ImportResolveCtx {
            from_file: span.file.as_str(),
            module_path: &span.module_path,
            index: self,
        };
        match import_ref {
            ImportRef::PythonModule(import) => return python::resolve_span(&ctx, import, span),
            ImportRef::RelativePath { .. } | ImportRef::TypeScriptPath { .. } => {
                return typescript::resolve_request(&ctx, import_ref);
            }
            ImportRef::CHeader(header) => {
                let mut res = c::resolve_includes(&ctx, header);
                if res.files.is_empty()
                    && res.external.is_empty()
                    && LanguageId::from_path(Path::new(ctx.from_file)) == Some(LanguageId::Zig)
                    && let CHeader::Local { path } = header
                {
                    res.add(
                        ImportDestination::External(ExternalImport::CHeader(path.clone())),
                        None,
                    );
                }
                return res;
            }
            ImportRef::ZigImport(zig) => return zig::resolve_span(&ctx, zig, span),
            ImportRef::RustPath(_) | ImportRef::GoPackage(_) => {}
        }

        let lang = language_for_id(import_ref.language_id());
        let mut resolution = ImportResolution {
            files: lang.resolve_import_detailed(&ctx, import_ref),
            ..ImportResolution::default()
        };
        if let ImportRef::GoPackage(path) = import_ref
            && let Some(names) = go::import_names(self, &span.file, path, &resolution.files)
        {
            for target in &resolution.files {
                resolution.names.insert(target.file.clone(), names.clone());
            }
        }
        if resolution.files.is_empty() {
            let external = match import_ref {
                ImportRef::RustPath(raw) => self.external_rust_crate(span, raw),
                ImportRef::GoPackage(path) => Some(ExternalImport::GoPackage(path.clone())),
                _ => unreachable!("resolved by the owning language"),
            };
            if let Some(import) = external {
                resolution.add(ImportDestination::External(import), None);
            }
        }
        resolution
    }

    fn external_rust_crate(&self, span: &SymbolSpan, raw: &str) -> Option<ExternalImport> {
        let root = raw.trim_start_matches("::").split("::").next().unwrap();
        if matches!(
            root,
            "" | "crate" | "self" | "super" | "std" | "core" | "alloc"
        ) || (!raw.starts_with("::")
            && self.file(span.file.as_str()).iter().any(|local| {
                local.kind() == SymbolKind::Module
                    && local.module_path.rsplit_once("::")
                        == Some((span.module_path.as_str(), root))
            }))
        {
            return None;
        }
        Some(ExternalImport::RustCrate(root.to_owned()))
    }

    /// Resolve an import `SymbolSpan` to the repo-relative target file(s) it references in this
    /// index, delegating uniformly to the owning language's [`crate::langs::LanguageSpec::resolve_import`].
    #[must_use]
    pub fn resolve_import_targets(&self, span: &SymbolSpan) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for target in self.resolve_import_targets_detailed(span) {
            if seen.insert(target.file.clone()) {
                out.push(target.file);
            }
        }
        out
    }
}

impl RustFileRouting {
    fn extract(norm: &str, source: &str, spans: &[SymbolSpan], include_module_file: bool) -> Self {
        let mut facts = Self::default();
        let path = Path::new(norm);
        let file_module = rust::rust_module(path);
        let target_scope = RustTargetScope::for_file(norm);
        let crate_root = rust::rust_crate_root_for(&file_module);
        if target_scope == RustTargetScope::Lib {
            facts.has_lib_root.insert(crate_root.to_string(), ());
        }
        if matches!(target_scope, RustTargetScope::Lib | RustTargetScope::Bin) {
            let mods = rust::extract_rust_external_mod_decls(source);
            if !mods.is_empty() {
                facts
                    .root_mod_decls
                    .entry((crate_root.to_string(), target_scope))
                    .or_default()
                    .extend(mods);
            }
        }
        if spans.iter().any(|s| {
            matches!(
                s.import_ref(),
                Some(ImportRef::RustPath(p)) if p.ends_with("::*")
            )
        }) {
            let idents = rust::extract_rust_used_idents(source);
            if !idents.is_empty() {
                facts.file_idents.insert(norm.to_string(), idents);
            }
        }
        if let Some((crate_ident, crate_root)) = rust::workspace_crate_ident_and_root(&file_module)
        {
            let roots = facts.crate_roots.entry(crate_ident).or_default();
            if !roots.iter().any(|existing| existing == crate_root) {
                roots.push(crate_root.to_string());
            }
        }
        let logical_file_mod = rust::logical_rust_module_key(&file_module);
        let mut cur_mod = logical_file_mod.as_str();
        while !cur_mod.is_empty() {
            facts.routing_modules.insert(cur_mod.to_string(), ());
            let Some((parent, _)) = cur_mod.rsplit_once("::") else {
                break;
            };
            cur_mod = parent;
        }
        if include_module_file {
            let files = facts
                .files_by_module
                .entry(file_module.clone())
                .or_default();
            if !files.iter().any(|existing| existing == norm) {
                files.push(norm.to_string());
            }
        }

        for span in spans {
            if span.as_decl().is_some() && !span.qualified.contains("::") {
                let logical_owner = rust::logical_rust_module_key(&span.module_path);
                facts
                    .routing_decls
                    .entry((logical_owner, span.name.clone()))
                    .or_default()
                    .insert(target_scope);
            }
            if span.is_module() && span.qualified != file_module {
                let logical_mod = rust::logical_rust_module_key(&span.qualified);
                if let Some((parent, child)) = logical_mod.rsplit_once("::") {
                    facts
                        .inline_modules
                        .entry(parent.to_string())
                        .or_default()
                        .insert(child.to_string());
                }
            }
            let Some(ImportRef::RustPath(raw_target)) = span.import_ref() else {
                continue;
            };
            let Some(binding) = span.import_binding() else {
                continue;
            };
            let Some(local_name) = binding.local_name.as_deref() else {
                continue;
            };
            let logical_owner = rust::logical_rust_module_key(&span.module_path);
            let entry = RustBindingEntry {
                target_scope,
                source_module: span.module_path.clone(),
                raw_target: raw_target.clone(),
                from_file: norm.to_string(),
                line: span.start_line(),
                is_reexport: binding.is_reexport,
            };
            if local_name == "*" {
                facts.globs.entry(logical_owner).or_default().push(entry);
            } else {
                if binding.is_reexport {
                    facts
                        .reexport_names_by_mod
                        .entry(logical_owner.clone())
                        .or_default()
                        .insert(local_name.to_string());
                }
                facts
                    .bindings
                    .entry((logical_owner, local_name.to_string()))
                    .or_default()
                    .push(entry);
            }
        }
        facts
    }
}

/// The directories enclosing `file`, nearest first, ending with the repository root, `""`.
fn enclosing_dirs(file: &str) -> impl Iterator<Item = &str> {
    Path::new(file)
        .ancestors()
        .skip(1)
        .map(|dir| dir.to_str().unwrap())
}

/// The entry of `by_dir` nearest above `file`, with its directory.
fn nearest<'a, T>(by_dir: &'a BTreeMap<String, T>, file: &str) -> Option<(&'a str, &'a T)> {
    enclosing_dirs(file)
        .find_map(|dir| by_dir.get_key_value(dir))
        .map(|(dir, value)| (dir.as_str(), value))
}

fn is_ts_config_filename(name: &str) -> bool {
    name == "jsconfig.json" || (name.starts_with("tsconfig") && name.ends_with(".json"))
}

fn manifest_name(file: &str) -> Option<&str> {
    if file.split('/').any(|part| EXCLUDED_DIRS.contains(&part)) {
        return None;
    }
    let name = file.rsplit('/').next()?;
    (matches!(
        name,
        "package.json"
            | "go.mod"
            | "go.work"
            | "pyproject.toml"
            | "pnpm-workspace.yaml"
            | "build.zig.zon"
    ) || is_ts_config_filename(name))
    .then_some(name)
}

/// The spans `anchor` names. A name through a module path wins; package names
/// ([`SymbolSpan::matches_package_anchor`]) apply only when none matches, so adding them never
/// changes what an existing anchor resolves to.
fn matching_anchor<'a>(
    spans: impl IntoIterator<Item = &'a SymbolSpan>,
    anchor: &str,
) -> Vec<&'a SymbolSpan> {
    let candidates: Vec<&SymbolSpan> = spans.into_iter().collect();
    let direct: Vec<&SymbolSpan> = candidates
        .iter()
        .copied()
        .filter(|span| span.matches_anchor(anchor))
        .collect();
    if !direct.is_empty() {
        return direct;
    }
    candidates
        .into_iter()
        .filter(|span| span.matches_package_anchor(anchor))
        .collect()
}

fn canonicalize_dot_lookup_key(key: &str) -> Cow<'_, str> {
    if key.contains('.') {
        Cow::Owned(key.replace('.', "::"))
    } else {
        Cow::Borrowed(key)
    }
}

fn span_names(span: &SymbolSpan) -> impl Iterator<Item = String> {
    span.anchor_suffixes()
        .into_iter()
        .map(|key| canonicalize_dot_lookup_key(&key).into_owned())
}

enum PreparedInput {
    Manifest { file: String, source: String },
    Source(Box<ParsedSource>),
}

struct ParsedSource {
    file: String,
    language: Option<LanguageId>,
    production: bool,
    spans: Vec<SymbolSpan>,
    labels: Vec<LabelSpan>,
    ts_module: Option<TypeScriptModule>,
    python_module: Option<python::PythonModule>,
    go_file: Option<go::GoFile>,
    zig_file: Option<zig::ZigFile>,
    zig_build: Option<zig::ZigBuildManifest>,
    rust_facts: Option<RustFileRouting>,
    c_includes: Option<Vec<c::Include>>,
}

fn prepare_discovered_file(
    file: &str,
    source: &str,
    ignore_set: &CompiledGlobSet,
) -> Option<PreparedInput> {
    prepare_with_scope(file, source, !ignore_set.is_match(file))
}

fn prepare_with_scope(file: &str, source: &str, production: bool) -> Option<PreparedInput> {
    let norm = normalize_repo_path(file);
    if manifest_name(norm.as_ref()).is_some() {
        return Some(PreparedInput::Manifest {
            file: norm.into_owned(),
            source: source.to_owned(),
        });
    }
    if !production && LanguageId::from_path(Path::new(norm.as_ref())).is_none() {
        return None;
    }
    Some(PreparedInput::Source(Box::new(parse_source_file(
        norm.into_owned(),
        source,
        production,
    ))))
}

fn parse_source_file(file: String, source: &str, production: bool) -> ParsedSource {
    let path = Path::new(&file);
    let language = LanguageId::from_path(path);
    let mut ts_module = None;
    let mut python_module = None;
    let mut go_file = None;
    let mut zig_file = None;
    let mut zig_build = None;
    let (spans, labels) = match language {
        Some(LanguageId::TypeScript) => {
            let (spans, labels, module) =
                TypeScriptLang::extract_indexed(&file, source, production);
            ts_module = Some(module);
            (spans, labels)
        }
        Some(LanguageId::Python) => {
            let (spans, labels, module) = python::PythonLang::extract_indexed(path, source);
            python_module = Some(module);
            (spans, labels)
        }
        Some(LanguageId::Go) => {
            let (spans, labels, file) = go::GoLang::extract_indexed(path, source, production);
            go_file = Some(file);
            (spans, labels)
        }
        Some(LanguageId::Zig) => {
            let (spans, labels, file, build) =
                zig::ZigLang::extract_indexed(path, source, production);
            zig_file = Some(file);
            zig_build = build;
            (spans, labels)
        }
        _ if production => extract_file(path, source),
        _ => (extract_symbols(path, source), Vec::new()),
    };
    let rust_facts = (language == Some(LanguageId::Rust))
        .then(|| RustFileRouting::extract(&file, source, &spans, production));
    let c_includes = (language == Some(LanguageId::C)).then(|| c::includes(&spans));
    ParsedSource {
        file,
        language,
        production,
        spans,
        labels,
        ts_module,
        python_module,
        go_file,
        zig_file,
        zig_build,
        rust_facts,
        c_includes,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use ael_testkit::TestRepo;
    use gix::objs::tree::EntryKind;

    use super::*;

    fn commit_entries(repo: &gix::Repository, entries: &[(&str, EntryKind, &[u8])]) {
        let mut editor = repo.empty_tree().edit().unwrap();
        for (path, kind, content) in entries {
            let blob = repo.write_blob(*content).unwrap().detach();
            editor.upsert(*path, *kind, blob).unwrap();
        }
        let tree_id = editor.write().unwrap().detach();
        let parents: Vec<gix::ObjectId> = repo
            .head_commit()
            .ok()
            .map(|c| c.id().detach())
            .into_iter()
            .collect();
        let sig = gix::actor::SignatureRef {
            name: "test".into(),
            email: "test@example.com".into(),
            time: "1700000000 +0000",
        };
        repo.commit_as(sig, sig, "HEAD", "commit", tree_id, parents)
            .unwrap();
    }

    #[test]
    fn at_revision_resolves_tags_oids_subdirs_special_names_and_skips_non_blobs() {
        let mut repo = TestRepo::new();
        let c1 = repo.commit_blobs(
            &[
                ("src/lib.rs", b"pub fn v1_only() {}\n"),
                ("tests/t.rs", b"pub fn test_v1() {}\n"),
            ],
            "v1",
        );
        repo.annotated_tag("v1.0", "release v1.0");

        let gix_repo = gix::open(repo.root()).unwrap();
        commit_entries(
            &gix_repo,
            &[
                (
                    "src/lib.rs",
                    EntryKind::BlobExecutable,
                    b"pub fn v2_only() {}\n",
                ),
                (
                    "src/weird \"name\"\nfile.rs",
                    EntryKind::Blob,
                    b"pub fn weird_name_fn() {}\n",
                ),
                ("src/invalid_utf8.rs", EntryKind::Blob, b"\xff\xfe\xfd"),
                (
                    "src/link.rs",
                    EntryKind::Link,
                    b"pub fn symlink_should_not_index() {}",
                ),
                (
                    "crates/sub/src/m.rs",
                    EntryKind::Blob,
                    b"pub fn sub_fn() {}\n",
                ),
            ],
        );

        let root = repo.root();

        // Annotated tag peels cleanly and respects ignore_paths vs VerificationIndex.
        let at_tag = SymbolIndex::at_revision(root, &["tests/**".to_string()], "v1.0").unwrap();
        assert_eq!(at_tag.resolve("v1_only").count(), 1);
        assert_eq!(at_tag.resolve("v2_only").count(), 0);
        assert!(!at_tag.contains_file("tests/t.rs"));
        assert_eq!(
            at_tag.resolve_verification_target_in(None, "test_v1").len(),
            1
        );

        // HEAD~1, full OID, and short OID all resolve c1.
        for spec in ["HEAD~1", c1.as_str(), &c1[..8]] {
            let idx = SymbolIndex::at_revision(root, &[], spec).unwrap();
            assert_eq!(idx.resolve("v1_only").count(), 1, "spec={spec}");
            assert_eq!(idx.resolve("v2_only").count(), 0, "spec={spec}");
        }

        // HEAD handles executable blobs, newlines/quotes/spaces in filenames, decodes non-UTF-8
        // lossily, and skips symlinks.
        let at_head = SymbolIndex::at_revision(root, &[], "HEAD").unwrap();
        assert_eq!(at_head.resolve("v2_only").count(), 1);
        assert_eq!(at_head.resolve("weird_name_fn").count(), 1);
        assert_eq!(at_head.resolve("symlink_should_not_index").count(), 0);
        assert!(at_head.contains_file("src/invalid_utf8.rs"));
        assert!(!at_head.contains_file("src/link.rs"));

        // Subdirectory scoping: present at HEAD, absent at HEAD~1.
        let sub_dir = repo.path("crates/sub");
        fs::create_dir_all(&sub_dir).unwrap();
        let sub_head = SymbolIndex::at_revision(&sub_dir, &[], "HEAD").unwrap();
        assert!(sub_head.contains_file("src/m.rs"));
        assert!(!sub_head.contains_file("src/lib.rs"));
        assert_eq!(sub_head.resolve("sub_fn").count(), 1);
        assert!(
            !SymbolIndex::at_revision(&sub_dir, &[], "HEAD~1")
                .unwrap()
                .has_source()
        );

        // Invalid revision and non-Git directory produce errors.
        assert!(SymbolIndex::at_revision(root, &[], "does-not-exist").is_err());
        assert!(SymbolIndex::at_revision(root, &[], "   ").is_err());
        let err = SymbolIndex::at_revision(root, &[], "--exec=evil").unwrap_err();
        assert!(err.to_string().contains("invalid Git revision"));
        let non_git = TestRepo::non_git();
        assert!(SymbolIndex::at_revision(non_git.root(), &[], "HEAD").is_err());
    }

    #[test]
    fn at_revision_supports_bare_repo_and_errors_when_non_bare_prefix_cannot_be_derived() {
        // Bare repository (`repo.workdir().is_none()`) indexes `root_tree`.
        let bare_parent = TestRepo::non_git();
        let bare_dir = bare_parent.path("bare.git");
        let bare_repo = gix::init_bare(&bare_dir).unwrap();
        commit_entries(
            &bare_repo,
            &[("src/lib.rs", EntryKind::Blob, b"pub fn from_bare() {}\n")],
        );
        let bare_idx = SymbolIndex::at_revision(&bare_dir, &[], "HEAD").unwrap();
        assert_eq!(bare_idx.resolve("from_bare").count(), 1);

        // Non-bare repository whose `core.worktree` points elsewhere: passing the directory
        // holding `.git` lies outside `repo.workdir()`, so `at_revision` must error rather than
        // silently widening scope to `root_tree`.
        let mut host = TestRepo::new();
        host.commit_blobs(
            &[("src/lib.rs", b"pub fn should_not_leak() {}\n")],
            "initial",
        );
        let separate_worktree = TestRepo::non_git();
        let config_path = host.path(".git/config");
        let mut config = fs::read_to_string(&config_path).unwrap();
        config.push_str(&format!(
            "\n[core]\n\tworktree = {}\n",
            separate_worktree.root().display()
        ));
        fs::write(&config_path, config).unwrap();

        let err = SymbolIndex::at_revision(host.root(), &[], "HEAD").unwrap_err();
        assert!(
            err.to_string().contains("worktree-relative prefix"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn file_line_counts_reports_max_end_line_per_indexed_production_file() {
        let mut index = SymbolIndex::default();
        assert!(index.file_line_counts().is_empty());

        index.insert("src/empty.rs", "");
        index.insert(
            "src/lib.rs",
            "pub fn a() {}\n\npub fn b() {\n    let x = 1;\n}\n",
        );
        index.insert("app/main.py", "def run():\n    return 1\n");
        index.insert_verification_only("tests/t.rs", "fn test_it() {}\n\n\n");

        assert_eq!(
            index.file_line_counts(),
            BTreeMap::from([("app/main.py", 2), ("src/empty.rs", 1), ("src/lib.rs", 5)])
        );
    }

    #[test]
    fn non_utf8_source_files_are_indexed_lossily_in_worktree_and_git_revision() {
        let content = b"/* caf\xe9 */\nint answer(void) { return 42; }\n";

        let worktree = TestRepo::non_git();
        worktree.write_bytes("src/latin1.c", content);
        let live_idx = SymbolIndex::build(worktree.root(), &[]);
        assert!(live_idx.contains_file("src/latin1.c"));
        assert_eq!(live_idx.resolve("answer").count(), 1);
        assert_eq!(
            live_idx.indexed_languages(),
            &BTreeSet::from([LanguageId::C])
        );

        let mut git_repo = TestRepo::new();
        git_repo.commit_blobs(&[("src/latin1.c", content)], "latin1");
        let rev_idx = SymbolIndex::at_revision(git_repo.root(), &[], "HEAD").unwrap();
        assert!(rev_idx.contains_file("src/latin1.c"));
        assert_eq!(rev_idx.resolve("answer").count(), 1);
        assert_eq!(
            rev_idx.indexed_languages(),
            &BTreeSet::from([LanguageId::C])
        );
    }

    #[test]
    fn parallel_build_matches_sequential_insertion_across_languages() {
        let repo = TestRepo::new();
        let files = [
            ("src/lib.rs", "pub mod api;\npub fn boot() -> i32 { 1 }\n"),
            (
                "src/api.rs",
                "use crate::boot;\npub fn serve() -> i32 { boot() }\n",
            ),
            ("web/package.json", r#"{"type": "module"}"#),
            (
                "web/app.ts",
                "import { helper } from './util';\nexport function run() { return helper(); }\n",
            ),
            ("web/util.ts", "export function helper() { return 7; }\n"),
            (
                "py/app.py",
                "def compute(x: int) -> int:\n    return x + 1\n",
            ),
            (
                "c/core.c",
                "#include \"core.h\"\nint core_init(void) { return 0; }\n",
            ),
            ("c/core.h", "int core_init(void);\n"),
            (
                "tests/smoke.rs",
                "#[test]\nfn smoke_test() { assert_eq!(1, 1); }\n",
            ),
        ];
        for (path, body) in files {
            repo.write(path, body);
        }
        let ignores = vec!["tests/**".to_owned()];

        let parallel = SymbolIndex::build(repo.root(), &ignores);
        let mut sequential = SymbolIndex::for_checkout(repo.root());
        let ignore_set = CompiledGlobSet::compile(&ignores);
        for file in SymbolIndex::source_inputs(repo.root()) {
            if let Ok(bytes) = fs::read(repo.root().join(&file)) {
                sequential.insert_discovered_file(
                    &file,
                    &String::from_utf8_lossy(&bytes),
                    &ignore_set,
                );
            }
        }

        assert_eq!(
            parallel.parsed_files().collect::<Vec<_>>(),
            sequential.parsed_files().collect::<Vec<_>>()
        );
        assert_eq!(parallel.indexed_languages(), sequential.indexed_languages());
        assert_eq!(parallel.spans(), sequential.spans());
        assert_eq!(
            parallel.verification.spans(),
            sequential.verification.spans()
        );
        assert!(parallel.has_same_ts_package_types(&sequential));
        assert!(parallel.has_same_go_modules(&sequential));
    }
}
