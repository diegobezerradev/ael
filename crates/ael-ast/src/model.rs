//! Graph-agnostic symbol, import, label, language, and source-span data model.

use std::borrow::{Borrow, Cow};
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::num::NonZeroUsize;
use std::path::Path;
use std::str::FromStr;

use derive_more::{AsRef, Deref, Display};
use serde::Serialize;
use serde_with::DeserializeFromStr;
use tree_sitter::Node;

use crate::paths::normalize_repo_path;

/// Supported built-in source languages with canonical metadata.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    strum::AsRefStr,
    strum::Display,
    strum::IntoStaticStr,
    strum::VariantArray,
)]
#[strum(serialize_all = "lowercase")]
pub enum LanguageId {
    Rust,
    C,
    TypeScript,
    Go,
    Python,
    Zig,
}

impl LanguageId {
    /// All supported built-in languages.
    pub const ALL: &'static [Self] = <Self as strum::VariantArray>::VARIANTS;

    /// Canonical lowercase language identifier (`"rust"`, `"c"`, `"typescript"`, `"go"`, `"python"`, `"zig"`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// Human-readable display name for reports (e.g. `"Rust"`, `"TypeScript"`).
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::C => "C",
            Self::TypeScript => "TypeScript",
            Self::Go => "Go",
            Self::Python => "Python",
            Self::Zig => "Zig",
        }
    }

    /// Markdown fenced-code language tag.
    #[must_use]
    pub const fn code_fence_tag(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::C => "c",
            Self::TypeScript => "ts",
            Self::Go => "go",
            Self::Python => "python",
            Self::Zig => "zig",
        }
    }

    /// Supported file extensions (without leading dot).
    #[must_use]
    pub const fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Rust => &["rs"],
            Self::C => &["c", "h"],
            Self::TypeScript => &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"],
            Self::Go => &["go"],
            Self::Python => &["py"],
            Self::Zig => &["zig"],
        }
    }

    /// Directory entry-point file suffixes that collapse to `<dir>/**` ownership globs.
    #[must_use]
    pub const fn dir_entry_suffixes(self) -> &'static [&'static str] {
        match self {
            Self::Rust => &["/mod.rs"],
            Self::TypeScript => &["/index.ts", "/index.tsx"],
            Self::Python => &["/__init__.py"],
            Self::C | Self::Go | Self::Zig => &[],
        }
    }

    /// Whether `.` is accepted as an anchor separator alias for `::` in symbol names.
    #[must_use]
    pub const fn accepts_dot_anchor_separator(self) -> bool {
        matches!(self, Self::Go | Self::Python | Self::TypeScript | Self::Zig)
    }

    /// Comment forms that mark an `@ael-label <tag>` section, as they appear in source.
    #[must_use]
    pub const fn label_comment_forms(self) -> &'static [&'static str] {
        match self {
            Self::Rust | Self::C | Self::TypeScript | Self::Go => {
                &["// @ael-label <tag>", "/* @ael-label <tag> */"]
            }
            Self::Python => &["# @ael-label <tag>"],
            Self::Zig => &["// @ael-label <tag>"],
        }
    }

    /// Anchoring and import-routing notes that `ael doc languages` prints for this language.
    #[must_use]
    pub const fn notes(self) -> &'static [&'static str] {
        match self {
            Self::Rust => &[
                "Imports follow `pub use` re-exports through `lib.rs` and `mod.rs`.",
                "An inherent method and a trait method with the same name on one type are ambiguous. Anchor the type or a method with a unique name.",
                "Macro-generated items and tests may need an `impl.file` anchor or an indexed helper symbol.",
                "Imports inside `#[cfg(test)]` code do not count for `arch/forbidden-dep`.",
            ],
            Self::C => &[
                "Imports follow local `#include` chains through umbrella headers.",
                "Symbols have no namespace. Add `file = \"src/...\"` to an anchor to choose between duplicate names such as `main` or static helpers.",
                "An anchor on a C name picks the definition over prototypes, `extern` declarations and forward declarations.",
                "Do not list a component inside an umbrella header's include closure in `forbids`: every file that includes the header triggers `arch/forbidden-dep`. State those boundaries with a `Decision`, `effects.forbids` or `visibility = \"internal\"`, and keep `forbids` for isolated leaves, tools and external headers.",
            ],
            Self::TypeScript => &[
                "Imports follow re-exports through barrels such as `index.ts`.",
                "A setter anchors as `Class::set_prop`.",
                "`test`, `it` and `Deno.test` blocks are test symbols that `verified_by` can bind. The name is the title in lowercase with `_` between words, after each enclosing `describe` title: `ledger::posts_entries`.",
            ],
            Self::Go => &[
                "Imports resolve to production package files through `go.mod` module roots, including nested modules, `go.work` workspaces and local `replace` directives.",
                "A declaration is also named through its package: `binding::Binding` or `gin::Context`. When build tags give one declaration a file per platform, the anchor resolves to the file with the shortest path, and the lock tracks that file only.",
                "`t.Run(\"name\", ...)` subtests with a literal name are test symbols under their test, with `_` for whitespace: `TestContext::serves_file`. Subtests named by a variable, as in table-driven tests, are not indexed.",
                "Files with a `// Code generated ... DO NOT EDIT.` header are owned, checked and anchorable, but `ael scan` leaves their symbols out of its counts and lists.",
            ],
            Self::Python => &[
                "Imports follow re-exports through `__init__.py`. `import pkg` reaches only the names the file reads as attributes of `pkg`, unless `pkg` is ignored or a test module, which forwards every name it binds.",
                "An import under `if TYPE_CHECKING:` counts for `arch/forbidden-dep` when it names the repository's own modules, but not when it names an outside package.",
                "With several `pyproject.toml` projects, an absolute import resolves in the importer's own project first, then at the repository root, then in the one other project that provides the package.",
                "Nested classes qualify through their enclosing classes: `Outer::Inner::method`. `@overload` stubs and their implementation, a property and its setter and deleter, and a name defined in each branch of an `if` or `try` are one symbol.",
                "Functions named `test_*` are test symbols. So are `test_*` methods of a class named `Test*`, `*Test`, `*Tests`, `*TestCase` or `*TestSuite`, of a class derived from a `TestCase`, or of any class in a test file.",
            ],
            Self::Zig => &[
                "Imports follow relative `.zig` paths, named modules declared in `build.zig`, `@import(\"root\")`, and re-exports via `pub const` or `pub usingnamespace`.",
                "Methods inside named containers and generic functions (`pub fn List(comptime T: type) type { return struct { ... }; }`) anchor as `List::method` or `List.method`.",
                "`test \"name\" { ... }` blocks are test symbols named in lowercase with `_` between words; `test Decl { ... }` blocks anchor as `test::Decl`.",
                "Imports inside `test` blocks in production files do not count for `arch/forbidden-dep`.",
            ],
        }
    }

    /// Resolve a file extension (without leading dot) to a [`LanguageId`].
    #[must_use]
    fn from_extension(ext: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|lang| lang.extensions().contains(&ext))
    }

    /// Resolve a source file path to its [`LanguageId`].
    #[must_use]
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;
        Self::from_extension(ext)
    }
}

/// Normalized repository-relative path (forward slashes, no leading `./` or `/`).
#[derive(
    Debug,
    Clone,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    DeserializeFromStr,
    Deref,
    AsRef,
    Display,
)]
#[deref(forward)]
#[as_ref(str, Path)]
#[serde(transparent)]
pub struct RepoPath(String);

impl RepoPath {
    /// Normalize a string path into a [`RepoPath`].
    #[must_use]
    pub fn new(raw: &str) -> Self {
        Self(normalize_repo_path(raw).into_owned())
    }

    /// Normalize a [`Path`] into a [`RepoPath`].
    #[must_use]
    pub fn from_path(path: &Path) -> Self {
        Self::new(&path.to_string_lossy())
    }

    /// Borrow the normalized path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for RepoPath {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::new(s))
    }
}

impl Borrow<str> for RepoPath {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for RepoPath {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for RepoPath {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for RepoPath {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

/// Validated 1-based inclusive line span (`1 <= start <= end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LineSpan {
    pub start: NonZeroUsize,
    pub end: NonZeroUsize,
}

impl LineSpan {
    /// Construct a validated 1-based inclusive line span, clamping `start` to `>= 1` and `end >= start`.
    #[must_use]
    pub fn new(start: usize, end: usize) -> Self {
        let s = start.max(1);
        let e = end.max(s);
        Self {
            start: NonZeroUsize::new(s).expect("non-zero"),
            end: NonZeroUsize::new(e).expect("non-zero"),
        }
    }

    /// Construct a 1-based inclusive [`LineSpan`] from a Tree-sitter [`Node`].
    #[must_use]
    pub fn from_node(node: Node<'_>) -> Self {
        Self::new(node.start_position().row + 1, node.end_position().row + 1)
    }

    /// 1-based inclusive starting line number.
    #[must_use]
    pub const fn start_line(self) -> usize {
        self.start.get()
    }

    /// 1-based inclusive ending line number.
    #[must_use]
    pub const fn end_line(self) -> usize {
        self.end.get()
    }

    /// True iff any line in `lines` lies within `start..=end` (panic-free).
    #[must_use]
    pub fn intersects(self, lines: &BTreeSet<usize>) -> bool {
        lines
            .range(self.start.get()..=self.end.get())
            .next()
            .is_some()
    }

    /// True iff `self` and `other` share at least one line.
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start.get() <= other.end.get() && other.start.get() <= self.end.get()
    }

    /// Minimal span covering both `self` and `other`.
    #[must_use]
    pub fn union(self, other: Self) -> Self {
        Self::new(
            self.start.get().min(other.start.get()),
            self.end.get().max(other.end.get()),
        )
    }
}

/// Parsed code/verification anchor (`file#name` or bare `name`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorTarget<'a> {
    FileScoped { file: &'a str, name: &'a str },
    Unscoped(&'a str),
}

impl<'a> AnchorTarget<'a> {
    /// Parse an anchor string into its scoped or unscoped representation.
    #[must_use]
    pub fn parse(raw: &'a str) -> Self {
        if let Some((file, name)) = raw.split_once('#') {
            let file = file.trim_start_matches("./").trim_start_matches('/');
            Self::FileScoped { file, name }
        } else {
            Self::Unscoped(raw)
        }
    }
}

/// Enriched multilingual symbol kinds extracted across supported source languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SymbolKind {
    Module,
    Function,
    Method,
    Struct,
    Enum,
    Trait,
    Interface,
    Class,
    TypeAlias,
    Const,
    Static,
    Import,
}

impl SymbolKind {
    /// Canonical lowercase name matching the JSON/JSONL wire representation (e.g. `"function"`, `"typealias"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Function => "function",
            Self::Method => "method",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Trait => "trait",
            Self::Interface => "interface",
            Self::Class => "class",
            Self::TypeAlias => "typealias",
            Self::Const => "const",
            Self::Static => "static",
            Self::Import => "import",
        }
    }

    /// Whether this kind represents a named type declaration.
    #[must_use]
    pub const fn is_type(self) -> bool {
        matches!(
            self,
            Self::Struct
                | Self::Enum
                | Self::Trait
                | Self::Interface
                | Self::Class
                | Self::TypeAlias
        )
    }

    /// Whether this kind represents a callable function or method.
    #[must_use]
    pub const fn is_callable(self) -> bool {
        matches!(self, Self::Function | Self::Method)
    }

    /// Whether this kind participates in public declaration coverage checks.
    ///
    /// Covers types and callables (structs, enums, traits, interfaces, classes, type aliases,
    /// functions, and methods) while excluding `Module`, `Import`, `Const`, and `Static` so
    /// constants/statics remain anchorable through `impl.Bind` `code` without altering public
    /// coverage semantics.
    #[must_use]
    pub const fn is_coverage_symbol(self) -> bool {
        self.is_type() || self.is_callable()
    }
}

/// Typed Python module import (absolute vs relative with explicit dot level).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PythonImport {
    /// Absolute slash-separated module path (e.g. `"pkg/sub"`).
    Absolute { path: String },
    /// Relative import (`level = 1` for `.`, `2` for `..`, etc.) with optional slash-separated subpath.
    Relative {
        level: NonZeroUsize,
        module: Option<String>,
    },
}

impl PythonImport {
    /// The module path as Python spells it: `app.web.server`, `.`, or `..web`.
    #[must_use]
    pub fn dotted(&self) -> String {
        match self {
            Self::Absolute { path } => path.replace('/', "."),
            Self::Relative { level, module } => {
                let module = module.as_deref().unwrap_or_default().replace('/', ".");
                format!("{}{module}", ".".repeat(level.get()))
            }
        }
    }
}

/// Typed C `#include` directive (`"local.h"` vs `<stdint.h>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CHeader {
    Local { path: String },
    System { path: String },
}

/// Typed Zig `@import(...)` target.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ZigImport {
    /// Relative `.zig` file import (e.g. `@import("util.zig")`, `@import("../core/wal.zig")`).
    RelativeFile {
        raw: String,
        normalized: Option<RepoPath>,
    },
    /// Named module import (e.g. `@import("core")`, `@import("root")`, `@import("zap")`).
    Module(String),
}

impl ZigImport {
    /// Raw specifier string passed to `@import(...)`.
    #[must_use]
    pub fn specifier(&self) -> &str {
        match self {
            Self::RelativeFile { raw, .. } | Self::Module(raw) => raw,
        }
    }
}

/// Names requested from a TypeScript or JavaScript module.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypeScriptBindings {
    Import(Vec<String>),
    Reexport(TypeScriptExports),
}

/// Exports forwarded to an importing module by one export statement.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TypeScriptExports {
    Named(Vec<TypeScriptExport>),
    Star,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TypeScriptExport {
    pub name: String,
    /// Name in the source module, or `None` for a namespace re-export.
    pub source: Option<String>,
    pub type_only: bool,
}

/// Typed representation of a source-level import or `#include` directive.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ImportRef {
    /// Rust `use` path (e.g. `crate::graph::Graph`, `super::foo`, `self::bar`).
    RustPath(String),
    /// Relative module path (e.g. TypeScript/TSX `./foo`, `../api`, `..`).
    RelativePath {
        /// Raw import specifier from source (e.g. `../api`, `..`).
        raw: String,
        /// Repo-relative normalized path when inside the repository (`Some("")` = repo root),
        /// or `None` when `..` escapes above the repository root.
        normalized: Option<RepoPath>,
    },
    /// Relative module path with its request mode and any bindings needed to follow re-exports.
    TypeScriptPath {
        raw: String,
        normalized: Option<RepoPath>,
        bindings: Option<TypeScriptBindings>,
        /// Named imports that appear only as type specifiers in a mixed import.
        type_only_names: Vec<String>,
        /// Whether the request references only types.
        type_only: bool,
    },
    /// Go package import path (e.g. `github.com/org/repo/pkg/store`).
    GoPackage(String),
    /// Python `import` / `from ... import ...` module reference.
    PythonModule(PythonImport),
    /// C `#include` directive (`"local.h"` vs `<stdint.h>`).
    CHeader(CHeader),
    /// Zig `@import(...)` reference.
    ZigImport(ZigImport),
}

impl ImportRef {
    /// Owning [`LanguageId`] for this import reference variant.
    #[must_use]
    pub const fn language_id(&self) -> LanguageId {
        match self {
            Self::RustPath(_) => LanguageId::Rust,
            Self::RelativePath { .. } | Self::TypeScriptPath { .. } => LanguageId::TypeScript,
            Self::GoPackage(_) => LanguageId::Go,
            Self::PythonModule(_) => LanguageId::Python,
            Self::CHeader(_) => LanguageId::C,
            Self::ZigImport(_) => LanguageId::Zig,
        }
    }
}

/// Concrete declaration kinds carried by [`DeclDetails`] (excludes `Module` and `Import`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeclKind {
    Function,
    Method,
    Struct,
    Enum,
    Trait,
    Interface,
    Class,
    TypeAlias,
    Const,
    Static,
}

impl DeclKind {
    /// Convert this concrete declaration kind to the broader [`SymbolKind`].
    #[must_use]
    const fn as_symbol_kind(self) -> SymbolKind {
        match self {
            Self::Function => SymbolKind::Function,
            Self::Method => SymbolKind::Method,
            Self::Struct => SymbolKind::Struct,
            Self::Enum => SymbolKind::Enum,
            Self::Trait => SymbolKind::Trait,
            Self::Interface => SymbolKind::Interface,
            Self::Class => SymbolKind::Class,
            Self::TypeAlias => SymbolKind::TypeAlias,
            Self::Const => SymbolKind::Const,
            Self::Static => SymbolKind::Static,
        }
    }

    /// Whether this declaration kind represents a named type.
    #[must_use]
    pub const fn is_type(self) -> bool {
        self.as_symbol_kind().is_type()
    }

    /// Whether this declaration kind participates in public declaration coverage checks.
    #[must_use]
    pub const fn is_coverage_symbol(self) -> bool {
        self.as_symbol_kind().is_coverage_symbol()
    }
}

/// Metadata specific to concrete source declarations (`SymbolDetails::Decl`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeclDetails {
    pub kind: DeclKind,
    pub is_public: bool,
    /// Whether a free function or method is a test or benchmark entry point.
    pub is_test: bool,
    /// Whether this span is a concrete definition (`false` for C prototypes, `extern`
    /// declarations, or bodyless `struct`/`union`/`enum` forward declarations).
    pub is_definition: bool,
    /// Declaration header with whitespace collapsed, when available.
    pub signature: Option<String>,
    /// Deterministic 256-bit BLAKE3 hex digest of non-comment AST tokens across the declaration node.
    pub body_hash: Option<String>,
    /// Module paths that also name the declaration, used when no name matches through
    /// [`SymbolSpan::module_path`]: a Go declaration is named through its package
    /// (`binding::Binding`, `gin::Context`) as well as its file (`binding::binding::Binding`).
    pub package_paths: Vec<String>,
}

/// Binding metadata carried by a Rust `use` statement for re-export and local-alias routing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ImportBinding {
    /// Local identifier bound inside the declaring module (e.g. `"b"` in `use crate::backend as b;`,
    /// or `"*"` for glob `use foo::*;`; `None` for `use Trait as _;` or inline paths).
    pub local_name: Option<String>,
    /// Whether this binding is outwardly visible (`pub`, `pub(crate)`, `pub(super)`, `pub(in ...)`).
    pub is_reexport: bool,
}

/// Resolved import destination file plus optional first re-export hop (`(file, line)`) for
/// diagnostic explanation when an import traversed a re-export.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolvedImportTarget {
    pub file: String,
    pub via_reexport: Option<(String, usize)>,
}

/// External import identity after language-specific workspace and forwarding resolution.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExternalImport {
    RustCrate(String),
    GoPackage(String),
    TypeScriptPackage(String),
    PythonModule {
        path: String,
        /// A `from` import can load a submodule of the named external module.
        member: Option<String>,
    },
    CHeader(String),
    ZigModule(String),
}

impl ExternalImport {
    /// Specifier naming the external module at the import site.
    #[must_use]
    pub fn specifier(&self) -> &str {
        match self {
            Self::RustCrate(path)
            | Self::GoPackage(path)
            | Self::TypeScriptPackage(path)
            | Self::PythonModule { path, .. }
            | Self::CHeader(path)
            | Self::ZigModule(path) => path,
        }
    }
}

/// External destination with the first forwarding hop, when reached through a workspace file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedExternalImport {
    pub import: ExternalImport,
    pub via_reexport: Option<(String, usize)>,
}

/// Workspace files and external destinations reached by a single source import.
#[derive(Debug, Default)]
pub struct ImportResolution {
    pub files: Vec<ResolvedImportTarget>,
    pub external: Vec<ResolvedExternalImport>,
    /// For Go and Python, the names the import reads from each file in `files`. A file missing
    /// here can supply any name: a star import, a dot import, a module object used whole, or a
    /// language that does not track names.
    pub names: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ImportDestination {
    File(String),
    External(ExternalImport),
}

impl ImportResolution {
    pub(crate) fn add(
        &mut self,
        destination: ImportDestination,
        via_reexport: Option<(String, usize)>,
    ) {
        match destination {
            ImportDestination::File(file) => {
                self.files.push(ResolvedImportTarget { file, via_reexport });
            }
            ImportDestination::External(import) => {
                self.external.push(ResolvedExternalImport {
                    import,
                    via_reexport,
                });
            }
        }
    }
}

/// Variant-specific metadata for a [`SymbolSpan`], making illegal module/import/declaration field
/// combinations unrepresentable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SymbolDetails {
    /// File-level or inline module scope (`SymbolKind::Module`).
    Module { is_public: bool },
    /// Source-level import or `#include` directive (`SymbolKind::Import`).
    Import {
        import_ref: ImportRef,
        binding: Option<ImportBinding>,
    },
    /// Concrete type, callable, constant, or static declaration.
    Decl(DeclDetails),
}

/// Extracted symbol, module, or import with 1-based inclusive [`LineSpan`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SymbolSpan {
    pub file: RepoPath,
    pub module_path: String,
    pub name: String,
    pub qualified: String,
    pub span: LineSpan,
    pub details: SymbolDetails,
}

impl SymbolSpan {
    /// Broad [`SymbolKind`] derived from [`Self::details`].
    #[must_use]
    pub const fn kind(&self) -> SymbolKind {
        match &self.details {
            SymbolDetails::Module { .. } => SymbolKind::Module,
            SymbolDetails::Import { .. } => SymbolKind::Import,
            SymbolDetails::Decl(decl) => decl.kind.as_symbol_kind(),
        }
    }

    /// True iff this span represents a file or inline module scope.
    #[must_use]
    pub const fn is_module(&self) -> bool {
        matches!(self.details, SymbolDetails::Module { .. })
    }

    /// True iff this span represents an import or `#include` directive.
    #[must_use]
    pub const fn is_import(&self) -> bool {
        matches!(self.details, SymbolDetails::Import { .. })
    }

    /// The module an import names, as messages print it: a Python import names its dotted
    /// module path (`app.web.server`, `..web`); every other span prints [`Self::qualified`].
    #[must_use]
    pub fn imported_module(&self) -> Cow<'_, str> {
        match &self.details {
            SymbolDetails::Import {
                import_ref: ImportRef::PythonModule(import),
                ..
            } => Cow::Owned(import.dotted()),
            _ => Cow::Borrowed(&self.qualified),
        }
    }

    /// Borrow declaration-specific metadata if this span is a concrete declaration.
    #[must_use]
    pub const fn as_decl(&self) -> Option<&DeclDetails> {
        match &self.details {
            SymbolDetails::Decl(decl) => Some(decl),
            SymbolDetails::Module { .. } | SymbolDetails::Import { .. } => None,
        }
    }

    /// Mutably borrow declaration-specific metadata if this span is a concrete declaration.
    #[must_use]
    pub const fn as_decl_mut(&mut self) -> Option<&mut DeclDetails> {
        match &mut self.details {
            SymbolDetails::Decl(decl) => Some(decl),
            SymbolDetails::Module { .. } | SymbolDetails::Import { .. } => None,
        }
    }

    /// True iff this span is publicly visible (`false` for imports).
    #[must_use]
    pub const fn is_public(&self) -> bool {
        match &self.details {
            SymbolDetails::Module { is_public } => *is_public,
            SymbolDetails::Decl(decl) => decl.is_public,
            SymbolDetails::Import { .. } => false,
        }
    }

    /// True iff this span is a test or benchmark entry point (`false` for modules and imports).
    #[must_use]
    pub const fn is_test(&self) -> bool {
        match &self.details {
            SymbolDetails::Decl(decl) => decl.is_test,
            SymbolDetails::Module { .. } | SymbolDetails::Import { .. } => false,
        }
    }

    /// True iff this span is a concrete definition (`false` for forward declarations/prototypes
    /// and imports).
    #[must_use]
    pub const fn is_definition(&self) -> bool {
        match &self.details {
            SymbolDetails::Decl(decl) => decl.is_definition,
            SymbolDetails::Module { .. } => true,
            SymbolDetails::Import { .. } => false,
        }
    }

    /// Normalized declaration header signature, if present (`None` for modules and imports).
    #[must_use]
    pub fn signature(&self) -> Option<&str> {
        match &self.details {
            SymbolDetails::Decl(decl) => decl.signature.as_deref(),
            SymbolDetails::Module { .. } | SymbolDetails::Import { .. } => None,
        }
    }

    /// Deterministic 256-bit BLAKE3 hex digest of non-comment AST tokens for concrete declarations
    /// (`None` for modules and imports).
    #[must_use]
    pub fn body_hash(&self) -> Option<&str> {
        match &self.details {
            SymbolDetails::Decl(decl) => decl.body_hash.as_deref(),
            SymbolDetails::Module { .. } | SymbolDetails::Import { .. } => None,
        }
    }

    /// Typed [`ImportRef`] when this span is an import (`None` for modules and declarations).
    #[must_use]
    pub const fn import_ref(&self) -> Option<&ImportRef> {
        match &self.details {
            SymbolDetails::Import { import_ref, .. } => Some(import_ref),
            SymbolDetails::Module { .. } | SymbolDetails::Decl(_) => None,
        }
    }

    /// Optional [`ImportBinding`] metadata when this span is a Rust `use` statement.
    #[must_use]
    pub const fn import_binding(&self) -> Option<&ImportBinding> {
        match &self.details {
            SymbolDetails::Import { binding, .. } => binding.as_ref(),
            SymbolDetails::Module { .. } | SymbolDetails::Decl(_) => None,
        }
    }

    /// 1-based inclusive starting line number.
    #[must_use]
    pub const fn start_line(&self) -> usize {
        self.span.start_line()
    }

    /// 1-based inclusive ending line number.
    #[must_use]
    pub const fn end_line(&self) -> usize {
        self.span.end_line()
    }

    /// True iff this span is a public declaration participating in coverage checks.
    #[must_use]
    pub const fn is_public_declaration(&self) -> bool {
        match &self.details {
            SymbolDetails::Decl(decl) => decl.is_public && decl.kind.is_coverage_symbol(),
            SymbolDetails::Module { .. } | SymbolDetails::Import { .. } => false,
        }
    }

    /// Repository-wide canonical name of a declaration, module, or import.
    #[must_use]
    pub fn canonical_name(&self) -> Cow<'_, str> {
        match &self.details {
            SymbolDetails::Module { .. } | SymbolDetails::Import { .. } => {
                Cow::Borrowed(&self.qualified)
            }
            SymbolDetails::Decl(_) => {
                Cow::Owned(format!("{}::{}", self.module_path, self.qualified))
            }
        }
    }

    /// Zero-allocation equality check against [`Self::canonical_name`].
    #[must_use]
    pub fn canonical_name_eq(&self, candidate: &str) -> bool {
        match &self.details {
            SymbolDetails::Module { .. } | SymbolDetails::Import { .. } => {
                self.qualified == candidate
            }
            SymbolDetails::Decl(_) => candidate
                .strip_prefix(self.module_path.as_str())
                .and_then(|rest| rest.strip_prefix("::"))
                .is_some_and(|rest| rest == self.qualified),
        }
    }

    /// All `::`-aligned suffixes of [`Self::canonical_name`] at least as specific as
    /// [`Self::qualified`], ordered shortest-to-longest.
    #[must_use]
    pub fn anchor_suffixes(&self) -> Vec<String> {
        let mut suffixes = name_suffixes(&self.canonical_name(), self.qualified.len());
        for name in self.package_names() {
            for suffix in name_suffixes(&name, self.qualified.len()) {
                if !suffixes.contains(&suffix) {
                    suffixes.push(suffix);
                }
            }
        }
        suffixes.sort_by_key(String::len);
        suffixes
    }

    /// Full names through [`DeclDetails::package_paths`], such as `binding::Binding`.
    #[must_use]
    pub fn package_names(&self) -> Vec<String> {
        match &self.details {
            SymbolDetails::Decl(decl) => decl
                .package_paths
                .iter()
                .map(|path| format!("{path}::{}", self.qualified))
                .collect(),
            SymbolDetails::Module { .. } | SymbolDetails::Import { .. } => Vec::new(),
        }
    }

    /// True iff `sym` names this declaration through one of its package paths, as a
    /// `::`-aligned suffix of a package name longer than [`Self::qualified`]. Resolution uses
    /// this only when no symbol matches by [`Self::matches_anchor`].
    #[must_use]
    pub fn matches_package_anchor(&self, sym: &str) -> bool {
        sym != self.qualified
            && self.package_names().iter().any(|name| {
                matches_name_suffix(
                    name,
                    &self.qualified,
                    self.accepts_dot_anchor_separator(),
                    sym,
                )
            })
    }

    /// Source [`LanguageId`] derived from [`Self::file`], if recognized.
    #[must_use]
    pub fn language(&self) -> Option<LanguageId> {
        LanguageId::from_path(Path::new(self.file.as_str()))
    }

    /// Whether `.` is accepted as an anchor separator alias for `::` on this symbol.
    #[must_use]
    pub fn accepts_dot_anchor_separator(&self) -> bool {
        self.language()
            .is_some_and(LanguageId::accepts_dot_anchor_separator)
    }

    /// True iff `candidate` equals [`Self::canonical_name`] or matches a `::`-aligned suffix
    /// at least as specific as [`Self::qualified`] (e.g. `graph::Graph::build`, `Graph::build`,
    /// `pager::flush`, or top-level `flush`, while rejecting bare method names like `build`).
    ///
    /// For Go, Python, and TypeScript symbols, `.` is accepted as a separator alias for `::`.
    #[must_use]
    fn matches_canonical_suffix(&self, candidate: &str) -> bool {
        matches_name_suffix(
            &self.canonical_name(),
            &self.qualified,
            self.accepts_dot_anchor_separator(),
            candidate,
        )
    }

    /// True iff this non-import symbol matches a symbol anchor name (exact, `::`-aligned suffix
    /// at least as specific as `qualified`, or `qualified`).
    ///
    /// For Go, Python, and TypeScript symbols, `.` is accepted as a separator alias for `::`.
    #[must_use]
    pub fn matches_anchor(&self, sym: &str) -> bool {
        match &self.details {
            SymbolDetails::Import { .. } => false,
            SymbolDetails::Module { .. } | SymbolDetails::Decl(_) => {
                self.qualified == sym
                    || (self.accepts_dot_anchor_separator()
                        && sym.contains('.')
                        && eq_with_dot_alias(&self.qualified, sym))
                    || self.matches_canonical_suffix(sym)
            }
        }
    }
}

/// `name` and its `::`-aligned suffixes at least `min_len` bytes long, shortest first.
fn name_suffixes(name: &str, min_len: usize) -> Vec<String> {
    let mut suffixes = vec![name];
    let mut rest = name;
    while let Some((_, tail)) = rest.split_once("::") {
        if tail.len() >= min_len {
            suffixes.push(tail);
        }
        rest = tail;
    }
    suffixes.into_iter().rev().map(str::to_owned).collect()
}

/// True iff `candidate` equals `name` or one of its `::`-aligned suffixes at least as long as
/// `qualified`, with `.` accepted for `::` when `dot_alias` is set.
fn matches_name_suffix(name: &str, qualified: &str, dot_alias: bool, candidate: &str) -> bool {
    let dot_alias = dot_alias && candidate.contains('.');
    if !dot_alias && candidate.len() < qualified.len() {
        return false;
    }
    if candidate.len() >= qualified.len()
        && (name == candidate
            || name
                .strip_suffix(candidate)
                .is_some_and(|prefix| prefix.ends_with("::")))
    {
        return true;
    }
    if !dot_alias {
        return false;
    }
    let mut suffix = name;
    loop {
        if eq_with_dot_alias(suffix, candidate) {
            return true;
        }
        let Some((_, tail)) = suffix.split_once("::") else {
            return false;
        };
        if tail.len() < qualified.len() {
            return false;
        }
        suffix = tail;
    }
}

/// True iff `candidate` equals `canonical` when every `"::"` separator in `canonical`
/// may be matched by either `"::"` or `"."` in `candidate`.
fn eq_with_dot_alias(canonical: &str, candidate: &str) -> bool {
    let mut parts = canonical.split("::");
    let Some(first) = parts.next() else {
        return candidate.is_empty();
    };
    let Some(mut rest) = candidate.strip_prefix(first) else {
        return false;
    };
    for part in parts {
        let Some(after_sep) = rest.strip_prefix("::").or_else(|| rest.strip_prefix('.')) else {
            return false;
        };
        let Some(after_part) = after_sep.strip_prefix(part) else {
            return false;
        };
        rest = after_part;
    }
    rest.is_empty()
}

/// `@ael-label <tag>` comment anchor extracted from source syntax trees.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LabelSpan {
    pub file: RepoPath,
    pub tag: String,
    pub line: usize,
    /// Deterministic 256-bit BLAKE3 hex digest of non-comment AST tokens in the labeled scope
    /// (enclosing callable, or the immediately following declaration/statement when placed
    /// above a top-level item). Used to detect modifications to labeled critical sections.
    pub scope_hash: Option<String>,
}
