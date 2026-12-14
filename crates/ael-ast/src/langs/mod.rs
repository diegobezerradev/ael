//! Pluggable Tree-sitter language specifications and built-in registry.

pub mod c;
pub mod go;
pub mod python;
pub mod rust;
pub(crate) mod ts_resolver;
pub mod typescript;
pub mod zig;

use std::path::Path;

use tree_sitter::{Language, Tree};

use crate::index::ImportResolveCtx;
use crate::model::{ImportRef, LabelSpan, LanguageId, ResolvedImportTarget, SymbolSpan};
use crate::query::{extract_comment_labels, extract_comment_labels_from_tree, parse_tree};

pub use self::c::CLang;
pub use self::go::GoLang;
pub use self::python::PythonLang;
pub use self::rust::RustLang;
pub use self::typescript::TypeScriptLang;
pub use self::zig::ZigLang;

/// Pluggable language specification combining Tree-sitter grammar, bundled `.scm` query
/// extraction, `@ael-label` comment scanning, and language-specific import resolution.
pub trait LanguageSpec: Send + Sync {
    /// Canonical typed [`LanguageId`].
    fn language_id(&self) -> LanguageId;

    /// Supported file extensions without leading dot (e.g. `&["rs"]`, `&["c", "h"]`).
    fn extensions(&self) -> &'static [&'static str] {
        self.language_id().extensions()
    }

    /// Tree-sitter grammar for a given source path (e.g. `.ts` vs `.tsx`).
    fn ts_language(&self, path: &Path) -> Language;

    /// Tree-sitter comment node kinds scanned for `@ael-label <tag>` anchors.
    fn comment_node_kinds(&self) -> &'static [&'static str] {
        &["comment"]
    }

    /// Extract module, declaration, value, and import spans from an already-parsed Tree-sitter `tree`.
    fn extract_symbols_from_tree(&self, path: &Path, source: &str, tree: &Tree) -> Vec<SymbolSpan>;

    /// Parse `source` once and extract both symbols and `@ael-label` anchors from the same AST.
    fn extract_file(&self, path: &Path, source: &str) -> (Vec<SymbolSpan>, Vec<LabelSpan>) {
        let lang = self.ts_language(path);
        let Some(tree) = parse_tree(&lang, source) else {
            return (Vec::new(), Vec::new());
        };
        let symbols = self.extract_symbols_from_tree(path, source, &tree);
        let labels = extract_comment_labels_from_tree(
            tree.root_node(),
            path,
            source,
            self.comment_node_kinds(),
        );
        (symbols, labels)
    }

    /// Extract module, declaration, value, and import spans from `source`.
    fn extract_symbols(&self, path: &Path, source: &str) -> Vec<SymbolSpan> {
        let lang = self.ts_language(path);
        let Some(tree) = parse_tree(&lang, source) else {
            return Vec::new();
        };
        self.extract_symbols_from_tree(path, source, &tree)
    }

    /// Extract `@ael-label <tag>` anchors from comments inside `source`.
    fn extract_labels(&self, path: &Path, source: &str) -> Vec<LabelSpan> {
        extract_comment_labels(
            &self.ts_language(path),
            path,
            source,
            self.comment_node_kinds(),
        )
    }

    /// Resolve a typed `ImportRef` emitted from `ctx.from_file` to matching repo-relative files
    /// in `ctx.index` according to this language's resolution and precedence rules.
    fn resolve_import(&self, ctx: &ImportResolveCtx<'_>, import: &ImportRef) -> Vec<String>;

    /// Resolve a typed `ImportRef` to [`ResolvedImportTarget`] entries carrying optional first
    /// re-export hop coordinates for diagnostic explanation.
    fn resolve_import_detailed(
        &self,
        ctx: &ImportResolveCtx<'_>,
        import: &ImportRef,
    ) -> Vec<ResolvedImportTarget> {
        self.resolve_import(ctx, import)
            .into_iter()
            .map(|file| ResolvedImportTarget {
                file,
                via_reexport: None,
            })
            .collect()
    }
}

static RUST_LANG: RustLang = RustLang;
static C_LANG: CLang = CLang;
static TS_LANG: TypeScriptLang = TypeScriptLang;
static GO_LANG: GoLang = GoLang;
static PYTHON_LANG: PythonLang = PythonLang;
static ZIG_LANG: ZigLang = ZigLang;

/// Look up the built-in language specification for a [`LanguageId`].
#[must_use]
pub fn language_for_id(id: LanguageId) -> &'static dyn LanguageSpec {
    match id {
        LanguageId::Rust => &RUST_LANG,
        LanguageId::C => &C_LANG,
        LanguageId::TypeScript => &TS_LANG,
        LanguageId::Go => &GO_LANG,
        LanguageId::Python => &PYTHON_LANG,
        LanguageId::Zig => &ZIG_LANG,
    }
}

/// Select the built-in language specification matching `path`'s extension, if supported.
#[must_use]
pub fn language_for_path(path: &Path) -> Option<&'static dyn LanguageSpec> {
    LanguageId::from_path(path).map(language_for_id)
}

/// Parse `source` once and extract both symbols and `@ael-label` anchors.
#[must_use]
pub fn extract_file(path: &Path, source: &str) -> (Vec<SymbolSpan>, Vec<LabelSpan>) {
    language_for_path(path).map_or_else(
        || (Vec::new(), Vec::new()),
        |lang| lang.extract_file(path, source),
    )
}

/// Extract module, declaration, value, and import spans from a supported source file.
#[must_use]
pub fn extract_symbols(path: &Path, source: &str) -> Vec<SymbolSpan> {
    language_for_path(path).map_or_else(Vec::new, |lang| lang.extract_symbols(path, source))
}

/// Extract `@ael-label <tag>` anchors from comments inside a supported source file.
#[must_use]
pub fn extract_labels(path: &Path, source: &str) -> Vec<LabelSpan> {
    language_for_path(path).map_or_else(Vec::new, |lang| lang.extract_labels(path, source))
}
