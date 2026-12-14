//! Shared Tree-sitter parsing, query compilation, header normalization, span construction,
//! AST traversal helpers, and `@ael-label` comment scanning.

use std::path::{Component, Path};

use tree_sitter::{Language, Node, Parser, Query, Tree};

use crate::model::{
    DeclDetails, DeclKind, ImportBinding, ImportRef, LabelSpan, LineSpan, RepoPath, SymbolDetails,
    SymbolSpan,
};

/// Parse `source` using a Tree-sitter `language`.
#[must_use]
pub fn parse_tree(language: &Language, source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser
        .set_language(language)
        .expect("compiled Tree-sitter grammar");
    parser.parse(source, None)
}

/// Compile a bundled `.scm` Tree-sitter query for `language`.
///
/// # Panics
///
/// Panics if the bundled query string has a syntax or node-type error for `language`.
#[must_use]
pub fn compile_query(language: &Language, source: &str) -> Query {
    Query::new(language, source).expect("bundled Tree-sitter query must be valid")
}

/// Collapse all ASCII/Unicode whitespace runs to single spaces and trim ends.
#[must_use]
pub fn normalize_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Canonicalize a declaration signature so pure line-wrapping and trailing-comma formatting
/// (`rustfmt`, Prettier, Biome, `gofmt`, `ruff`, `clang-format`) does not cause spurious
/// `drift/signature-changed` findings while preserving semantically distinct signatures
/// (including single-element tuples like `(T,)`).
#[must_use]
fn normalize_signature(text: &str) -> String {
    let collapsed = normalize_whitespace(text);
    let chars: Vec<char> = collapsed.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    // Track open delimiter indices in `out` alongside whether the current group has a separator
    // or typed/multi-token parameter (meaning a trailing comma before `)`/`]` is purely cosmetic).
    let mut stack: Vec<(char, bool)> = Vec::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (idx, &ch) in chars.iter().enumerate() {
        if let Some(q) = quote {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }

        if matches!(ch, '"' | '\'' | '`') {
            quote = Some(ch);
            out.push(ch);
            continue;
        }

        if ch == ' ' {
            let prev = out.last().copied();
            let next = chars.get(idx + 1).copied();
            if matches!(prev, Some('(' | '[')) || matches!(next, Some(')' | ']' | ',')) {
                continue;
            }
            if let Some((_, multi_or_typed)) = stack.last_mut() {
                *multi_or_typed = true;
            }
            out.push(ch);
            continue;
        }

        if matches!(ch, '(' | '[') {
            stack.push((ch, false));
            out.push(ch);
            continue;
        }

        if matches!(ch, ')' | ']') {
            let expected_open = if ch == ')' { '(' } else { '[' };
            let cosmetic_trailing_comma = stack
                .last()
                .is_some_and(|&(open, multi_or_typed)| open == expected_open && multi_or_typed);
            if stack.last().is_some_and(|&(open, _)| open == expected_open) {
                stack.pop();
            }
            if cosmetic_trailing_comma && out.last() == Some(&',') {
                out.pop();
            }
            out.push(ch);
            continue;
        }

        if let Some((_, multi_or_typed)) = stack.last_mut() {
            if matches!(ch, ':' | '=') {
                *multi_or_typed = true;
            } else if ch == ',' {
                // Another non-closing token after this comma means 2+ elements.
                let next_non_ws = chars[idx + 1..].iter().find(|&&c| c != ' ').copied();
                if !matches!(next_non_ws, Some(')' | ']') | None) {
                    *multi_or_typed = true;
                }
            }
        }

        out.push(ch);
    }

    out.into_iter().collect()
}

/// Strip matching surrounding quotes (`"`, `'`, or `` ` ``) from a literal token.
#[must_use]
pub fn strip_quotes(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('`') && trimmed.ends_with('`')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

/// Extract normalized [`Component::Normal`] path segments with any matching extension stripped
/// from the final segment (safely ignoring leading `./`).
#[must_use]
pub fn path_module_parts<'a>(path: &'a Path, extensions: &[&str]) -> Vec<&'a str> {
    let mut parts: Vec<&'a str> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect();
    if let Some(last) = parts.last_mut() {
        for ext in extensions {
            if let Some(stem) = last.strip_suffix(ext).and_then(|s| s.strip_suffix('.')) {
                *last = stem;
                break;
            }
        }
    }
    parts
}

/// Extract a whitespace-normalized declaration header slice preceding `body` (if any),
/// trimming trailing punctuation in `trim_chars`.
#[must_use]
pub fn node_header_before_trim(
    node: Node<'_>,
    src: &[u8],
    body: Option<Node<'_>>,
    trim_chars: &[char],
) -> Option<String> {
    let end = body.map_or(node.end_byte(), |b| b.start_byte());
    let slice = std::str::from_utf8(&src[node.start_byte()..end]).ok()?;
    let cleaned = normalize_whitespace(slice.trim().trim_end_matches(trim_chars).trim());
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Extract a whitespace-normalized declaration header slice preceding `body` (default `;`/`{`).
#[must_use]
pub fn node_header_before(node: Node<'_>, src: &[u8], body: Option<Node<'_>>) -> Option<String> {
    node_header_before_trim(node, src, body, &[';', '{', ' '])
}

/// Extract a whitespace-normalized signature header up to a `{`-delimited `body` or trailing `;`.
#[must_use]
pub fn brace_or_semi_signature(
    node: Node<'_>,
    src: &[u8],
    body: Option<Node<'_>>,
) -> Option<String> {
    let end = body
        .filter(|b| src.get(b.start_byte()) == Some(&b'{'))
        .or_else(|| {
            node.child_count()
                .checked_sub(1)
                .and_then(|idx| node.child(idx))
                .filter(|child| child.kind() == ";")
        })
        .map_or(node.end_byte(), |boundary| boundary.start_byte());
    let header = std::str::from_utf8(&src[node.start_byte()..end]).ok()?;
    let cleaned = normalize_whitespace(header);
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Pre-order DFS for the first named descendant matching `target_kind`, returning its UTF-8 text.
#[must_use]
pub fn find_first_descendant_text<'a>(
    root: Node<'_>,
    target_kind: &str,
    src: &'a [u8],
) -> Option<&'a str> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == target_kind {
            return node.utf8_text(src).ok();
        }
        let mut cursor = node.walk();
        let children: Vec<_> = node.named_children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    None
}

/// True iff any direct child of `node` has `kind` and its trimmed UTF-8 text satisfies `pred`.
#[must_use]
pub fn has_child_text(node: Node<'_>, src: &[u8], kind: &str, pred: impl Fn(&str) -> bool) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|child| child.kind() == kind && child.utf8_text(src).is_ok_and(|t| pred(t.trim())))
}

/// Union of Tree-sitter comment node kinds across all built-in language grammars.
const ALL_COMMENT_KINDS: &[&str] = &["comment", "line_comment", "block_comment"];

/// Specification for a concrete declaration span passed to [`SpanBuilder::push_decl`].
#[derive(Debug, Clone)]
pub struct DeclSpec<'a> {
    pub node: Node<'a>,
    pub kind: DeclKind,
    pub name: &'a str,
    pub qualified: String,
    pub module_path: Option<String>,
    pub is_public: bool,
    pub is_test: bool,
    pub is_definition: bool,
    pub signature: Option<String>,
}

impl<'a> DeclSpec<'a> {
    /// Construct a declaration specification defaulting `qualified` to `name`, `module_path` to
    /// `None` (using [`SpanBuilder`]'s file module path), `is_public` and `is_test` to `false`,
    /// `is_definition` to `true`, and `signature` to `None`.
    #[must_use]
    pub fn new(node: Node<'a>, kind: DeclKind, name: &'a str) -> Self {
        Self {
            node,
            kind,
            name,
            qualified: name.to_string(),
            module_path: None,
            is_public: false,
            is_test: false,
            is_definition: true,
            signature: None,
        }
    }

    /// Override the qualified symbol name (defaults to `name`).
    #[must_use]
    pub fn qualified(mut self, qualified: String) -> Self {
        self.qualified = qualified;
        self
    }

    /// Override the enclosing module path (defaults to [`SpanBuilder`]'s file module path).
    #[must_use]
    pub fn module_path(mut self, module_path: String) -> Self {
        self.module_path = Some(module_path);
        self
    }

    /// Set whether this declaration is publicly visible.
    #[must_use]
    pub const fn public(mut self, is_public: bool) -> Self {
        self.is_public = is_public;
        self
    }

    /// Set whether this declaration is a test or benchmark entry point.
    #[must_use]
    pub const fn test(mut self, is_test: bool) -> Self {
        self.is_test = is_test;
        self
    }

    /// Set whether this declaration is a concrete definition (`false` for prototypes, `extern`
    /// declarations, or bodyless forward declarations).
    #[must_use]
    pub const fn definition(mut self, is_definition: bool) -> Self {
        self.is_definition = is_definition;
        self
    }

    /// Attach a formatter-normalized declaration signature.
    #[must_use]
    pub fn signature(mut self, signature: Option<String>) -> Self {
        self.signature = signature.map(|sig| normalize_signature(&sig));
        self
    }
}

/// Builder reducing boilerplate when emitting [`SymbolSpan`] records inside language adapters.
pub struct SpanBuilder<'a> {
    file: RepoPath,
    module_path: String,
    package_paths: Vec<String>,
    source: &'a [u8],
    out: Vec<SymbolSpan>,
}

impl<'a> SpanBuilder<'a> {
    /// Start a builder seeded with the file-level [`SymbolDetails::Module`] span.
    #[must_use]
    pub fn new(path: &Path, module_path: String, source: &'a str) -> Self {
        let file = RepoPath::from_path(path);
        let mod_span = SymbolSpan {
            file: file.clone(),
            module_path: module_path.clone(),
            name: module_path
                .rsplit("::")
                .next()
                .unwrap_or_default()
                .to_string(),
            qualified: module_path.clone(),
            span: LineSpan::new(1, source.lines().count().max(1)),
            details: SymbolDetails::Module { is_public: false },
        };
        Self {
            file,
            module_path,
            package_paths: Vec::new(),
            source: source.as_bytes(),
            out: vec![mod_span],
        }
    }

    /// Borrow the normalized file path.
    #[must_use]
    pub fn file(&self) -> &RepoPath {
        &self.file
    }

    /// Borrow the raw UTF-8 source bytes being indexed.
    #[must_use]
    pub const fn source(&self) -> &'a [u8] {
        self.source
    }

    /// Borrow accumulated spans mutably (for deduplication such as C `typedef struct`).
    pub fn spans_mut(&mut self) -> &mut Vec<SymbolSpan> {
        &mut self.out
    }

    /// Push an inline module span (e.g. Rust `mod foo { ... }`).
    pub fn push_module(
        &mut self,
        node: Node<'_>,
        module_path: String,
        name: &str,
        qualified: String,
        is_public: bool,
    ) {
        self.out.push(SymbolSpan {
            file: self.file.clone(),
            module_path,
            name: name.to_string(),
            qualified,
            span: LineSpan::from_node(node),
            details: SymbolDetails::Module { is_public },
        });
    }

    /// Name every later declaration through these package paths as well as its module path.
    pub fn set_package_paths(&mut self, package_paths: Vec<String>) {
        self.package_paths = package_paths;
    }

    /// Push a concrete declaration span described by `spec`.
    pub fn push_decl(&mut self, spec: DeclSpec<'_>) {
        let DeclSpec {
            node,
            kind,
            name,
            qualified,
            module_path,
            is_public,
            is_test,
            is_definition,
            signature,
        } = spec;
        let module_path = module_path.unwrap_or_else(|| self.module_path.clone());
        self.out.push(SymbolSpan {
            file: self.file.clone(),
            module_path,
            name: name.to_string(),
            qualified,
            span: LineSpan::from_node(node),
            details: SymbolDetails::Decl(DeclDetails {
                kind,
                is_public,
                is_test,
                is_definition,
                signature,
                body_hash: Some(hash_ast_tokens(node, self.source, ALL_COMMENT_KINDS)),
                package_paths: self.package_paths.clone(),
            }),
        });
    }

    /// Push an import span in the file's default module path.
    pub fn push_import(&mut self, node: Node<'_>, display: String, import_ref: ImportRef) {
        let module_path = self.module_path.clone();
        self.push_import_in(node, module_path, display, import_ref, None);
    }

    /// Push an import span with an explicit module path (e.g. Rust inline `mod`), carrying the
    /// local-binding / re-export metadata of a Rust `use` when present.
    pub fn push_import_in(
        &mut self,
        node: Node<'_>,
        module_path: String,
        display: String,
        import_ref: ImportRef,
        binding: Option<ImportBinding>,
    ) {
        self.out.push(SymbolSpan {
            file: self.file.clone(),
            module_path,
            name: display.clone(),
            qualified: display,
            span: LineSpan::from_node(node),
            details: SymbolDetails::Import {
                import_ref,
                binding,
            },
        });
    }

    /// Consume the builder and return all extracted spans.
    #[must_use]
    pub fn finish(self) -> Vec<SymbolSpan> {
        self.out
    }
}

/// Whether `path` lies in a conventional test/bench directory or uses a test/bench filename stem.
#[must_use]
pub fn path_is_test_or_bench(path: &Path) -> bool {
    let mut components = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .peekable();
    while let Some(part) = components.next() {
        let is_file = components.peek().is_none();
        if is_file {
            let stem = part.rsplit_once('.').map_or(part, |(stem, _)| stem);
            if stem.starts_with("test_")
                || stem.starts_with("bench_")
                || stem.ends_with("_test")
                || stem.ends_with("_bench")
            {
                return true;
            }
        } else if matches!(part, "test" | "tests" | "bench" | "benches") {
            return true;
        }
    }
    false
}

/// Extract `@ael-label <tag>` anchors from an already-parsed Tree-sitter root node.
#[must_use]
pub fn extract_comment_labels_from_tree(
    root: Node<'_>,
    path: &Path,
    source: &str,
    comment_kinds: &[&str],
) -> Vec<LabelSpan> {
    CommentLabelExtractor::new(path, source, comment_kinds).extract(root)
}

/// Extract `@ael-label <tag>` anchors from Tree-sitter comment nodes (ignoring string literals).
#[must_use]
pub fn extract_comment_labels(
    language: &Language,
    path: &Path,
    source: &str,
    comment_kinds: &[&str],
) -> Vec<LabelSpan> {
    let Some(tree) = parse_tree(language, source) else {
        return Vec::new();
    };
    extract_comment_labels_from_tree(tree.root_node(), path, source, comment_kinds)
}

struct CommentLabelExtractor<'a> {
    src: &'a [u8],
    file: RepoPath,
    comment_kinds: &'a [&'a str],
    out: Vec<LabelSpan>,
}

impl<'a> CommentLabelExtractor<'a> {
    fn new(path: &Path, source: &'a str, comment_kinds: &'a [&'a str]) -> Self {
        Self {
            src: source.as_bytes(),
            file: RepoPath::from_path(path),
            comment_kinds,
            out: Vec::new(),
        }
    }

    fn extract(mut self, root: Node<'_>) -> Vec<LabelSpan> {
        self.walk(root);
        self.out
    }

    /// Pre-order walk over the tree with an explicit stack: source files can nest arbitrarily deep
    /// (`((((...))))`) and recursion would overflow the thread stack on hostile input.
    fn walk(&mut self, root: Node<'_>) {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if self.comment_kinds.contains(&node.kind()) {
                self.scan_comment(node);
                continue;
            }
            let mut cursor = node.walk();
            let children: Vec<_> = node.children(&mut cursor).collect();
            for child in children.into_iter().rev() {
                stack.push(child);
            }
        }
    }

    fn scan_comment(&mut self, node: Node<'_>) {
        let Ok(text) = node.utf8_text(self.src) else {
            return;
        };
        let base_line = node.start_position().row + 1;
        let mut cached_scope_hash: Option<Option<String>> = None;
        for (line_idx, line) in text.lines().enumerate() {
            let mut rest = line;
            while let Some(pos) = rest.find("@ael-label") {
                let after = &rest[pos + "@ael-label".len()..];
                let trimmed = after.trim_start_matches(char::is_whitespace);
                if trimmed.len() == after.len() {
                    rest = after;
                    continue;
                }
                let tag_len = trimmed
                    .find(|c: char| {
                        !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-' | '#'))
                    })
                    .unwrap_or(trimmed.len());
                if tag_len > 0 {
                    let scope_hash = cached_scope_hash
                        .get_or_insert_with(|| {
                            self.scope_node(node)
                                .map(|scope| hash_ast_tokens(scope, self.src, self.comment_kinds))
                        })
                        .clone();
                    self.out.push(LabelSpan {
                        file: self.file.clone(),
                        tag: trimmed[..tag_len].to_string(),
                        line: base_line + line_idx,
                        scope_hash,
                    });
                }
                rest = &trimmed[tag_len..];
            }
        }
    }

    fn scope_node<'tree>(&self, comment_node: Node<'tree>) -> Option<Node<'tree>> {
        // 1. Prefer the nearest enclosing named function/method across supported languages so
        //    wrapping guarded statements in an `if (!skip_wal)` branch still changes the scope hash.
        let mut anonymous_callable: Option<Node<'tree>> = None;
        let mut cur = comment_node.parent();
        while let Some(parent) = cur {
            match parent.kind() {
                "function_item"
                | "function_definition"
                | "function_declaration"
                | "generator_function_declaration"
                | "method_definition"
                | "method_declaration"
                | "test_declaration" => return Some(parent),
                "arrow_function"
                | "function_expression"
                | "func_literal"
                | "closure_expression"
                    if anonymous_callable.is_none() =>
                {
                    anonymous_callable = Some(parent);
                }
                _ => {}
            }
            cur = parent.parent();
        }
        if let Some(callable) = anonymous_callable {
            return Some(callable);
        }

        // 2. When placed directly above a top-level or member declaration/statement, bind to the
        //    immediately following non-comment named sibling.
        let mut next = comment_node.next_named_sibling();
        while let Some(sib) = next {
            if !self.comment_kinds.contains(&sib.kind()) {
                return Some(sib);
            }
            next = sib.next_named_sibling();
        }

        // 3. Fallback: enclosing non-root container node (e.g. trailing guard inside a class/impl).
        comment_node.parent().filter(|p| p.parent().is_some())
    }
}

fn hash_ast_tokens(node: Node<'_>, src: &[u8], comment_kinds: &[&str]) -> String {
    let mut hasher = blake3::Hasher::new();
    let mut stack = vec![node];
    while let Some(cur) = stack.pop() {
        if comment_kinds.contains(&cur.kind()) {
            continue;
        }
        if cur.child_count() == 0 {
            if let Ok(text) = cur.utf8_text(src) {
                for word in text.split_whitespace() {
                    // Length-prefix each token to prevent boundary ambiguity across adjacent tokens.
                    hasher.update(&(word.len() as u64).to_le_bytes());
                    hasher.update(word.as_bytes());
                }
            }
        } else {
            for idx in (0..cur.child_count()).rev() {
                if let Some(child) = cur.child(idx) {
                    stack.push(child);
                }
            }
        }
    }
    hasher.finalize().to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::normalize_signature;

    #[test]
    fn normalize_signature_is_invariant_to_multiline_wrapping_and_trailing_commas() {
        let single = "bearerAuth = <E extends Env = Env>(options: BearerAuthOptions<E>): MiddlewareHandler<E> =>";
        let multiline = "bearerAuth = <E extends Env = Env>(\n  options: BearerAuthOptions<E>\n): MiddlewareHandler<E> =>";
        let prettier_trailing = "bearerAuth = <E extends Env = Env>(\n  options: BearerAuthOptions<E>,\n): MiddlewareHandler<E> =>";

        assert_eq!(normalize_signature(single), single);
        assert_eq!(normalize_signature(multiline), single);
        assert_eq!(normalize_signature(prettier_trailing), single);
    }

    #[test]
    fn normalize_signature_preserves_one_tuples_strings_and_real_type_changes() {
        let rust_multi = "pub fn commit(\n    &self,\n    mode: PersistMode,\n) -> (u64,)";
        let rust_single = "pub fn commit(&self, mode: PersistMode) -> (u64,)";
        assert_eq!(normalize_signature(rust_multi), rust_single);

        // Single-element tuple remains distinct from parenthesized type.
        assert_ne!(
            normalize_signature("pub fn id() -> (u64,)"),
            normalize_signature("pub fn id() -> (u64)")
        );

        // String literal interior spacing is preserved verbatim.
        assert_eq!(
            normalize_signature("fn tag(s: &'static str = \"( a , )\")"),
            "fn tag(s: &'static str = \"( a , )\")"
        );

        // Real parameter type change stays distinct.
        assert_ne!(
            normalize_signature("fn add(a: i32, b: i32) -> i32"),
            normalize_signature("fn add(a: i32, b: i64) -> i32")
        );
    }
}
