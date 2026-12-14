//! Zig (`*.zig`, `build.zig`, `build.zig.zon`) Tree-sitter query adapter and import resolver.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::OnceLock;

use tree_sitter::{Language, Node, Query, QueryCursor, StreamingIterator, Tree};

use crate::index::{ImportResolveCtx, SymbolIndex};
use crate::langs::LanguageSpec;
use crate::model::{
    CHeader, DeclKind, ExternalImport, ImportBinding, ImportDestination, ImportRef,
    ImportResolution, LabelSpan, LanguageId, RepoPath, ResolvedImportTarget, SymbolSpan, ZigImport,
};
use crate::paths::{dir_of, normalize_rel_path};
use crate::query::{
    DeclSpec, SpanBuilder, brace_or_semi_signature, compile_query,
    extract_comment_labels_from_tree, node_header_before_trim, parse_tree, path_is_test_or_bench,
    path_module_parts, strip_quotes,
};

const MAX_REEXPORT_HOPS: usize = 12;

const SYMBOLS_SCM: &str = include_str!("../../queries/zig/symbols.scm");
static QUERY: OnceLock<Query> = OnceLock::new();

/// Tree-sitter language adapter for Zig (`*.zig`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ZigLang;

impl ZigLang {
    fn query(&self) -> &'static Query {
        QUERY.get_or_init(|| compile_query(&tree_sitter_zig::LANGUAGE.into(), SYMBOLS_SCM))
    }

    /// Parse `source` once and extract spans, comment labels (for production files),
    /// per-file selector/re-export facts, and optional `build.zig` module declarations.
    pub(crate) fn extract_indexed(
        path: &Path,
        source: &str,
        production: bool,
    ) -> (
        Vec<SymbolSpan>,
        Vec<LabelSpan>,
        ZigFile,
        Option<ZigBuildManifest>,
    ) {
        let lang = Self;
        let Some(tree) = parse_tree(&lang.ts_language(path), source) else {
            return (Vec::new(), Vec::new(), ZigFile::default(), None);
        };
        let spans = lang.extract_symbols_with_scope(path, source, &tree, production);
        let labels = if production {
            extract_comment_labels_from_tree(
                tree.root_node(),
                path,
                source,
                lang.comment_node_kinds(),
            )
        } else {
            Vec::new()
        };
        let zig_file = ZigFile::collect(tree.root_node(), source.as_bytes(), &spans);
        let build_manifest = is_build_zig(path)
            .then(|| ZigBuildManifest::extract(tree.root_node(), source.as_bytes()));
        (spans, labels, zig_file, build_manifest)
    }

    fn extract_symbols_with_scope(
        &self,
        path: &Path,
        source: &str,
        tree: &Tree,
        skip_test_imports: bool,
    ) -> Vec<SymbolSpan> {
        let mut out = SpanBuilder::new(path, zig_module(path), source);
        let path_is_test = path_is_test_or_bench(path);
        let file_dir = dir_of(out.file().as_str()).to_owned();

        let query = self.query();
        let src = source.as_bytes();
        let mut cursor = QueryCursor::new();
        let mut matches = cursor.matches(query, tree.root_node(), src);

        while let Some(m) = matches.next() {
            let mut item_node: Option<(&str, Node<'_>)> = None;
            let mut builtin_node: Option<Node<'_>> = None;
            let mut arg_node: Option<Node<'_>> = None;

            for cap in m.captures() {
                let cap_name = query.capture_names()[cap.index as usize];
                match cap_name {
                    "builtin" => builtin_node = Some(cap.node),
                    "arg" => arg_node = Some(cap.node),
                    other => item_node = Some((other, cap.node)),
                }
            }

            let Some((tag, node)) = item_node else {
                continue;
            };

            match tag {
                "function" => {
                    let Some(ctx) = zig_enclosing_context(node, src) else {
                        continue;
                    };
                    if ctx.in_local_block || ctx.in_test {
                        continue;
                    }
                    let Some(name_node) = node.child_by_field_name("name") else {
                        continue;
                    };
                    let Ok(name) = name_node.utf8_text(src) else {
                        continue;
                    };
                    let body = node.child_by_field_name("body");
                    let has_pub = has_keyword(node, "pub");
                    let has_export = has_keyword(node, "export");
                    let is_public = (has_pub || has_export) && ctx.all_public && !path_is_test;
                    let (kind, qualified) = qualify_in_containers(&ctx.containers, name, true);
                    let sig = brace_or_semi_signature(node, src, body);

                    out.push_decl(
                        DeclSpec::new(node, kind, name)
                            .qualified(qualified)
                            .public(is_public)
                            .definition(body.is_some())
                            .signature(sig),
                    );
                }
                "var_decl" => {
                    if !is_container_member(node) {
                        continue;
                    }
                    let Some(ctx) = zig_enclosing_context(node, src) else {
                        continue;
                    };
                    if ctx.in_local_block || ctx.in_test {
                        continue;
                    }
                    let Some(parsed) = parse_var_decl(node, src) else {
                        continue;
                    };
                    let is_public =
                        (parsed.has_pub || parsed.has_export) && ctx.all_public && !path_is_test;

                    if let Some(init) = parsed.init_node
                        && let Some((_, raw_spec, _members)) = unwrap_import_chain(init, src)
                    {
                        if !(ctx.in_test && skip_test_imports) && !raw_spec.is_empty() {
                            let import_ref = classify_zig_import(&file_dir, &raw_spec);
                            out.push_import_in(
                                node,
                                zig_module(path),
                                raw_spec,
                                import_ref,
                                Some(ImportBinding {
                                    local_name: Some(parsed.name.to_owned()),
                                    is_reexport: is_public,
                                }),
                            );
                        }
                        continue;
                    }

                    let (kind, is_definition, sig) = classify_var_decl(&parsed, node, src);
                    let (_, qualified) = qualify_in_containers(&ctx.containers, parsed.name, false);

                    out.push_decl(
                        DeclSpec::new(node, kind, parsed.name)
                            .qualified(qualified)
                            .public(is_public)
                            .definition(is_definition)
                            .signature(sig),
                    );
                }
                "test_decl" => {
                    let Some(ctx) = zig_enclosing_context(node, src) else {
                        continue;
                    };
                    if ctx.in_local_block {
                        continue;
                    }
                    let Some((leaf, qualified)) = extract_test_name(node, &ctx.containers, src)
                    else {
                        continue;
                    };
                    let sig = node_header_before_trim(
                        node,
                        src,
                        node.child_by_field_name("body").or_else(|| {
                            let mut w = node.walk();
                            node.named_children(&mut w).find(|c| c.kind() == "block")
                        }),
                        &['{', ' '],
                    );
                    out.push_decl(
                        DeclSpec::new(node, DeclKind::Function, &leaf)
                            .qualified(qualified)
                            .public(false)
                            .test(true)
                            .signature(sig),
                    );
                }
                "usingnamespace" => {
                    if !is_container_member(node) {
                        continue;
                    }
                    let Some(ctx) = zig_enclosing_context(node, src) else {
                        continue;
                    };
                    if ctx.in_local_block || (ctx.in_test && skip_test_imports) {
                        continue;
                    }
                    let has_pub = has_keyword(node, "pub");
                    if let Some(expr) = first_named_non_comment_child(node)
                        && let Some((_, raw_spec, _)) = unwrap_import_chain(expr, src)
                        && !raw_spec.is_empty()
                    {
                        let import_ref = classify_zig_import(&file_dir, &raw_spec);
                        out.push_import_in(
                            node,
                            zig_module(path),
                            raw_spec,
                            import_ref,
                            Some(ImportBinding {
                                local_name: Some("*".to_owned()),
                                is_reexport: has_pub && ctx.all_public && !path_is_test,
                            }),
                        );
                    }
                }
                "builtin_call" => {
                    let (Some(builtin), Some(arg)) = (builtin_node, arg_node) else {
                        continue;
                    };
                    if !is_first_argument(arg) {
                        continue;
                    }
                    let Ok(builtin_name) = builtin.utf8_text(src) else {
                        continue;
                    };
                    if !matches!(builtin_name, "@import" | "@cInclude") {
                        continue;
                    }
                    if builtin_name == "@import" && is_bound_container_import(node) {
                        continue;
                    }
                    if skip_test_imports && is_inside_test_decl(node) {
                        continue;
                    }
                    let Ok(raw_literal) = arg.utf8_text(src) else {
                        continue;
                    };
                    let raw_spec = strip_quotes(raw_literal).to_owned();
                    if raw_spec.is_empty() {
                        continue;
                    }
                    match builtin_name {
                        "@import" => {
                            let import_ref = classify_zig_import(&file_dir, &raw_spec);
                            out.push_import(node, raw_spec, import_ref);
                        }
                        "@cInclude" => {
                            out.push_import(
                                node,
                                raw_spec.clone(),
                                ImportRef::CHeader(CHeader::Local { path: raw_spec }),
                            );
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }

        out.finish()
    }
}

impl LanguageSpec for ZigLang {
    fn language_id(&self) -> LanguageId {
        LanguageId::Zig
    }

    fn ts_language(&self, _path: &Path) -> Language {
        tree_sitter_zig::LANGUAGE.into()
    }

    fn comment_node_kinds(&self) -> &'static [&'static str] {
        &["comment"]
    }

    fn extract_symbols_from_tree(&self, path: &Path, source: &str, tree: &Tree) -> Vec<SymbolSpan> {
        self.extract_symbols_with_scope(path, source, tree, !path_is_test_or_bench(path))
    }

    fn resolve_import(&self, ctx: &ImportResolveCtx<'_>, import: &ImportRef) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for target in self.resolve_import_detailed(ctx, import) {
            if seen.insert(target.file.clone()) {
                out.push(target.file);
            }
        }
        out
    }

    fn resolve_import_detailed(
        &self,
        ctx: &ImportResolveCtx<'_>,
        import: &ImportRef,
    ) -> Vec<ResolvedImportTarget> {
        let ImportRef::ZigImport(zig) = import else {
            return Vec::new();
        };
        resolve_zig_import_with_names(ctx, zig, None).files
    }
}

fn zig_module(path: &Path) -> String {
    path_module_parts(path, &["zig"]).join("::")
}

fn is_build_zig(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()) == Some("build.zig")
}

fn classify_zig_import(from_dir: &str, raw_spec: &str) -> ImportRef {
    if raw_spec.ends_with(".zig") || raw_spec.contains('/') {
        let normalized = normalize_rel_path(from_dir, raw_spec).map(|p| RepoPath::new(&p));
        ImportRef::ZigImport(ZigImport::RelativeFile {
            raw: raw_spec.to_owned(),
            normalized,
        })
    } else {
        ImportRef::ZigImport(ZigImport::Module(raw_spec.to_owned()))
    }
}

/// Per-file selector, re-export, and local declaration metadata for Zig import resolution.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ZigFile {
    /// Member names read through each local identifier (`ident.Member`).
    selectors: BTreeMap<String, BTreeSet<String>>,
    /// Direct member accesses on inline/bound `@import("...")` keyed by `(start_line, specifier)`.
    inline_members: BTreeMap<(usize, String), BTreeSet<String>>,
    /// `pub const` / `pub usingnamespace` re-exports declared at file/container scope.
    reexports: Vec<ZigReexport>,
    /// Top-level concrete declarations defined directly in this file.
    local_decls: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ZigReexport {
    line: usize,
    exported_name: Option<String>,
    target_raw: String,
    target_member: Option<String>,
}

impl ZigFile {
    fn collect(root: Node<'_>, src: &[u8], spans: &[SymbolSpan]) -> Self {
        let mut file = Self::default();
        for span in spans {
            if span.as_decl().is_some() && !span.is_test() && !span.qualified.contains("::") {
                file.local_decls.insert(span.name.clone());
            }
        }

        let mut cursor = root.walk();
        let mut descend = true;
        loop {
            let node = cursor.node();
            if descend {
                match node.kind() {
                    "field_expression" => {
                        if let Some(obj) = node.child_by_field_name("object")
                            && let Some(member) = node
                                .child_by_field_name("member")
                                .and_then(|m| m.utf8_text(src).ok())
                        {
                            if obj.kind() == "identifier"
                                && let Ok(ident) = obj.utf8_text(src)
                            {
                                file.selectors
                                    .entry(ident.to_owned())
                                    .or_default()
                                    .insert(member.to_owned());
                            } else if let Some((builtin, raw_spec, chain)) =
                                unwrap_import_chain(node, src)
                                && !is_bound_container_import(builtin)
                                && chain.len() == 1
                                && !raw_spec.is_empty()
                            {
                                file.inline_members
                                    .entry((builtin.start_position().row + 1, raw_spec))
                                    .or_default()
                                    .insert(member.to_owned());
                            }
                        }
                    }
                    "variable_declaration" => {
                        if is_container_member(node)
                            && let Some(parsed) = parse_var_decl(node, src)
                            && let Some(init) = parsed.init_node
                            && let Some((_, raw_spec, members)) = unwrap_import_chain(init, src)
                            && !raw_spec.is_empty()
                        {
                            if let Some(member) = members.first() {
                                file.inline_members
                                    .entry((node.start_position().row + 1, raw_spec.clone()))
                                    .or_default()
                                    .insert(member.clone());
                            }
                            if parsed.has_pub || parsed.has_export {
                                file.reexports.push(ZigReexport {
                                    line: node.start_position().row + 1,
                                    exported_name: Some(parsed.name.to_owned()),
                                    target_raw: raw_spec,
                                    target_member: members.first().cloned(),
                                });
                            }
                        }
                    }
                    "using_namespace_declaration" => {
                        if is_container_member(node)
                            && has_keyword(node, "pub")
                            && let Some(expr) = first_named_non_comment_child(node)
                            && let Some((_, raw_spec, members)) = unwrap_import_chain(expr, src)
                            && !raw_spec.is_empty()
                        {
                            file.reexports.push(ZigReexport {
                                line: node.start_position().row + 1,
                                exported_name: None,
                                target_raw: raw_spec,
                                target_member: members.first().cloned(),
                            });
                        }
                    }
                    _ => {}
                }
            }
            if descend && cursor.goto_first_child() {
                continue;
            }
            if cursor.goto_next_sibling() {
                descend = true;
                continue;
            }
            if !cursor.goto_parent() {
                break;
            }
            descend = false;
        }

        file
    }
}

/// Module mappings and root entry points extracted from `build.zig` via Tree-sitter.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ZigBuildManifest {
    modules: BTreeMap<String, ZigModuleTarget>,
    root_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ZigModuleTarget {
    /// Relative path to root source file (e.g. `"src/core/root.zig"`).
    Path(String),
    /// Named module from a `build.zig.zon` dependency (`b.dependency("dep", .{}).module("mod")`).
    DepModule {
        dep_name: String,
        module_name: String,
    },
}

impl ZigBuildManifest {
    fn extract(root: Node<'_>, src: &[u8]) -> Self {
        let mut manifest = Self::default();
        let mut module_vars: BTreeMap<String, ZigModuleTarget> = BTreeMap::new();
        let mut dep_vars: BTreeMap<String, String> = BTreeMap::new();

        // Collect variable bindings (`const mod = b.createModule(...)`, `const dep = b.dependency(...)`)
        // first, then resolve module registration calls across the `build.zig` AST.
        let mut cursor = root.walk();
        let mut descend = true;
        loop {
            let node = cursor.node();
            if descend {
                if node.kind() == "variable_declaration"
                    && let Some(parsed) = parse_var_decl(node, src)
                    && let Some(init) = parsed.init_node
                {
                    if let Some((method, args)) = call_method_and_args(init, src) {
                        match method {
                            "createModule" | "addModule" => {
                                let opts_idx = usize::from(method == "addModule");
                                if let Some(opts) = args.get(opts_idx).copied()
                                    && let Some(path) = extract_root_source_file(opts, src)
                                {
                                    module_vars.insert(
                                        parsed.name.to_owned(),
                                        ZigModuleTarget::Path(path),
                                    );
                                }
                            }
                            "dependency" => {
                                if let Some(dep_name) =
                                    args.first().and_then(|n| unquote_string_node(*n, src))
                                {
                                    dep_vars.insert(parsed.name.to_owned(), dep_name);
                                }
                            }
                            "module" => {
                                if let Some(target) = resolve_dep_module_call(init, &dep_vars, src)
                                {
                                    module_vars.insert(parsed.name.to_owned(), target);
                                }
                            }
                            _ => {}
                        }
                    }
                } else if node.kind() == "call_expression"
                    && let Some((method, args)) = call_method_and_args(node, src)
                {
                    match method {
                        "addModule" | "addAnonymousImport" => {
                            if let Some(mod_name) =
                                args.first().and_then(|n| unquote_string_node(*n, src))
                                && let Some(opts) = args.get(1).copied()
                            {
                                if let Some(path) = extract_root_source_file(opts, src) {
                                    manifest
                                        .modules
                                        .insert(mod_name.clone(), ZigModuleTarget::Path(path));
                                }
                                collect_imports_field(
                                    opts,
                                    &module_vars,
                                    &dep_vars,
                                    src,
                                    &mut manifest,
                                );
                            }
                        }
                        "createModule" => {
                            if let Some(opts) = args.first().copied() {
                                collect_imports_field(
                                    opts,
                                    &module_vars,
                                    &dep_vars,
                                    src,
                                    &mut manifest,
                                );
                            }
                        }
                        "addImport" => {
                            if let Some(mod_name) =
                                args.first().and_then(|n| unquote_string_node(*n, src))
                                && let Some(mod_expr) = args.get(1).copied()
                                && let Some(target) =
                                    resolve_module_expr(mod_expr, &module_vars, &dep_vars, src)
                            {
                                manifest.modules.insert(mod_name, target);
                            }
                        }
                        "addExecutable" | "addStaticLibrary" | "addSharedLibrary"
                        | "addLibrary" => {
                            if let Some(opts) = args.first().copied() {
                                if let Some(path) = extract_root_source_file(opts, src) {
                                    push_unique(&mut manifest.root_files, path);
                                }
                                if let Some(root_mod) = struct_field_value(opts, "root_module", src)
                                {
                                    if let Some(ZigModuleTarget::Path(path)) =
                                        resolve_module_expr(root_mod, &module_vars, &dep_vars, src)
                                    {
                                        push_unique(&mut manifest.root_files, path);
                                    }
                                    if let Some((_, mod_args)) = call_method_and_args(root_mod, src)
                                        && let Some(mod_opts) = mod_args.first().copied()
                                    {
                                        collect_imports_field(
                                            mod_opts,
                                            &module_vars,
                                            &dep_vars,
                                            src,
                                            &mut manifest,
                                        );
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            if descend && cursor.goto_first_child() {
                continue;
            }
            if cursor.goto_next_sibling() {
                descend = true;
                continue;
            }
            if !cursor.goto_parent() {
                break;
            }
            descend = false;
        }

        manifest
    }
}

/// Package metadata parsed from `build.zig.zon`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ZigZonManifest {
    pub(crate) name: Option<String>,
    pub(crate) local_deps: BTreeMap<String, String>,
}

impl ZigZonManifest {
    /// Parse `.name` and local `.dependencies.<dep>.path` entries from `build.zig.zon`.
    pub(crate) fn parse(source: &str) -> Self {
        let mut manifest = Self::default();
        let tokens = tokenize_zon(source);
        let mut depth: usize = 0;
        let mut in_deps = false;
        let mut deps_depth = 0usize;
        let mut current_dep: Option<(String, usize)> = None;
        let mut i = 0;

        while i < tokens.len() {
            match &tokens[i] {
                ZonTok::LBrace => {
                    depth += 1;
                    i += 1;
                }
                ZonTok::RBrace => {
                    if let Some((_, dep_d)) = &current_dep
                        && depth == *dep_d
                    {
                        current_dep = None;
                    }
                    if in_deps && depth == deps_depth {
                        in_deps = false;
                    }
                    depth = depth.saturating_sub(1);
                    i += 1;
                }
                ZonTok::DotIdent(field) if i + 2 < tokens.len() && tokens[i + 1] == ZonTok::Eq => {
                    if depth == 1 && field == "name" {
                        match &tokens[i + 2] {
                            ZonTok::DotIdent(val) | ZonTok::Str(val) if !val.is_empty() => {
                                manifest.name = Some(val.clone());
                            }
                            _ => {}
                        }
                        i += 3;
                        continue;
                    }
                    if depth == 1
                        && field == "dependencies"
                        && i + 3 < tokens.len()
                        && tokens[i + 2] == ZonTok::Dot
                        && tokens[i + 3] == ZonTok::LBrace
                    {
                        in_deps = true;
                        deps_depth = depth + 1;
                        depth += 1;
                        i += 4;
                        continue;
                    }
                    if in_deps
                        && depth == deps_depth
                        && i + 3 < tokens.len()
                        && tokens[i + 2] == ZonTok::Dot
                        && tokens[i + 3] == ZonTok::LBrace
                    {
                        depth += 1;
                        current_dep = Some((field.clone(), depth));
                        i += 4;
                        continue;
                    }
                    if let Some((dep_name, dep_d)) = &current_dep
                        && depth == *dep_d
                        && field == "path"
                        && let ZonTok::Str(path) = &tokens[i + 2]
                        && !path.is_empty()
                    {
                        manifest.local_deps.insert(dep_name.clone(), path.clone());
                        i += 3;
                        continue;
                    }
                    i += 1;
                }
                _ => i += 1,
            }
        }
        manifest
    }
}

/// Extract package `.name` from a `build.zig.zon` manifest.
#[must_use]
pub fn zig_zon_package_name(source: &str) -> Option<String> {
    ZigZonManifest::parse(source).name
}

#[derive(Debug, PartialEq, Eq)]
enum ZonTok {
    LBrace,
    RBrace,
    Eq,
    Dot,
    DotIdent(String),
    Str(String),
    Other,
}

fn tokenize_zon(source: &str) -> Vec<ZonTok> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b',' {
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b'{' => {
                out.push(ZonTok::LBrace);
                i += 1;
            }
            b'}' => {
                out.push(ZonTok::RBrace);
                i += 1;
            }
            b'=' => {
                out.push(ZonTok::Eq);
                i += 1;
            }
            b'"' => {
                i += 1;
                let start = i;
                let mut escaped = false;
                while i < bytes.len() {
                    if escaped {
                        escaped = false;
                    } else if bytes[i] == b'\\' {
                        escaped = true;
                    } else if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                let raw = String::from_utf8_lossy(&bytes[start..i]).into_owned();
                out.push(ZonTok::Str(raw));
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'.' => {
                if bytes
                    .get(i + 1)
                    .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
                {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                    let ident = String::from_utf8_lossy(&bytes[start..i]).into_owned();
                    out.push(ZonTok::DotIdent(ident));
                } else {
                    out.push(ZonTok::Dot);
                    i += 1;
                }
            }
            _ => {
                out.push(ZonTok::Other);
                i += 1;
            }
        }
    }
    out
}

/// Exported names read by `span` from its Zig `@import(...)` target, or `None` for star/whole imports.
pub(crate) fn import_names(index: &SymbolIndex, span: &SymbolSpan) -> Option<BTreeSet<String>> {
    let ImportRef::ZigImport(zig) = span.import_ref()? else {
        return None;
    };
    let file = index.zig_files.get(span.file.as_str())?;
    if let Some(binding) = span.import_binding() {
        let local = binding.local_name.as_deref()?;
        if local == "*" {
            return None;
        }
        // Check if this binding was `const M = @import("...").M;` (direct member access on the import).
        if let Some(inline_set) = file
            .inline_members
            .get(&(span.start_line(), zig.specifier().to_owned()))
        {
            return (!inline_set.is_empty()).then(|| inline_set.clone());
        }
        let selectors = file.selectors.get(local)?;
        return (!selectors.is_empty()).then(|| selectors.clone());
    }
    let inline_set = file
        .inline_members
        .get(&(span.start_line(), zig.specifier().to_owned()))?;
    (!inline_set.is_empty()).then(|| inline_set.clone())
}

/// Resolve a Zig import `SymbolSpan` to workspace files, external modules, and read symbol names.
pub(crate) fn resolve_span(
    ctx: &ImportResolveCtx<'_>,
    zig: &ZigImport,
    span: &SymbolSpan,
) -> ImportResolution {
    let requested = import_names(ctx.index, span);
    resolve_zig_import_with_names(ctx, zig, requested.as_ref())
}

fn resolve_zig_import_with_names(
    ctx: &ImportResolveCtx<'_>,
    zig: &ZigImport,
    requested: Option<&BTreeSet<String>>,
) -> ImportResolution {
    let mut resolution = ImportResolution::default();
    let initial = resolve_zig_specifier(ctx.index, ctx.from_file, zig);
    if initial.is_empty() {
        return resolution;
    }

    let mut visited_files: BTreeSet<(String, Option<String>)> = BTreeSet::new();
    let mut emitted_files: BTreeMap<String, Option<(String, usize)>> = BTreeMap::new();
    let mut emitted_ext: BTreeMap<ExternalImport, Option<(String, usize)>> = BTreeMap::new();
    let mut whole_files: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<ZigHop> = VecDeque::new();

    for target in initial {
        match target {
            ZigTarget::File(file) => {
                if let Some(names) = requested {
                    for name in names {
                        queue.push_back(ZigHop {
                            file: file.clone(),
                            requested: Some(name.clone()),
                            first_hop: None,
                            depth: 0,
                        });
                    }
                } else {
                    queue.push_back(ZigHop {
                        file,
                        requested: None,
                        first_hop: None,
                        depth: 0,
                    });
                }
            }
            ZigTarget::External(ext) => {
                emitted_ext.entry(ext).or_insert(None);
            }
        }
    }

    while let Some(hop) = queue.pop_front() {
        if hop.depth > MAX_REEXPORT_HOPS {
            continue;
        }
        if !visited_files.insert((hop.file.clone(), hop.requested.clone())) {
            continue;
        }
        let in_prod = ctx.index.contains_file(&hop.file);
        let Some(zig_file) = ctx.index.zig_files.get(&hop.file) else {
            if in_prod && hop.file != ctx.from_file {
                emitted_files.entry(hop.file).or_insert(hop.first_hop);
            }
            continue;
        };

        let mut forwarded = false;
        if let Some(req_name) = &hop.requested {
            if zig_file.local_decls.contains(req_name) {
                if in_prod && hop.file != ctx.from_file {
                    record_file_hit(&mut emitted_files, hop.file.clone(), hop.first_hop.clone());
                    if requested.is_some() {
                        resolution
                            .names
                            .entry(hop.file.clone())
                            .or_default()
                            .insert(req_name.clone());
                    }
                }
                continue;
            }

            for reexport in &zig_file.reexports {
                let matches = match &reexport.exported_name {
                    Some(exp) => exp == req_name,
                    None => true, // `pub usingnamespace`
                };
                if !matches {
                    continue;
                }
                let next_req = match (&reexport.exported_name, &reexport.target_member) {
                    (Some(_), Some(member)) => Some(member.clone()),
                    (Some(_), None) => None, // `pub const sub = @import("sub.zig");`
                    (None, _) => Some(req_name.clone()),
                };
                let next_hop = hop
                    .first_hop
                    .clone()
                    .or_else(|| Some((hop.file.clone(), reexport.line)));
                let target_ref = classify_zig_import(dir_of(&hop.file), &reexport.target_raw);
                let next_zig = match &target_ref {
                    ImportRef::ZigImport(z) => z,
                    _ => continue,
                };
                for dest in resolve_zig_specifier(ctx.index, &hop.file, next_zig) {
                    forwarded = true;
                    match dest {
                        ZigTarget::File(next_file) => {
                            queue.push_back(ZigHop {
                                file: next_file,
                                requested: next_req.clone(),
                                first_hop: next_hop.clone(),
                                depth: hop.depth + 1,
                            });
                        }
                        ZigTarget::External(ext) => {
                            emitted_ext.entry(ext).or_insert_with(|| next_hop.clone());
                        }
                    }
                }
            }
        } else {
            // Whole-module import (`requested == None`): follow all re-exports, and also retain
            // this file if it is in production and either defines local declarations or has no
            // re-exports (or is not a pure ignored barrel).
            for reexport in &zig_file.reexports {
                let next_hop = hop
                    .first_hop
                    .clone()
                    .or_else(|| Some((hop.file.clone(), reexport.line)));
                let target_ref = classify_zig_import(dir_of(&hop.file), &reexport.target_raw);
                let next_zig = match &target_ref {
                    ImportRef::ZigImport(z) => z,
                    _ => continue,
                };
                for dest in resolve_zig_specifier(ctx.index, &hop.file, next_zig) {
                    forwarded = true;
                    match dest {
                        ZigTarget::File(next_file) => {
                            queue.push_back(ZigHop {
                                file: next_file,
                                requested: reexport.target_member.clone(),
                                first_hop: next_hop.clone(),
                                depth: hop.depth + 1,
                            });
                        }
                        ZigTarget::External(ext) => {
                            emitted_ext.entry(ext).or_insert_with(|| next_hop.clone());
                        }
                    }
                }
            }
            if in_prod
                && hop.file != ctx.from_file
                && (!zig_file.local_decls.is_empty() || !forwarded)
            {
                whole_files.insert(hop.file.clone());
                record_file_hit(&mut emitted_files, hop.file.clone(), hop.first_hop.clone());
            }
            continue;
        }

        if in_prod && hop.file != ctx.from_file && !forwarded {
            record_file_hit(&mut emitted_files, hop.file.clone(), hop.first_hop.clone());
            if let Some(req_name) = hop.requested
                && requested.is_some()
            {
                resolution
                    .names
                    .entry(hop.file)
                    .or_default()
                    .insert(req_name);
            }
        }
    }

    for (file, via) in emitted_files {
        resolution.add(ImportDestination::File(file), via);
    }
    for (ext, via) in emitted_ext {
        resolution.add(ImportDestination::External(ext), via);
    }
    // If any target file was reached without tracked names (e.g. forwarded through a module alias),
    // drop partial `names` entries for files that should match whole-file.
    if requested.is_none() {
        resolution.names.clear();
    } else {
        let valid_files: BTreeSet<&str> = resolution
            .files
            .iter()
            .map(|target| target.file.as_str())
            .collect();
        resolution
            .names
            .retain(|file, _| valid_files.contains(file.as_str()) && !whole_files.contains(file));
    }
    resolution
}

struct ZigHop {
    file: String,
    requested: Option<String>,
    first_hop: Option<(String, usize)>,
    depth: usize,
}

fn record_file_hit(
    emitted: &mut BTreeMap<String, Option<(String, usize)>>,
    file: String,
    via: Option<(String, usize)>,
) {
    match emitted.get_mut(&file) {
        Some(existing) => {
            // Prefer direct hit (`None`) over a forwarded hop (`Some(...)`).
            if existing.is_some() && via.is_none() {
                *existing = None;
            }
        }
        None => {
            emitted.insert(file, via);
        }
    }
}

enum ZigTarget {
    File(String),
    External(ExternalImport),
}

fn resolve_zig_specifier(index: &SymbolIndex, from_file: &str, zig: &ZigImport) -> Vec<ZigTarget> {
    match zig {
        ZigImport::RelativeFile { normalized, .. } => normalized
            .as_ref()
            .filter(|norm| index.zig_files.contains_key(norm.as_str()))
            .map(|norm| vec![ZigTarget::File(norm.to_string())])
            .unwrap_or_default(),
        ZigImport::Module(name) => resolve_zig_module_name(index, from_file, name),
    }
}

fn resolve_zig_module_name(index: &SymbolIndex, from_file: &str, name: &str) -> Vec<ZigTarget> {
    if matches!(name, "" | "std" | "builtin" | "build.zig.zon") || name.ends_with(".zon") {
        return Vec::new();
    }
    if name == "root" {
        if let Some((build_dir, build)) = index.zig_build_for(from_file) {
            let base_dir = if build_dir.is_empty() { "." } else { build_dir };
            let hits: Vec<_> = build
                .root_files
                .iter()
                .filter_map(|rel| normalize_rel_path(base_dir, rel))
                .filter(|norm| index.zig_files.contains_key(norm))
                .map(ZigTarget::File)
                .collect();
            if !hits.is_empty() {
                return hits;
            }
        }
        if let Some((pkg_dir, _)) = index.zig_package_for(from_file) {
            let base_dir = if pkg_dir.is_empty() { "." } else { pkg_dir };
            for candidate in ["src/root.zig", "src/main.zig"] {
                if let Some(norm) = normalize_rel_path(base_dir, candidate)
                    && index.zig_files.contains_key(&norm)
                {
                    return vec![ZigTarget::File(norm)];
                }
            }
        }
        return Vec::new();
    }

    for (build_dir, build) in index.zig_builds_above(from_file) {
        if let Some(target) = build.modules.get(name) {
            let base_dir = if build_dir.is_empty() { "." } else { build_dir };
            match target {
                ZigModuleTarget::Path(rel) => {
                    if let Some(norm) = normalize_rel_path(base_dir, rel)
                        && index.zig_files.contains_key(&norm)
                    {
                        return vec![ZigTarget::File(norm)];
                    }
                }
                ZigModuleTarget::DepModule {
                    dep_name,
                    module_name,
                } => {
                    if let Some(resolved) =
                        resolve_local_zon_dep(index, build_dir, dep_name, module_name)
                    {
                        return vec![ZigTarget::File(resolved)];
                    }
                }
            }
        }
    }

    for (pkg_dir, pkg) in index.zig_packages_above(from_file) {
        if pkg.local_deps.contains_key(name)
            && let Some(resolved) = resolve_local_zon_dep(index, pkg_dir, name, name)
        {
            return vec![ZigTarget::File(resolved)];
        }
    }

    vec![ZigTarget::External(ExternalImport::ZigModule(
        name.to_owned(),
    ))]
}

fn resolve_local_zon_dep(
    index: &SymbolIndex,
    from_dir: &str,
    dep_name: &str,
    module_name: &str,
) -> Option<String> {
    let anchor_file = if from_dir.is_empty() {
        "build.zig.zon".to_owned()
    } else {
        format!("{from_dir}/build.zig.zon")
    };
    let (pkg_dir, pkg) = index
        .zig_packages_above(&anchor_file)
        .find(|(_, pkg)| pkg.local_deps.contains_key(dep_name))?;
    let rel_dep = pkg.local_deps.get(dep_name)?;
    let base_dir = if pkg_dir.is_empty() { "." } else { pkg_dir };
    let dep_dir = normalize_rel_path(base_dir, rel_dep)?;
    let dep_base = if dep_dir.is_empty() { "." } else { &dep_dir };
    if let Some(dep_build) = index.zig_build_at(&dep_dir)
        && let Some(ZigModuleTarget::Path(rel)) = dep_build.modules.get(module_name)
        && let Some(norm) = normalize_rel_path(dep_base, rel)
        && index.zig_files.contains_key(&norm)
    {
        return Some(norm);
    }
    for candidate in ["src/root.zig", "src/main.zig"] {
        if let Some(norm) = normalize_rel_path(dep_base, candidate)
            && index.zig_files.contains_key(&norm)
        {
            return Some(norm);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// AST helpers (iterative, non-recursive)
// ---------------------------------------------------------------------------

struct EnclosingContext {
    containers: Vec<(String, bool)>,
    all_public: bool,
    in_local_block: bool,
    in_test: bool,
}

fn zig_enclosing_context(node: Node<'_>, src: &[u8]) -> Option<EnclosingContext> {
    let mut containers: Vec<(String, bool)> = Vec::new();
    let mut in_local_block = false;
    let mut in_test = false;
    let mut cur = node.parent();

    while let Some(parent) = cur {
        match parent.kind() {
            "source_file" => break,
            "test_declaration" => {
                in_test = true;
                cur = parent.parent();
            }
            "block" => {
                in_local_block = true;
                cur = parent.parent();
            }
            "struct_declaration" | "enum_declaration" | "union_declaration"
            | "opaque_declaration" => {
                if let Some((name, is_pub, next_parent)) = enclosing_container_owner(parent, src) {
                    containers.push((name, is_pub));
                    cur = next_parent;
                } else {
                    in_local_block = true;
                    break;
                }
            }
            _ => {
                cur = parent.parent();
            }
        }
    }

    containers.reverse();
    let all_public = containers.iter().all(|(_, is_pub)| *is_pub);
    Some(EnclosingContext {
        containers,
        all_public,
        in_local_block,
        in_test,
    })
}

/// Resolve the owning `(name, is_public, ancestor_to_continue_from)` of a container node,
/// supporting both `const Foo = struct { ... };` and `fn List(...) type { return struct { ... }; }`.
fn enclosing_container_owner<'a>(
    container: Node<'a>,
    src: &[u8],
) -> Option<(String, bool, Option<Node<'a>>)> {
    let parent = container.parent()?;
    if parent.kind() == "variable_declaration" {
        if !is_container_member(parent) {
            return None;
        }
        let parsed = parse_var_decl(parent, src)?;
        let is_pub = parsed.has_pub || parsed.has_export;
        return Some((parsed.name.to_owned(), is_pub, parent.parent()));
    }
    if parent.kind() == "return_expression"
        && let Some(expr_stmt) = parent
            .parent()
            .filter(|n| n.kind() == "expression_statement")
        && let Some(block) = expr_stmt.parent().filter(|n| n.kind() == "block")
        && let Some(func) = block
            .parent()
            .filter(|n| n.kind() == "function_declaration")
        && let Some(name) = func
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(src).ok())
    {
        let is_pub = has_keyword(func, "pub") || has_keyword(func, "export");
        return Some((name.to_owned(), is_pub, func.parent()));
    }
    None
}

fn is_container_member(node: Node<'_>) -> bool {
    node.parent().is_some_and(|p| {
        matches!(
            p.kind(),
            "source_file"
                | "struct_declaration"
                | "enum_declaration"
                | "union_declaration"
                | "opaque_declaration"
        )
    })
}

fn qualify_in_containers(
    containers: &[(String, bool)],
    name: &str,
    is_callable: bool,
) -> (DeclKind, String) {
    if containers.is_empty() {
        (
            if is_callable {
                DeclKind::Function
            } else {
                DeclKind::Const
            },
            name.to_owned(),
        )
    } else {
        let prefix: Vec<&str> = containers.iter().map(|(n, _)| n.as_str()).collect();
        (
            if is_callable {
                DeclKind::Method
            } else {
                DeclKind::Const
            },
            format!("{}::{name}", prefix.join("::")),
        )
    }
}

fn has_keyword(node: Node<'_>, kw: &str) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|c| c.kind() == kw)
}

struct ParsedVarDecl<'a> {
    has_pub: bool,
    has_export: bool,
    has_extern: bool,
    is_const: bool,
    name: &'a str,
    type_node: Option<Node<'a>>,
    init_node: Option<Node<'a>>,
}

fn parse_var_decl<'a>(node: Node<'a>, src: &'a [u8]) -> Option<ParsedVarDecl<'a>> {
    let mut has_pub = false;
    let mut has_export = false;
    let mut has_extern = false;
    let mut is_const = true;
    let mut saw_kw = false;
    let mut saw_eq = false;
    let mut name: Option<&'a str> = None;
    let mut init_node: Option<Node<'a>> = None;

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "pub" => has_pub = true,
            "export" => has_export = true,
            "extern" => has_extern = true,
            "const" => {
                is_const = true;
                saw_kw = true;
            }
            "var" => {
                is_const = false;
                saw_kw = true;
            }
            "identifier" if saw_kw && name.is_none() => {
                name = child.utf8_text(src).ok();
            }
            "=" => saw_eq = true,
            _ if saw_eq && init_node.is_none() && child.is_named() && child.kind() != "comment" => {
                init_node = Some(child);
            }
            _ => {}
        }
    }

    Some(ParsedVarDecl {
        has_pub,
        has_export,
        has_extern,
        is_const,
        name: name?,
        type_node: node.child_by_field_name("type"),
        init_node,
    })
}

fn classify_var_decl(
    parsed: &ParsedVarDecl<'_>,
    node: Node<'_>,
    src: &[u8],
) -> (DeclKind, bool, Option<String>) {
    if let Some(init) = parsed.init_node {
        match init.kind() {
            "struct_declaration" | "opaque_declaration" => {
                let sig = container_signature(node, init, src);
                return (DeclKind::Struct, true, sig);
            }
            "enum_declaration" | "error_set_declaration" => {
                let sig = container_signature(node, init, src);
                return (DeclKind::Enum, true, sig);
            }
            "union_declaration" => {
                let is_tagged = is_tagged_union(init);
                let sig = container_signature(node, init, src);
                let kind = if is_tagged {
                    DeclKind::Enum
                } else {
                    DeclKind::Struct
                };
                return (kind, true, sig);
            }
            _ => {}
        }
    }
    if parsed.is_const && is_zig_type_alias(parsed.type_node, parsed.init_node, src) {
        return (
            DeclKind::TypeAlias,
            true,
            brace_or_semi_signature(node, src, None),
        );
    }
    if parsed.is_const {
        return (
            DeclKind::Const,
            !(parsed.has_extern && parsed.init_node.is_none()),
            brace_or_semi_signature(node, src, None),
        );
    }
    (
        DeclKind::Static,
        !(parsed.has_extern && parsed.init_node.is_none()),
        brace_or_semi_signature(node, src, None),
    )
}

fn is_tagged_union(union_node: Node<'_>) -> bool {
    let mut cursor = union_node.walk();
    for child in union_node.children(&mut cursor) {
        match child.kind() {
            "(" => return true,
            "{" => return false,
            _ => {}
        }
    }
    false
}

fn container_signature(decl: Node<'_>, container: Node<'_>, src: &[u8]) -> Option<String> {
    let mut cursor = container.walk();
    let brace = container.children(&mut cursor).find(|c| c.kind() == "{");
    node_header_before_trim(decl, src, brace, &['{', ' '])
}

fn is_zig_type_alias(type_node: Option<Node<'_>>, init_node: Option<Node<'_>>, src: &[u8]) -> bool {
    if let Some(ty) = type_node
        && ty.utf8_text(src).ok().map(str::trim) == Some("type")
    {
        return true;
    }
    init_node.is_some_and(|init| {
        matches!(
            init.kind(),
            "pointer_type"
                | "slice_type"
                | "array_type"
                | "nullable_type"
                | "error_union_type"
                | "error_type"
                | "anyframe_type"
                | "function_signature"
                | "builtin_type"
        )
    })
}

fn unwrap_import_chain<'a>(
    expr: Node<'a>,
    src: &'a [u8],
) -> Option<(Node<'a>, String, Vec<String>)> {
    let mut members = Vec::new();
    let mut cur = expr;
    while cur.kind() == "field_expression" {
        let member = cur
            .child_by_field_name("member")
            .and_then(|m| m.utf8_text(src).ok())?;
        members.push(member.to_owned());
        cur = cur.child_by_field_name("object")?;
    }
    if cur.kind() != "builtin_function" {
        return None;
    }
    let mut w = cur.walk();
    let mut children = cur.named_children(&mut w);
    let builtin = children
        .next()
        .filter(|n| n.kind() == "builtin_identifier")?;
    if builtin.utf8_text(src).ok()? != "@import" {
        return None;
    }
    let args = children.next().filter(|n| n.kind() == "arguments")?;
    let first = first_named_non_comment_child(args).filter(|n| n.kind() == "string")?;
    let spec = strip_quotes(first.utf8_text(src).ok()?).to_owned();
    members.reverse();
    Some((cur, spec, members))
}

fn is_bound_container_import(builtin_call: Node<'_>) -> bool {
    let mut cur = builtin_call.parent();
    while let Some(parent) = cur {
        match parent.kind() {
            "field_expression" => cur = parent.parent(),
            "variable_declaration" => return is_container_member(parent),
            "using_namespace_declaration" => return is_container_member(parent),
            _ => return false,
        }
    }
    false
}

fn is_inside_test_decl(node: Node<'_>) -> bool {
    let mut cur = node.parent();
    while let Some(parent) = cur {
        if parent.kind() == "test_declaration" {
            return true;
        }
        cur = parent.parent();
    }
    false
}

fn is_first_argument(arg: Node<'_>) -> bool {
    arg.parent()
        .is_some_and(|args| first_named_non_comment_child(args).is_some_and(|first| first == arg))
}

fn first_named_non_comment_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut w = node.walk();
    node.named_children(&mut w)
        .find(|child| child.kind() != "comment")
}

fn extract_test_name(
    node: Node<'_>,
    containers: &[(String, bool)],
    src: &[u8],
) -> Option<(String, String)> {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "string" => {
                let raw = strip_quotes(child.utf8_text(src).ok()?);
                let leaf = slugify_test_name(raw);
                if leaf.is_empty() {
                    return None;
                }
                let qualified = if containers.is_empty() {
                    leaf.clone()
                } else {
                    let prefix: Vec<&str> = containers.iter().map(|(n, _)| n.as_str()).collect();
                    format!("{}::{leaf}", prefix.join("::"))
                };
                return Some((leaf, qualified));
            }
            "identifier" => {
                let name = child.utf8_text(src).ok()?.to_owned();
                let qualified = if containers.is_empty() {
                    format!("test::{name}")
                } else {
                    let prefix: Vec<&str> = containers.iter().map(|(n, _)| n.as_str()).collect();
                    format!("{}::test::{name}", prefix.join("::"))
                };
                return Some((name, qualified));
            }
            "block" => break,
            _ => {}
        }
    }
    None
}

fn slugify_test_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_us = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

// ---------------------------------------------------------------------------
// build.zig AST extraction helpers
// ---------------------------------------------------------------------------

fn unquote_string_node(node: Node<'_>, src: &[u8]) -> Option<String> {
    (node.kind() == "string")
        .then(|| node.utf8_text(src).ok().map(|s| strip_quotes(s).to_owned()))
        .flatten()
}

fn call_method_and_args<'a>(node: Node<'a>, src: &'a [u8]) -> Option<(&'a str, Vec<Node<'a>>)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let func = node.child_by_field_name("function")?;
    let method = if func.kind() == "field_expression" {
        func.child_by_field_name("member")?.utf8_text(src).ok()?
    } else {
        return None;
    };
    let mut args = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child != func && child.kind() != "comment" {
            args.push(child);
        }
    }
    Some((method, args))
}

fn struct_field_value<'a>(struct_node: Node<'a>, field_name: &str, src: &[u8]) -> Option<Node<'a>> {
    let list = if struct_node.kind() == "anonymous_struct_initializer" {
        first_named_non_comment_child(struct_node)?
    } else if struct_node.kind() == "initializer_list" {
        struct_node
    } else {
        return None;
    };
    let mut cursor = list.walk();
    for child in list.named_children(&mut cursor) {
        match child.kind() {
            "field_initializer" => {
                let mut fw = child.walk();
                let mut named = child.named_children(&mut fw);
                let Some(ident) = named.next().filter(|n| n.kind() == "identifier") else {
                    continue;
                };
                if ident.utf8_text(src).ok() == Some(field_name) {
                    return named.find(|n| n.kind() != "comment");
                }
            }
            "assignment_expression" => {
                let Some(left) = child.child_by_field_name("left") else {
                    continue;
                };
                if left.kind() == "field_expression"
                    && left.child_by_field_name("object").is_none()
                    && left
                        .child_by_field_name("member")
                        .and_then(|m| m.utf8_text(src).ok())
                        == Some(field_name)
                {
                    return child.child_by_field_name("right");
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_root_source_file(opts: Node<'_>, src: &[u8]) -> Option<String> {
    let val = struct_field_value(opts, "root_source_file", src)?;
    extract_lazy_path(val, src)
}

fn extract_lazy_path(node: Node<'_>, src: &[u8]) -> Option<String> {
    if let Some((method, args)) = call_method_and_args(node, src)
        && method == "path"
    {
        return args.first().and_then(|n| unquote_string_node(*n, src));
    }
    if node.kind() == "anonymous_struct_initializer"
        && let Some(path_node) = struct_field_value(node, "path", src)
    {
        return unquote_string_node(path_node, src);
    }
    None
}

fn resolve_dep_module_call(
    expr: Node<'_>,
    dep_vars: &BTreeMap<String, String>,
    src: &[u8],
) -> Option<ZigModuleTarget> {
    let (method, args) = call_method_and_args(expr, src)?;
    if method != "module" {
        return None;
    }
    let module_name = args.first().and_then(|n| unquote_string_node(*n, src))?;
    let func = expr.child_by_field_name("function")?;
    let obj = func.child_by_field_name("object")?;
    if obj.kind() == "identifier"
        && let Ok(var_name) = obj.utf8_text(src)
        && let Some(dep_name) = dep_vars.get(var_name)
    {
        return Some(ZigModuleTarget::DepModule {
            dep_name: dep_name.clone(),
            module_name,
        });
    }
    if let Some((dep_method, dep_args)) = call_method_and_args(obj, src)
        && dep_method == "dependency"
        && let Some(dep_name) = dep_args.first().and_then(|n| unquote_string_node(*n, src))
    {
        return Some(ZigModuleTarget::DepModule {
            dep_name,
            module_name,
        });
    }
    None
}

fn resolve_module_expr(
    expr: Node<'_>,
    module_vars: &BTreeMap<String, ZigModuleTarget>,
    dep_vars: &BTreeMap<String, String>,
    src: &[u8],
) -> Option<ZigModuleTarget> {
    if expr.kind() == "identifier"
        && let Ok(name) = expr.utf8_text(src)
    {
        return module_vars.get(name).cloned();
    }
    if let Some((method, args)) = call_method_and_args(expr, src) {
        if method == "createModule" || method == "addModule" {
            let opts_idx = usize::from(method == "addModule");
            if let Some(opts) = args.get(opts_idx).copied()
                && let Some(path) = extract_root_source_file(opts, src)
            {
                return Some(ZigModuleTarget::Path(path));
            }
        }
        if method == "module" {
            return resolve_dep_module_call(expr, dep_vars, src);
        }
    }
    None
}

fn collect_imports_field(
    opts: Node<'_>,
    module_vars: &BTreeMap<String, ZigModuleTarget>,
    dep_vars: &BTreeMap<String, String>,
    src: &[u8],
    manifest: &mut ZigBuildManifest,
) {
    let Some(imports_val) = struct_field_value(opts, "imports", src) else {
        return;
    };
    let mut init_node = imports_val;
    if init_node.kind() == "unary_expression"
        && let Some(arg) = init_node.child_by_field_name("argument")
    {
        init_node = arg;
    }
    let Some(list) = (if init_node.kind() == "anonymous_struct_initializer" {
        first_named_non_comment_child(init_node)
    } else {
        None
    }) else {
        return;
    };
    let mut cursor = list.walk();
    for item in list.named_children(&mut cursor) {
        if let Some(name_node) = struct_field_value(item, "name", src)
            && let Some(mod_name) = unquote_string_node(name_node, src)
            && let Some(mod_expr) = struct_field_value(item, "module", src)
            && let Some(target) = resolve_module_expr(mod_expr, module_vars, dep_vars, src)
        {
            manifest.modules.insert(mod_name, target);
        }
    }
}

fn push_unique(out: &mut Vec<String>, val: String) {
    if !out.contains(&val) {
        out.push(val);
    }
}
