import ael
import ael.impl
import ael.ref
import ext

# ---------------------------------------------------------------------------
# ael_ast (R3): Multilingual Tree-sitter extraction, parallel indexing, import resolution
# ---------------------------------------------------------------------------

ext.AelContract("ast_symbol_index_api") {
    title = "Multilingual AST Index API"
    statement = "Graph-agnostic Rust API indexing declarations, normalized signatures, @ael-label spans, language-resolved imports, and decoupled verification targets across Rust, TS/JS, C, Go, Python, and Zig."
    mechanism = "api"
    contract_surface = "rust_api"
    schema_synced = False
    backwards_compat = "Signature normalization and BLAKE3 body/label hash rules are lockfile-sensitive; changing normalization invalidates existing `.ael/ael.lock` hashes."
    preserves = [
        ref.invariant("deterministic_parallel_ast_indexing")
        ref.invariant("import_resolution_confined_to_repo")
    ]
}

ext.AelState(ref.component("ael_ast"), "symbol_and_verification_index") {
    title = "Symbol and verification indices"
    statement = "Per-file BTreeMap postings of production SymbolSpan, ImportRef, and LabelSpan records alongside a decoupled VerificationIndex covering ignored test directories."
    form = "cache"
    persistence = "memory"
    access = "shared_read"
    concurrency = "single_owner"
    invalidation = "Updated per modified RepoPath or rebuilt when effective ignore globs or language manifests change."
    preserves = [ref.invariant("deterministic_parallel_ast_indexing")]
}

ael.Invariant("deterministic_parallel_ast_indexing") {
    title = "Parallel Tree-sitter indexing matches sequential output"
    statement = "Multi-threaded per-file Tree-sitter parsing merges results in sorted repo-relative path order so SymbolIndex postings, labels, and hashes are byte-for-byte deterministic."
    rationale = "Parallel indexing accelerates cold `ael contract` and `ael check` ~4-6x without introducing thread-schedule nondeterminism."
    category = "consistency"
    scope = [ref.component("ael_ast")]
}

ael.Invariant("import_resolution_confined_to_repo") {
    title = "Relative import resolution never escapes repo root"
    statement = "Language import resolvers normalize paths lexically and reject relative imports walking above repository root while keeping Cargo workspace crates isolated per member."
    rationale = "Prevents false cross-crate or out-of-repo import edges from polluting architectural boundary checks."
    category = "safety"
    scope = [ref.component("ael_ast")]
}

ael.Invariant("structural_hash_ignores_formatting_catches_tokens") {
    title = "AST body and @ael-label hashes ignore comments/whitespace but catch token edits"
    statement = "BLAKE3 structural hashes over bound symbols and @ael-label AST scopes normalize insignificant whitespace and comments while hashing every semantic token."
    rationale = "Formatting or comment edits do not cause spurious lockfile breakage, while any logic or guard edit inside a labeled critical section or bound test triggers drift."
    category = "safety"
    scope = [ref.component("ael_ast")]
}

ext.AelOp(ref.component("ael_ast"), "extract_and_index") {
    title = "Extract and index repository ASTs"
    statement = "Walks repository files honoring IgnoreFilter, parses Rust/TS/C/Go/Python/Zig files in parallel via Tree-sitter, and builds SymbolIndex plus VerificationIndex."
    interface = ref.interface("ast_symbol_index_api")
    runtime_context = "ast_parallel"
    determinism = "deterministic"
    writes = [ref.component("ael_ast").state("symbol_and_verification_index")]
    effects = { has = ["io"] }
    post = [
        "Production source symbols, imports, and labels are indexed under SymbolIndex."
        "Test files excluded by default production ignores remain indexed in VerificationIndex for verified_by resolution."
    ]
    preserves = [
        ref.invariant("deterministic_parallel_ast_indexing")
        ref.invariant("structural_hash_ignores_formatting_catches_tokens")
    ]
}

ext.AelOp(ref.component("ael_ast"), "resolve_language_imports") {
    title = "Resolve language-specific imports and barrel forwarding"
    statement = "Maps each parsed ImportRef to indexed internal files (including ignored TypeScript/Python barrels and C umbrella headers) or structured external package targets."
    interface = ref.interface("ast_symbol_index_api")
    runtime_context = "pure_sync"
    determinism = "deterministic"
    reads = [ref.component("ael_ast").state("symbol_and_verification_index")]
    effects = { forbids = ["io", "blocking", "unsafe"] }
    post = [
        "Out-of-repo relative paths are rejected cleanly."
        "Rust #[cfg(test)] imports are skipped for production boundary checks while keeping test functions resolvable."
    ]
    preserves = [ref.invariant("import_resolution_confined_to_repo")]
}

ext.AelOp(ref.component("ael_ast"), "extract_labels_and_symbols") {
    title = "Single-pass symbol and @ael-label extraction"
    statement = "Parses one file's syntax tree once to extract declarations, normalized signatures, token body hashes, and @ael-label attached AST scopes."
    interface = ref.interface("ast_symbol_index_api")
    runtime_context = "pure_sync"
    determinism = "deterministic"
    effects = { forbids = ["io", "blocking", "unsafe"] }
    post = [
        "Comments inside string literals are never misclassified as @ael-label markers."
        "Rust by-value `mut` bindings are normalized out of signatures while preserving `&mut` and `*mut`."
    ]
    preserves = [ref.invariant("structural_hash_ignores_formatting_catches_tokens")]
}

ael.Decision("single_pass_treesitter_with_decoupled_verifiers") {
    title = "Single-pass Tree-sitter extraction with decoupled VerificationIndex"
    statement = "Extract declarations, imports, and @ael-label scopes in one Tree-sitter parse per file, and index test paths in a separate VerificationIndex instead of mixing tests into production ownership."
    rationale = "Single-pass parsing avoids redundant AST passes on large repos, while decoupling VerificationIndex keeps `tests/**` out of `bind/unowned-file` while still resolving and hashing `verified_by` symbols."
    governs = [ref.component("ael_ast")]
    rejected_alternatives = {
        include_tests_in_production_index = "Forces every repo to write explicit Component ownership globs for test directories and mixes test imports into production arch/forbidden-dep checks."
    }
}

# Code & Verifier Bindings

impl.Bind(ref.component("ael_ast").state("symbol_and_verification_index")) {
    code = [
        impl.symbol("SymbolIndex", file = "crates/ael-ast/src/index.rs")
        impl.symbol("VerificationIndex", file = "crates/ael-ast/src/index.rs")
    ]
}

impl.Bind(ref.component("ael_ast").operation("extract_and_index")) {
    code = [impl.symbol("SymbolIndex::build", file = "crates/ael-ast/src/index.rs")]
    verified_by = [
        impl.symbol("verification_index_and_scoped_labels_work_across_ignored_paths", file = "crates/ael-ast/tests/ast_suite.rs")
        impl.symbol("extracts_typescript_go_and_python_enriched_kinds", file = "crates/ael-ast/tests/ast_suite.rs")
        impl.symbol("extracts_c_modules_functions_types_values_and_includes", file = "crates/ael-ast/tests/ast_suite.rs")
    ]
}

impl.Bind(ref.component("ael_ast").operation("resolve_language_imports")) {
    code = [impl.symbol("ImportResolveCtx", file = "crates/ael-ast/src/index.rs")]
    verified_by = [
        impl.symbol("rejects_out_of_repo_relative_imports_and_resolves_repo_root_ts_index", file = "crates/ael-ast/tests/ast_suite.rs")
        impl.symbol("cargo_workspace_crate_imports_stay_isolated_per_member", file = "crates/ael-ast/tests/ast_suite.rs")
        impl.symbol("handles_barrel_reexports_go_blocks_py_relative_and_rust_inline_mod_imports", file = "crates/ael-ast/tests/ast_suite.rs")
        impl.symbol("rust_skips_cfg_test_imports_while_preserving_test_functions", file = "crates/ael-ast/tests/ast_suite.rs")
    ]
}

impl.Bind(ref.component("ael_ast").operation("extract_labels_and_symbols")) {
    code = [
        impl.symbol("extract_symbols", file = "crates/ael-ast/src/langs/mod.rs")
        impl.symbol("extract_labels", file = "crates/ael-ast/src/langs/mod.rs")
    ]
    verified_by = [
        impl.symbol("extracts_labels_across_languages_and_ignores_strings", file = "crates/ael-ast/tests/ast_suite.rs")
        impl.symbol("symbol_span_body_hash_ignores_comments_and_whitespace_but_detects_token_changes", file = "crates/ael-ast/tests/ast_suite.rs")
        impl.symbol("rust_signature_strips_by_value_mut_bindings_but_preserves_ref_and_pointer_mut", file = "crates/ael-ast/tests/ast_suite.rs")
    ]
}

impl.Bind(ref.invariant("deterministic_parallel_ast_indexing")) {
    verified_by = [impl.symbol("verification_index_and_scoped_labels_work_across_ignored_paths", file = "crates/ael-ast/tests/ast_suite.rs")]
}

impl.Bind(ref.invariant("import_resolution_confined_to_repo")) {
    verified_by = [
        impl.symbol("rejects_out_of_repo_relative_imports_and_resolves_repo_root_ts_index", file = "crates/ael-ast/tests/ast_suite.rs")
        impl.symbol("cargo_workspace_crate_imports_stay_isolated_per_member", file = "crates/ael-ast/tests/ast_suite.rs")
    ]
}

impl.Bind(ref.invariant("structural_hash_ignores_formatting_catches_tokens")) {
    verified_by = [
        impl.symbol("symbol_span_body_hash_ignores_comments_and_whitespace_but_detects_token_changes", file = "crates/ael-ast/tests/ast_suite.rs")
        impl.symbol("extracts_labels_across_languages_and_ignores_strings", file = "crates/ael-ast/tests/ast_suite.rs")
    ]
}
