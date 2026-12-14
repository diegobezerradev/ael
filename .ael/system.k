import ael
import ael.impl
import ael.ref

# ---------------------------------------------------------------------------
# System-level Intent: Requirements, Constraints, Cross-cutting Invariants, Measures
# ---------------------------------------------------------------------------

ael.Requirement("deterministic_verification") {
    title = "Deterministic verification"
    aliases = ["offline_deterministic_verification"]
    statement = "Verify architecture boundaries, code anchors, lockfile signatures, @ael-label sections, and verifiers deterministically against syntax trees with zero LLM calls."
    rationale = "Teams and CI gates must catch drift deterministically in milliseconds without network access or non-deterministic model output."
}

ael.Requirement("read_only_spec_trust_model") {
    title = "Read-only spec trust"
    statement = "Treat committed .ael/ specifications and bound verifiers as read-only during routine edits, failing check with exit code 3 until explicitly accepted."
    rationale = "Prevents a coding agent from silently editing .ael/ or weakening bound tests to make a failing check pass."
}

ael.Requirement("per_file_edit_contracts") {
    title = "Per-file edit contracts"
    statement = "Project concise, file-local edit contracts and full or essential entity context surfacing owner, forbidden imports, invariants, config gates, decisions, and verifiers."
    rationale = "Coding agents need exact rules for the file they are about to edit without loading the full repository spec."
}

ael.Requirement("meet_in_the_middle_onboarding") {
    title = "Bounded scan and reconciliation"
    statement = "Provide neutral, bounded AST + Git repository scans and spec-aware reflexion reconciliation (divergences, absences, failing forbids, coverage, co-change)."
    rationale = "Lets agents form top-down architectural hypotheses and reconcile them against exact AST and Git ground truth without heuristic guessing."
}

ael.Requirement("live_and_browser_workbench") {
    title = "Live and browser Workbench"
    statement = "Render the system map, document view, health check, revision diff, edit contracts, and .ael/ specs from a local ael serve daemon, a static export, or in-browser WASI compilation."
    rationale = "Humans responsible for a repository need a zero-install visual workbench for reviewing architecture and diffs alongside source code."
}

ael.Requirement("agent_hook_and_cli_distribution") {
    title = "Hooks and CLI distribution"
    statement = "Install non-destructive Claude Code hooks, Git pre-commit hooks, and agent skills, and distribute native binaries through @0xff-ai/ael."
    rationale = "Enforces architectural rules automatically inside developer and agent loops without requiring a Rust toolchain to install."
}

ael.Constraint("unix_only_native_workspace") {
    title = "Unix-only native workspace"
    statement = "Native ael-kcl, ael-engine, and ael-cli rely on Unix directory-fd (openat/O_NOFOLLOW/renameat), flock, POSIX permissions, and Unix domain sockets."
    rationale = "Directory-fd containment and UID-scoped Unix sockets eliminate symlink TOCTOU races and port conflicts across worktrees."
    category = "platform"
    scope = [ref.component("ael_kcl"), ref.component("ael_engine"), ref.component("ael_cli")]
}

ael.Constraint("wasi_pure_rust_boundary") {
    title = "Pure-Rust wasm32-wasip1 compilation boundary"
    statement = "ael-wasm must compile to wasm32-wasip1 without native C Tree-sitter grammars, gitoxide (gix), Unix sockets, or Tokio."
    rationale = "Enables zero-backend browser compilation of GitHub repositories inside a Web Worker using browser_wasi_shim."
    category = "platform"
    scope = [ref.component("ael_wasm"), ref.component("ael_kcl"), ref.component("ael_model")]
}

ael.Constraint("rust_ui_schema_lockstep") {
    title = "Rust-to-UI JSON and Rule schema lockstep"
    statement = "Serialized Workbench report structs, ael-wasm WorkbenchBundle, ael doc rules --json, and ui/src/ael/schema.generated.ts must remain in strict Draft 2020-12 closed-object parity."
    rationale = "The live HTTP server, static Pages export, and browser WASI bundle share one strict Zod client parser."
    category = "compatibility"
    scope = [
        ref.component("ael_model")
        ref.component("ael_engine")
        ref.component("ael_wasm")
        ref.component("workbench_ui")
        ref.component("workbench_tooling")
    ]
}

ael.Invariant("layer_firewall_and_sync_core") {
    title = "Six-crate layer firewall"
    statement = "Lower layers never depend on upper layers; KCL crates stay inside ael-kcl, Tree-sitter stays inside ael-ast, and Tokio/Axum stay inside ael-cli."
    rationale = "Keeps ael-model and ael-kcl portable to WASI, keeps ael-engine synchronous and deterministic, and keeps ael-cli a thin shell."
    category = "consistency"
    scope = [
        ref.component("ael_model")
        ref.component("ael_ast")
        ref.component("ael_kcl")
        ref.component("ael_engine")
        ref.component("ael_cli")
        ref.component("ael_wasm")
    ]
}

ael.Invariant("non_waivable_trust_rules") {
    title = "Non-waivable trust rules"
    statement = "model/* rules, arch/deprecated-caller, bind/unowned-file, drift/label-modified, drift/verifier-modified, and drift/needs-lock are permanently non-waivable in both check and diff."
    rationale = "A Change waiver must never weaken read-only spec protection, lockfile integrity, or modified-verifier detection."
    category = "security"
    scope = [ref.component("ael_model"), ref.component("ael_engine")]
}

ael.Invariant("ontology_rust_parity") {
    title = "Ontology and model parity"
    statement = "Embedded schema/ael/*.k and schema/packs/**/*.k files match disk byte-for-byte, match every ael-model entity/enum variant, and carry parseable docstrings."
    rationale = "Prevents silent drift between KCL schemas accepted at compile time, Rust deserializers, and `ael doc` output."
    category = "consistency"
    scope = [ref.component("ael_model"), ref.component("ael_kcl")]
}

ael.Measure("kcl_compiler_concurrency_cap") {
    title = "Concurrent KCL compiler thread cap"
    statement = "Maximum concurrent native KCL evaluation worker threads permitted in a single process (MAX_COMPILERS = 8)."
    unit = "threads"
    scope = [ref.component("ael_kcl")]
}

# ---------------------------------------------------------------------------
# Cross-cutting Reasoning: Decisions, Tradeoffs, Assumptions
# ---------------------------------------------------------------------------

ael.Decision("six_crate_workspace") {
    title = "Six-crate layered Rust workspace"
    statement = "Split AEL into six production crates (ael-model, ael-ast, ael-kcl, ael-engine, ael-cli, ael-wasm) with strict downward dependencies and isolated external libraries."
    rationale = "Isolating pure IR (ael-model), Tree-sitter (ael-ast), KCL evaluation (ael-kcl), synchronous orchestration (ael-engine), async CLI/daemon (ael-cli), and WASI output (ael-wasm) lets the browser compile specs without C grammars or Git while keeping the engine synchronous and testable."
    governs = [
        ref.component("ael_model")
        ref.component("ael_ast")
        ref.component("ael_kcl")
        ref.component("ael_engine")
        ref.component("ael_cli")
        ref.component("ael_wasm")
    ]
    rejected_alternatives = {
        single_monolith_crate = "Couples KCL, Tree-sitter C grammars, Git, and Tokio together, preventing wasm32-wasip1 compilation and pure IR unit testing."
        direct_kcl_in_engine = "Spreading kcl-parser/kcl-runner calls across engine modules makes import isolation, timeout bounding, and portable caching impossible to guarantee in one place."
    }
}

ael.Decision("wasi_without_native_ast_or_git") {
    title = "Pure-Rust WASI target without Tree-sitter C or Git"
    statement = "Compile ael-wasm strictly on top of ael-kcl and ael-model, emitting spec-level WorkbenchBundle snapshots without ael-ast, ael-engine, or gix."
    rationale = "Tree-sitter C grammars and gitoxide POSIX I/O break or bloat browser WebAssembly builds; spec-level compilation suffices for exploring any GitHub repository's .ael/ in the browser."
    governs = [ref.component("ael_wasm"), ref.component("workbench_ui")]
    rejected_alternatives = {
        compile_full_engine_to_wasm = "Pulling C Tree-sitter parsers and gix into wasm32-wasip1 requires native toolchains, bloats bundle size, and still lacks a local Git object store in the browser."
        server_side_compilation_for_github = "Running arbitrary user-submitted KCL on a shared server opens DoS and sandboxing attack surfaces that in-browser WASI eliminates."
    }
}

ael.Decision("browser_runtime_isolation") {
    title = "Browser Workbench isolated from Node tooling and npm shims"
    statement = "Keep ui/src/ strictly browser-compatible (zero node:* imports) and isolate schema codegen, scenario runners, and static demo export in ui/scripts/ and binary distribution in npm/."
    rationale = "Ensures Vite bundles work identically in embedded ael serve, GitHub Pages static mode, and browser WASI without Node polyfills."
    governs = [
        ref.component("workbench_ui")
        ref.component("workbench_tooling")
        ref.component("npm_distribution")
    ]
    rejected_alternatives = {
        shared_node_utils_in_ui_src = "Importing Node filesystem or child_process helpers under ui/src/ breaks browser bundling and leaks host paths into client code."
    }
}

ael.Decision("in_memory_btreemap_graph") {
    title = "Deterministic in-memory BTreeMap semantic graph"
    statement = "Represent the compiled specification graph in memory using BTreeMap and BTreeSet collections rather than an embedded database or HashMap."
    rationale = "AEL specs are small enough to compile and traverse in milliseconds in memory, and BTree-ordered iteration guarantees deterministic diagnostics, diffs, lockfiles, and JSON output across runs."
    governs = [ref.component("ael_model"), ref.component("ael_engine")]
    rejected_alternatives = {
        sqlite_backing_store = "Adds schema migrations, file locking, and non-deterministic query ordering for graphs that fit trivially in RAM."
        hashmap_indices = "Randomized hash seeds produce unstable diagnostic and lockfile ordering."
    }
}

ael.Decision("sync_engine_async_cli_boundary") {
    title = "Synchronous Engine behind async CLI daemon"
    statement = "Keep ael-engine completely synchronous and confine Tokio, Axum, and Unix-socket multiplexing to ael-cli, using separate general and check engine slots."
    rationale = "Avoids async infectiousness in AST/KCL/Git code while letting the daemon serve read-only UI queries concurrently with an in-flight check."
    governs = [ref.component("ael_engine"), ref.component("ael_cli")]
    rejected_alternatives = {
        async_engine_traits = "Tree-sitter parsing, KCL evaluation, and gix tree walks are CPU/disk-bound; making them async adds complexity without non-blocking benefit."
    }
}

ael.Decision("cli_first_without_mcp") {
    title = "CLI and skill interface over MCP"
    statement = "Expose AEL's agent workflow through CLI commands with full and essential inspection scopes, built-in `ael doc`, and three project skills (ael-init, ael-edit, ael-code) available through `ael skill`."
    rationale = "Coding agents already have shell access; a fast daemon-backed CLI works identically across Claude Code, Codex, Cursor, Pi, and CI pipelines with zero protocol boilerplate."
    governs = [ref.component("ael_cli"), ref.component("ael_engine")]
    rejected_alternatives = {
        dedicated_mcp_server = "Duplicates every CLI query surface, requires per-client MCP registration, and cannot run directly in Git hooks or CI scripts."
    }
}

ael.Tradeoff("in_memory_rebuild_vs_incremental_cache") {
    title = "Full in-memory rebuild vs split fingerprint caching"
    statement = "Split Engine caches into independently fingerprinted spec, AST, and OID-keyed Git layers instead of either rebuilding everything from scratch or maintaining fine-grained incremental AST/KCL graphs."
    rationale = "Provides millisecond warm checks in the per-worktree daemon without the correctness risk of partial KCL or cross-file import invalidation."
    via = [ref.component("ael_engine")]
    sides = [
        ael.TradeoffSide {
            item = ref.requirement("deterministic_verification")
            direction = "improves"
            explanation = "Coarse layer invalidation (spec BLAKE3, source mtime/size, immutable Git OIDs) avoids stale partial-graph bugs while skipping untouched layers."
        }
        ael.TradeoffSide {
            item = ref.requirement("per_file_edit_contracts")
            direction = "degrades"
            explanation = "Cold CLI invocations without a warm daemon must parse all indexed source files before answering full-workspace checks."
        }
    ]
}

ael.Tradeoff("static_ast_vs_full_lsp") {
    title = "Zero-config Tree-sitter AST vs compiler/LSP semantics"
    statement = "Use bundled Tree-sitter grammars to check symbols, labels, and imports directly against syntax trees instead of invoking language servers or compilers."
    rationale = "`ael check` runs in CI and hooks without a pre-warmed build environment. Syntax analysis has known blind spots for dynamic imports, Rust macros, and Go implicit interfaces."
    via = [ref.component("ael_ast")]
    sides = [
        ael.TradeoffSide {
            item = ref.requirement("deterministic_verification")
            direction = "improves"
            explanation = "Works on cold checkouts with zero build setup or language-server startup latency."
        }
        ael.TradeoffSide {
            item = ref.requirement("meet_in_the_middle_onboarding")
            direction = "degrades"
            explanation = "Cannot resolve macro-generated symbols, dynamic dispatch, or implicit Go interface satisfaction statically."
        }
    ]
}

ael.Assumption("local_acceptance_requires_ci_codeowners") {
    title = "Local --yes acceptance is backed by CI and CODEOWNERS"
    statement = "Local spec acceptance (`ael check --yes` or `AEL_ARCHITECT=1`) is a friction gate for honest agents; real enforcement relies on CI running `ael check --yes --strict --base` plus CODEOWNERS review on `.ael/` and `.github/`."
    if_broken = "An agent with unrestricted shell access could pass `--yes` and commit unreviewed `.ael/` weakenings if branch protection and CODEOWNERS are absent."
    status = "active"
}

ael.Assumption("unix_host_enforces_nofollow_and_uid_mode") {
    title = "Host OS kernel honors O_NOFOLLOW and 0o700 permissions"
    statement = "Unix kernels honor `O_NOFOLLOW`, `openat`/`renameat`, `flock`, and `0o700` directory modes used by `SpecDir`, KCL cache, hook config writers, and daemon runtime directories."
    if_broken = "Symlink races or same-host local users could escape `.ael/`, tamper with hook config, or hijack the per-worktree daemon Unix socket."
    status = "active"
}

# ---------------------------------------------------------------------------
# Cross-component Flows
# ---------------------------------------------------------------------------

ael.Flow("check_pipeline") {
    title = "Check pipeline"
    statement = "Compile `.ael/` specs, evaluate static domain rules, extract multilingual AST symbols/imports, and verify code bindings, lockfile, and drift."
    mode = "pipeline"
    trigger = "`ael check` CLI invocation, Claude Code PostToolUse/Stop hook, Git pre-commit hook, or `GET /api/w/{ws}/check`"
    steps = [
        ael.Step(ref.component("ael_kcl").operation("load_workspace")) {
            action = "Run 3-pass KCL compiler with import isolation, timeout cap, and portable cache."
        }
        ael.Step(ref.component("ael_model").operation("build_and_check_graph")) {
            action = "Build BTreeMap Graph and evaluate all static model, arch, security, and lint rules."
        }
        ael.Step(ref.component("ael_ast").operation("extract_and_index")) {
            action = "Parse source and test files in parallel with Tree-sitter to build SymbolIndex and VerificationIndex."
        }
        ael.Step(ref.component("ael_engine").operation("run_check")) {
            action = "Verify readonly-spec, anchors, forbidden imports, lockfile, live signature/label/verifier drift, and apply scoped Change waivers."
        }
    ]
    satisfies = [
        ref.requirement("deterministic_verification")
        ref.requirement("read_only_spec_trust_model")
    ]
    preserves = [
        ref.invariant("non_waivable_trust_rules")
        ref.invariant("layer_firewall_and_sync_core")
    ]
}

ael.Flow("workbench_browser_compile_flow") {
    title = "Browser GitHub WASI compilation flow"
    statement = "Fetch `.ael/` files from GitHub, compile them inside a Web Worker running ael-wasm.wasm via browser_wasi_shim, validate with Zod, and serve in-memory Workbench queries."
    mode = "pipeline"
    trigger = "Opening a GitHub workspace (`/w/gh/...`) in the Workbench UI"
    steps = [
        ael.Step(ref.component("workbench_ui").operation("load_github_wasm_bundle")) {
            action = "Fetch `.ael/` tree from GitHub and post files to the lazy WASM Web Worker."
        }
        ael.Step(ref.component("ael_wasm").operation("build_workbench_bundle")) {
            action = "Compile `.ael/` via ael-kcl inside wasm32-wasip1 and serialize schema-compliant WorkbenchBundle JSON."
        }
        ael.Step(ref.component("workbench_ui").operation("fetch_workbench_query")) {
            action = "Parse bundle with strict Zod schemas and serve System Map, Document, Check, and Edit Contract queries from memory."
        }
    ]
    satisfies = [ref.requirement("live_and_browser_workbench")]
    preserves = [ref.invariant("layer_firewall_and_sync_core")]
}

ael.Flow("spec_lock_and_diff_flow") {
    title = "Architect spec lock and CI diff gate"
    statement = "Update `.ael/ael.lock` after intentional signature or verifier changes, verify strict check, and classify breaking vs contract-text vs locked diffs in CI."
    mode = "pipeline"
    trigger = "Intentional architecture or locked-verifier update (`ael lock` → commit → `scripts/gate.sh`)"
    steps = [
        ael.Step(ref.component("ael_engine").operation("write_lockfile")) {
            action = "Compute BLAKE3 signature, label, and verifier hashes and atomically persist `.ael/ael.lock` via SpecDir."
        }
        ael.Step(ref.component("ael_engine").operation("run_check")) {
            action = "Verify 0 errors and 0 warnings under `--yes --strict --base`."
        }
        ael.Step(ref.component("ael_engine").operation("compute_diff")) {
            action = "Compare base vs HEAD graphs and lockfiles to emit breaking changes, contract text diffs, and locked-change review markers."
        }
    ]
    satisfies = [ref.requirement("read_only_spec_trust_model")]
    preserves = [ref.invariant("non_waivable_trust_rules")]
}

# ---------------------------------------------------------------------------
# Internal Components (3 logical containers + 9 leaf subsystems, intent-backed forbids)
# ---------------------------------------------------------------------------

ael.Component("core") {
    title = "AEL Core Engine"
    statement = "Synchronous Rust verification core: domain IR, multilingual Tree-sitter AST indexing, 3-pass KCL compiler, and stateful session engine."
    forbids = [
        ael.Forbid(ref.component("cli_and_dist")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("workbench")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("axum")) { per = [ref.decision("sync_engine_async_cli_boundary")] }
        ael.Forbid(ref.component("tokio")) { per = [ref.decision("sync_engine_async_cli_boundary")] }
    ]
    satisfies = [
        ref.requirement("deterministic_verification")
        ref.requirement("read_only_spec_trust_model")
        ref.requirement("per_file_edit_contracts")
        ref.requirement("meet_in_the_middle_onboarding")
    ]
    preserves = [ref.invariant("layer_firewall_and_sync_core")]
}

ael.Component("cli_and_dist") {
    title = "CLI, Daemon & Distribution"
    statement = "User-facing CLI, per-worktree UDS/HTTP Workbench daemon, Claude/Git hooks, interactive setup, and cross-platform npm binary launcher."
    forbids = [
        ael.Forbid(ref.component("workbench")) { per = [ref.decision("six_crate_workspace")] }
    ]
    satisfies = [
        ref.requirement("read_only_spec_trust_model")
        ref.requirement("agent_hook_and_cli_distribution")
    ]
    preserves = [ref.invariant("layer_firewall_and_sync_core")]
}

ael.Component("workbench") {
    title = "Workbench & Browser WASM"
    statement = "Browser-side Workbench SPA, pure-Rust wasm32-wasip1 spec compiler, and Node.js schema codegen / static Pages export tooling."
    forbids = [
        ael.Forbid(ref.component("cli_and_dist")) { per = [ref.decision("wasi_without_native_ast_or_git")] }
        ael.Forbid(ref.component("ael_ast")) { per = [ref.decision("wasi_without_native_ast_or_git")] }
        ael.Forbid(ref.component("ael_engine")) { per = [ref.decision("wasi_without_native_ast_or_git")] }
        ael.Forbid(ref.component("tree_sitter")) { per = [ref.decision("wasi_without_native_ast_or_git")] }
        ael.Forbid(ref.component("gix")) { per = [ref.decision("wasi_without_native_ast_or_git")] }
        ael.Forbid(ref.component("axum")) { per = [ref.decision("wasi_without_native_ast_or_git")] }
        ael.Forbid(ref.component("tokio")) { per = [ref.decision("wasi_without_native_ast_or_git")] }
    ]
    satisfies = [ref.requirement("live_and_browser_workbench")]
    preserves = [ref.invariant("layer_firewall_and_sync_core")]
}

ael.Component("ael_model") {
    title = "AEL Model"
    parent = ref.component("core")
    statement = "KCL-agnostic domain IR, semantic graph, 30 static rules, alias-aware diff, waiver engine, and lockfile schema."
    forbids = [
        ael.Forbid(ref.component("ael_ast")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("ael_kcl")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("ael_engine")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("kcl_lang")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("tree_sitter")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("gix")) { per = [ref.decision("six_crate_workspace")] }
    ]
    implements = [
        ref.interface("domain_model_ir")
        ref.interface("lockfile_format")
    ]
    satisfies = [ref.requirement("deterministic_verification")]
    preserves = [
        ref.invariant("layer_firewall_and_sync_core")
        ref.invariant("non_waivable_trust_rules")
        ref.invariant("ontology_rust_parity")
    ]
}

ael.Component("ael_ast") {
    title = "AEL AST"
    parent = ref.component("core")
    statement = "Multilingual Tree-sitter symbol, label, and import extraction with parallel deterministic indexing and path/Git helpers."
    uses = [
        ael.Use(ref.component("tree_sitter")) { purpose = "Parses Rust, TypeScript/JavaScript, C, Go, Python, and Zig syntax trees locally." }
        ael.Use(ref.component("gix")) { purpose = "Discovers Git repositories, worktree prefixes, and tracked source files for indexing." }
    ]
    forbids = [
        ael.Forbid(ref.component("ael_model")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("ael_kcl")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("ael_engine")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("kcl_lang")) { per = [ref.decision("six_crate_workspace")] }
    ]
    implements = [ref.interface("ast_symbol_index_api")]
    satisfies = [ref.requirement("deterministic_verification")]
    preserves = [ref.invariant("layer_firewall_and_sync_core")]
}

ael.Component("ael_kcl") {
    title = "AEL KCL"
    parent = ref.component("core")
    statement = "Embedded four-facet ontology, 3-pass KCL workspace compiler, import-isolation checker, bounded timeout guard, portable cache, and live docstring extractor."
    uses = [
        ael.Use(ref.component("ael_model")) {
            purpose = "Decodes compiled KCL entities, bindings, and changes into typed ael-model structures."
            via = [ref.interface("domain_model_ir")]
        }
        ael.Use(ref.component("kcl_lang")) { purpose = "Parses and evaluates KCL ontology and .ael/ workspace modules." }
    ]
    forbids = [
        ael.Forbid(ref.component("ael_ast")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("ael_engine")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("tree_sitter")) { per = [ref.decision("wasi_without_native_ast_or_git")] }
        ael.Forbid(ref.component("gix")) { per = [ref.decision("wasi_without_native_ast_or_git")] }
    ]
    implements = [
        ref.interface("kcl_ontology_schema")
        ref.interface("kcl_compiler_api")
    ]
    consumes = [ref.interface("domain_model_ir")]
    satisfies = [ref.requirement("deterministic_verification")]
    preserves = [
        ref.invariant("layer_firewall_and_sync_core")
        ref.invariant("ontology_rust_parity")
    ]
}

ael.Component("ael_engine") {
    aliases = ["drift", "evolution"]
    title = "AEL Engine"
    parent = ref.component("core")
    statement = "Stateful synchronous session engine joining KCL specs, Tree-sitter ASTs, and Git history to compute typed reports for check, lock, contract, map, context, diff, history, scan, and reconcile. Supplies live ontology, rule, language, and manifest references."
    uses = [
        ael.Use(ref.component("ael_model")) {
            purpose = "Builds semantic graphs, evaluates static rules, computes diffs, and serializes lockfiles."
            via = [ref.interface("domain_model_ir"), ref.interface("lockfile_format")]
        }
        ael.Use(ref.component("ael_ast")) {
            purpose = "Indexes source symbols, imports, @ael-label spans, and test verifiers across supported languages."
            via = [ref.interface("ast_symbol_index_api")]
        }
        ael.Use(ref.component("ael_kcl")) {
            purpose = "Compiles .ael/ workspaces, materializes embedded ontology, and extracts live schema documentation."
            via = [ref.interface("kcl_compiler_api")]
        }
        ael.Use(ref.component("gix")) { purpose = "Reads Git revisions, trees, commit provenance, churn hotspots, and co-change pairs directly from the local Git repository." }
    ]
    forbids = [
        ael.Forbid(ref.component("kcl_lang")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("tree_sitter")) { per = [ref.decision("six_crate_workspace")] }
    ]
    implements = [
        ref.interface("engine_session_api")
        ref.interface("workbench_json_schema_registry")
    ]
    consumes = [
        ref.interface("domain_model_ir")
        ref.interface("lockfile_format")
        ref.interface("ast_symbol_index_api")
        ref.interface("kcl_compiler_api")
    ]
    satisfies = [
        ref.requirement("deterministic_verification")
        ref.requirement("read_only_spec_trust_model")
        ref.requirement("per_file_edit_contracts")
        ref.requirement("meet_in_the_middle_onboarding")
    ]
    preserves = [
        ref.invariant("layer_firewall_and_sync_core")
        ref.invariant("non_waivable_trust_rules")
    ]
}

ael.Component("ael_cli") {
    title = "AEL CLI & Daemon"
    parent = ref.component("cli_and_dist")
    statement = "Native text and Markdown report presentation with Askama, command-line entrypoint, handbook and reference dispatcher for `ael doc`, per-worktree UDS/HTTP Workbench daemon, Claude Code and Git pre-commit hooks, interactive setup, doctor, and watch loop."
    uses = [
        ael.Use(ref.component("ael_engine")) {
            purpose = "Delegates all check, lock, contract, map, context, diff, history, scan, and reconcile operations to Engine. Combines live reference data with handbook chapters and command help."
            via = [ref.interface("engine_session_api"), ref.interface("workbench_json_schema_registry")]
        }
        ael.Use(ref.component("ael_model")) {
            purpose = "Consumes typed Rule, Diagnostic, Severity, EntityKind, and resolution error types directly."
            via = [ref.interface("domain_model_ir")]
        }
        ael.Use(ref.component("axum")) { purpose = "Serves both the per-worktree Unix-domain RPC router and the read-only localhost HTTP Workbench API." }
        ael.Use(ref.component("tokio")) { purpose = "Drives async UDS/HTTP daemon listeners, signal handling, watch loop, and setup URL reachability checks." }
    ]
    forbids = [
        ael.Forbid(ref.component("ael_ast")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("ael_kcl")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("tree_sitter")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("kcl_lang")) { per = [ref.decision("six_crate_workspace")] }
        ael.Forbid(ref.component("gix")) { per = [ref.decision("six_crate_workspace")] }
    ]
    implements = [
        ref.interface("cli_exit_code_contract")
        ref.interface("daemon_uds_rpc")
        ref.interface("workbench_http_api")
        ref.interface("agent_hook_protocol")
    ]
    consumes = [
        ref.interface("engine_session_api")
        ref.interface("workbench_json_schema_registry")
        ref.interface("domain_model_ir")
    ]
    satisfies = [
        ref.requirement("read_only_spec_trust_model")
        ref.requirement("live_and_browser_workbench")
        ref.requirement("agent_hook_and_cli_distribution")
    ]
    preserves = [ref.invariant("layer_firewall_and_sync_core")]
}

ael.Component("npm_distribution") {
    title = "npm Distribution"
    parent = ref.component("cli_and_dist")
    statement = "Cross-platform @0xff-ai/ael CLI shim resolving platform binaries with signal forwarding and release staging scripts for npm tarballs."
    forbids = [
        ael.Forbid(ref.component("core")) { per = [ref.decision("browser_runtime_isolation")] }
        ael.Forbid(ref.component("ael_cli")) { per = [ref.decision("browser_runtime_isolation")] }
    ]
    consumes = [ref.interface("cli_exit_code_contract")]
    satisfies = [ref.requirement("agent_hook_and_cli_distribution")]
}

ael.Component("ael_wasm") {
    title = "AEL WASM Compiler"
    parent = ref.component("workbench")
    statement = "Pure-Rust wasm32-wasip1 spec compiler emitting schema-compliant WorkbenchBundle snapshots for browser and static workspaces without native AST or Git dependencies."
    uses = [
        ael.Use(ref.component("ael_kcl")) {
            purpose = "Compiles .ael/ specifications inside WASI without native Tree-sitter or Git crates."
            via = [ref.interface("kcl_compiler_api")]
        }
        ael.Use(ref.component("ael_model")) {
            purpose = "Traverses compiled entities, graphs, rules, and diffs to project WorkbenchBundle snapshots."
            via = [ref.interface("domain_model_ir")]
        }
    ]
    implements = [ref.interface("workbench_wasm_bundle")]
    consumes = [
        ref.interface("kcl_compiler_api")
        ref.interface("domain_model_ir")
    ]
    satisfies = [ref.requirement("live_and_browser_workbench")]
    preserves = [ref.invariant("layer_firewall_and_sync_core")]
}

ael.Component("workbench_ui") {
    title = "Workbench UI"
    parent = ref.component("workbench")
    statement = "React and Vite SPA rendering the System Map, Document, Health check, Revision diff, Edit contract, Source viewer, and .ael pane over live HTTP, static demo, or browser WASI."
    uses = [
        ael.Use(ref.component("browser_wasi")) { purpose = "Executes ael-wasm.wasm inside a Web Worker to compile GitHub repositories in the browser." }
        ael.Use(ref.component("elkjs")) { purpose = "Computes layered compound graph layouts for the System Map canvas." }
        ael.Use(ref.component("zod")) { purpose = "Validates all live HTTP, static demo, and WASI bundle payloads against generated Rust schemas." }
    ]
    forbids = [
        ael.Forbid(ref.component("core")) { per = [ref.decision("browser_runtime_isolation")] }
        ael.Forbid(ref.component("workbench_tooling")) { per = [ref.decision("browser_runtime_isolation")] }
        ael.Forbid(ref.component("ael_wasm")) { per = [ref.decision("browser_runtime_isolation")] }
    ]
    consumes = [
        ref.interface("workbench_http_api")
        ref.interface("workbench_wasm_bundle")
    ]
    satisfies = [ref.requirement("live_and_browser_workbench")]
}

ael.Component("workbench_tooling") {
    title = "Workbench Tooling"
    parent = ref.component("workbench")
    statement = "Node.js build and verification scripts generating Zod schemas from ael schema, running diagnostic scenarios, and exporting host-path-redacted static Workbench demos."
    forbids = [
        ael.Forbid(ref.component("core")) { per = [ref.decision("browser_runtime_isolation")] }
        ael.Forbid(ref.component("workbench_ui")) { per = [ref.decision("browser_runtime_isolation")] }
        ael.Forbid(ref.component("ael_wasm")) { per = [ref.decision("browser_runtime_isolation")] }
    ]
    consumes = [
        ref.interface("workbench_json_schema_registry")
        ref.interface("workbench_http_api")
    ]
    satisfies = [ref.requirement("live_and_browser_workbench")]
}

ael.Component("repo_automation") {
    title = "Repository & CI Automation"
    statement = "Consolidated Bun TypeScript scripts for the local/CI merge gate, release cutting, and GitHub workflow automation."
    uses = [
        ael.Use(ref.component("zod")) { purpose = "Validates .github/campaigns.json entries and GitHub issue payloads in the campaign catalog sync script." }
    ]
}

# ---------------------------------------------------------------------------
# External Components (library isolation boundaries)
# ---------------------------------------------------------------------------

ael.Component("kcl_lang") {
    title = "KCL Parser & Runner"
    statement = "External KCL parser, AST, error, and evaluation crates pinned at v0.13.3."
    external = True
}

ael.Component("tree_sitter") {
    title = "Tree-sitter Grammars"
    statement = "External Tree-sitter runtime and C/Rust/TypeScript/Go/Python/Zig grammar crates."
    external = True
}

ael.Component("gix") {
    title = "gitoxide (gix)"
    statement = "External pure-Rust Git object, tree, and history inspection library."
    external = True
}

ael.Component("axum") {
    title = "Axum & Hyper HTTP"
    statement = "External HTTP/UDS router and client/server transport crates."
    external = True
}

ael.Component("tokio") {
    title = "Tokio Async Runtime"
    statement = "External async runtime and HTTP client crates restricted to CLI daemon and setup."
    external = True
}

ael.Component("browser_wasi") {
    title = "Browser WASI Shim"
    statement = "External @bjorn3/browser_wasi_shim WASI host runtime for running ael-wasm.wasm in a Web Worker."
    external = True
}

ael.Component("elkjs") {
    title = "ELK.js Layout Engine"
    statement = "External Eclipse Layout Kernel Web Worker engine for compound System Map layout."
    external = True
}

ael.Component("zod") {
    title = "Zod Schema Validator"
    statement = "External runtime TypeScript schema validation library enforcing Rust-to-UI JSON parity."
    external = True
}

# ---------------------------------------------------------------------------
# Ownership, external package, and cross-cutting verifier bindings
# ---------------------------------------------------------------------------

impl.Bind(ref.component("ael_model")) {
    owns = [impl.glob("crates/ael-model/src/**", purpose = "Domain IR, semantic graph, 30 rules, diff, waivers, and lockfile schema.")]
}

impl.Bind(ref.component("ael_ast")) {
    owns = [impl.glob("crates/ael-ast/src/**", purpose = "Multilingual Tree-sitter extraction, parallel indexing, and import resolution.")]
}

impl.Bind(ref.component("ael_kcl")) {
    owns = [impl.glob("crates/ael-kcl/src/**", purpose = "3-pass KCL compiler, import isolation, portable cache, timeout guard, and docstring extractor.")]
}

impl.Bind(ref.component("ael_engine")) {
    owns = [impl.glob("crates/ael-engine/src/**", purpose = "Stateful session engine, bindings, drift/lock verification, contracts, scan, reconcile, and schemas.")]
}

impl.Bind(ref.component("ael_cli")) {
    owns = [
        impl.glob("crates/ael-cli/src/**", purpose = "CLI commands, native Askama report rendering, per-worktree UDS/HTTP daemon, hooks, setup, doctor, and watch.")
    ]
}

impl.Bind(ref.component("ael_wasm")) {
    owns = [impl.glob("crates/ael-wasm/src/**", purpose = "Pure-Rust wasm32-wasip1 spec compiler emitting WorkbenchBundle snapshots.")]
}

impl.Bind(ref.component("workbench_ui")) {
    owns = [impl.glob("ui/src/**", purpose = "Browser Workbench React/Vite SPA (live HTTP, static demo, and WASI Web Worker).")]
}

impl.Bind(ref.component("workbench_tooling")) {
    owns = [impl.glob("ui/scripts/**", purpose = "Schema codegen, diagnostic scenario runner, and host-path-redacting static demo exporter.")]
}

impl.Bind(ref.component("npm_distribution")) {
    owns = [
        impl.glob("npm/ael/bin/**", purpose = "Cross-platform @0xff-ai/ael CLI wrapper binary.")
        impl.glob("npm/scripts/**", purpose = "Release staging script packaging platform binaries and npm README.")
    ]
}

impl.Bind(ref.component("repo_automation")) {
    owns = [impl.glob("scripts/**", purpose = "Bun TypeScript merge gate, release cutting, and GitHub workflow automation.")]
}

impl.Bind(ref.component("kcl_lang")) {
    packages = ["kcl_ast", "kcl_error", "kcl_parser", "kcl_runner"]
}

impl.Bind(ref.component("tree_sitter")) {
    packages = [
        "tree_sitter",
        "tree_sitter_c",
        "tree_sitter_go",
        "tree_sitter_python",
        "tree_sitter_rust",
        "tree_sitter_typescript",
        "tree_sitter_zig",
    ]
}

impl.Bind(ref.component("gix")) {
    packages = ["gix"]
}

impl.Bind(ref.component("axum")) {
    packages = ["axum", "hyper", "hyper_util", "http_body_util"]
}

impl.Bind(ref.component("tokio")) {
    packages = ["tokio", "reqwest"]
}

impl.Bind(ref.component("browser_wasi")) {
    packages = ["@bjorn3/browser_wasi_shim"]
}

impl.Bind(ref.component("elkjs")) {
    packages = ["elkjs"]
}

impl.Bind(ref.component("zod")) {
    packages = ["zod"]
}

impl.Bind(ref.invariant("non_waivable_trust_rules")) {
    verified_by = [
        impl.symbol("lock_drift_rules_are_non_waivable_and_guidance_never_suggests_waivers", file = "crates/ael-model/src/tests.rs")
        impl.symbol("waiver_rule_is_strict_explicit_slug_only", file = "crates/ael-model/src/tests.rs")
        impl.symbol("non_waivable_lock_waiver_fails_check_and_diff_while_waivable_drift_waiver_applies_in_both", file = "crates/ael-cli/src/render/tests/diff.rs")
    ]
}

impl.Bind(ref.invariant("ontology_rust_parity")) {
    verified_by = [
        impl.symbol("embedded_ontology_and_pack_files_match_disk", file = "crates/ael-kcl/tests/it/ontology_parity.rs")
        impl.symbol("all_13_entity_schemas_overlays_and_helpers_match_ael_model", file = "crates/ael-kcl/tests/it/ontology_parity.rs")
        impl.symbol("all_ontology_string_unions_match_ael_model_enums", file = "crates/ael-kcl/tests/it/ontology_parity.rs")
    ]
}

impl.Bind(ref.measure("kcl_compiler_concurrency_cap")) {
    verified_by = [impl.symbol("slow_kcl_evaluation_returns_a_compile_timeout", file = "crates/ael-kcl/tests/it/compiler_pipeline.rs")]
}
