use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use ael_ast::SymbolIndex;
use ael_engine::{
    AnchorResolution, BoundWorkspace, BreakingChange, CheckOptions, CheckReport, CodeDriftComparer,
    DiffReport, DiffTarget, DriftBase, Engine, EngineConfig, EntityChange, GitRepo, GitRev,
    ImportPrecedence, LOCK_REL_PATH, LockReport, LockedChangeKind, LockedChangeStatus, SpecDir,
    effective_ignore_filter,
};
use ael_model::{
    AgentDiagnostic, Diagnostic, Entity, EntityKey, EntityKind, FileRef, Graph, ImplBinding,
    LabelRef, Rule, Severity, SourceLoc, SymbolRef, VerifierRef,
};
use ael_testkit::TestRepo;
use rstest::rstest;
use serde_json::{Value, json};

use crate::{
    accepted_opts, accepted_strict_opts, assert_diag, bind_owns, bind_symbols, empty_bind, entity,
    frozen_head_opts, graph, strict_opts,
};

const KCL_IMPORTS: &str = "import ael\nimport ael.impl\nimport ael.ref";

/// Prefix a spec body with the `ael`, `ael.impl`, and `ael.ref` imports every fixture needs.
fn kcl(body: &str) -> String {
    format!("{KCL_IMPORTS}\n\n{body}")
}

/// A Git repo with an `.ael/kcl.mod` package and the standard `system.k` spec.
fn kcl_repo(body: &str) -> TestRepo {
    let repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[]).spec("system.k", &kcl(body));
    repo
}

/// A KCL workspace plus a warm [`Engine`], so a drift scenario reads as one spec body and its
/// source files followed by `check` / `diff` / `lock` instead of repo and engine plumbing.
struct DriftFixture {
    repo: TestRepo,
    engine: Engine,
}

impl DriftFixture {
    /// A committed, unlocked workspace whose `system.k` is `kcl(spec_body)`.
    fn new(spec_body: &str, files: &[(&str, &str)]) -> Self {
        let mut repo = kcl_repo(spec_body);
        for (path, contents) in files {
            repo.write(path, contents);
        }
        repo.commit("fixture");
        let engine = Engine::new(EngineConfig::new(repo.root())).expect("fixture engine");
        Self { repo, engine }
    }

    /// A committed workspace plus a committed `.ael/ael.lock`.
    fn locked(spec_body: &str, files: &[(&str, &str)]) -> Self {
        let mut fixture = Self::new(spec_body, files);
        fixture.lock();
        fixture.repo.commit("lock");
        fixture
    }

    /// Replace `system.k` with `kcl(body)`.
    fn spec(&self, body: &str) {
        self.repo.spec("system.k", &kcl(body));
    }

    /// Write a repository file and keep chaining.
    fn write(&self, path: &str, contents: &str) -> &Self {
        self.repo.write(path, contents);
        self
    }

    fn commit(&mut self, message: &str) -> GitRev {
        GitRev::parse(self.repo.commit(message)).expect("commit sha")
    }

    fn check(&mut self, opts: &CheckOptions) -> CheckReport {
        self.engine.check(opts).expect("check")
    }

    fn lock(&mut self) -> LockReport {
        self.engine.lock().expect("lock")
    }

    fn diff(&mut self, base: &GitRev) -> DiffReport {
        self.diff_to(base, &DiffTarget::Worktree)
    }

    fn diff_to(&mut self, base: &GitRev, target: &DiffTarget) -> DiffReport {
        self.engine.diff(base, target).expect("diff")
    }

    /// A cold engine over the same working tree, for cache-sensitive assertions.
    fn cold(&self) -> Engine {
        Engine::new(EngineConfig::new(self.repo.root())).expect("cold engine")
    }
}

/// A `Component` anchor with the fixture statement shared by the in-memory graphs below.
fn component(id: &str) -> Entity {
    let raw = json!({"kind": "component", "id": id, "statement": "Component."});
    entity(raw)
}

/// A `Component` nested under `parent`.
fn child_of(id: &str, parent: &str) -> Entity {
    let link = json!({"kind": "component", "id": parent});
    let raw = json!({"kind": "component", "id": id, "statement": "Component.", "parent": link});
    entity(raw)
}

/// A `Component` forbidding another component.
fn forbidding(id: &str, forbidden: &str) -> Entity {
    let target = json!({"kind": "component", "id": forbidden});
    let raw =
        json!({"kind": "component", "id": id, "statement": "Component.", "forbids": [target]});
    entity(raw)
}

/// An `Operation` of `component`, keyed `<component>::<id>`.
fn operation(component: &str, id: &str) -> Entity {
    let owner = json!({"kind": "component", "id": component});
    let raw = json!({"kind": "operation", "id": format!("{component}::{id}"),
        "component": owner, "statement": "Operation."});
    entity(raw)
}

/// A `Flow` whose only step is the operation `step`.
fn flow(id: &str, step: &str) -> Entity {
    let steps = json!([{"kind": "operation", "id": step}]);
    let raw = json!({"kind": "flow", "id": id, "statement": "Pipeline.",
        "mode": "pipeline", "steps": steps});
    entity(raw)
}

/// A safety `Invariant` scoped to the single reference `kind`/`scope`.
fn invariant(id: &str, kind: &str, scope: &str) -> Entity {
    let scoped = json!([{"kind": kind, "id": scope}]);
    let raw = json!({"kind": "invariant", "id": id, "category": "safety",
        "statement": "Invariant.", "scope": scoped});
    entity(raw)
}

/// The fixture verifier references written by `impl.Bind { verified_by = [...] }`.
fn vref_symbol(name: &str) -> VerifierRef {
    VerifierRef::Symbol(SymbolRef::new(name))
}

fn vref_file(path: &str) -> VerifierRef {
    VerifierRef::File(FileRef::new(path))
}

fn vref_label(name: &str) -> VerifierRef {
    VerifierRef::Label(LabelRef::new(name))
}

/// An `impl.Bind` overlay whose only non-default field is `verified_by`.
fn bind_verified(kind: EntityKind, id: &str, verified_by: Vec<VerifierRef>) -> ImplBinding {
    ImplBinding {
        verified_by,
        ..empty_bind(kind, id)
    }
}

/// An `impl.Bind` anchored on the operation `id` (`<component>::<operation>`).
fn bind_operation(id: &str, symbols: &[&str]) -> ImplBinding {
    bind_symbols(EntityKind::Operation, id, symbols)
}

/// The verifier file the drift fixtures bind but never write.
fn missing_verifier() -> Vec<VerifierRef> {
    vec![vref_file("missing.tla")]
}

/// The `component.<id>` key a diagnostic should blame.
fn comp_key(id: &str) -> EntityKey {
    EntityKey::new(EntityKind::Component, id)
}

/// The `operation.<id>` key a diagnostic should blame.
fn op_key(id: &str) -> EntityKey {
    EntityKey::new(EntityKind::Operation, id)
}

/// True if `loc` cites `file`.
fn cites(loc: Option<&SourceLoc>, file: &str) -> bool {
    loc.is_some_and(|loc| loc.file == Path::new(file))
}

/// `verify_code` diagnostics for `repo`'s working tree at `HEAD` with the default ignores.
fn workspace_drift(repo: &TestRepo, graph: &Graph) -> Vec<Diagnostic> {
    let ignore = effective_ignore_filter(&[]);
    let index = SymbolIndex::build(repo.root(), ignore.patterns());
    let head = GitRev::head();
    BoundWorkspace::new(repo.root(), graph, &index).verify_code(&DriftBase::new(&head), &ignore)
}

/// Syntax-only drift between the working tree and `HEAD`, as `ael diff` sees it.
fn worktree_drift(repo: &TestRepo, graph: &Graph) -> Vec<Diagnostic> {
    let head = GitRev::head();
    let worktree = DiffTarget::Worktree;
    CodeDriftComparer::check_drift(repo.root(), graph, &[], &head, &worktree).unwrap()
}

/// Every diagnostic of `rule`, so assertions cannot silently pick another one.
fn hits(diags: &[AgentDiagnostic], rule: Rule) -> Vec<&AgentDiagnostic> {
    diags.iter().filter(|diag| diag.rule == rule).collect()
}

/// The single diagnostic of `rule`, for assertions on its typed fields.
fn only(diags: &[AgentDiagnostic], rule: Rule) -> &AgentDiagnostic {
    let found = hits(diags, rule);
    assert_eq!(found.len(), 1, "{rule:?} in {diags:?}");
    found[0]
}

/// As [`hits`], for the owned diagnostics of a report or in-memory verification.
fn hits_owned(diags: &[Diagnostic], rule: Rule) -> Vec<&Diagnostic> {
    diags.iter().filter(|diag| diag.rule == rule).collect()
}

/// The single owned diagnostic of `rule`.
fn only_owned(diags: &[Diagnostic], rule: Rule) -> &Diagnostic {
    let found = hits_owned(diags, rule);
    assert_eq!(found.len(), 1, "{rule:?} in {diags:?}");
    found[0]
}

#[test]
fn default_ignores_coverage_symbols_and_granularity() {
    let ignores = effective_ignore_filter(&["src/core/gen.rs".into()]);
    for expected in ["tests/**", "src/core/gen.rs"] {
        let listed = ignores.patterns().iter().any(|p| p == expected);
        assert!(listed, "{expected} missing");
    }

    let mut index = SymbolIndex::default();
    for name in ["a", "b", "c", "d"] {
        let src = format!("pub const LIMIT_{name}: usize = 1;\npub fn {name}() {{}}\n");
        index.insert(&format!("src/{name}.rs"), &src);
    }

    // Constants must NOT inflate coverage symbol counts (uses `is_coverage_symbol()`).
    let binds = vec![bind_owns("core", &["src/a.rs", "src/b.rs"])];
    let graph = graph(vec![component("core")], binds);
    let coverage = BoundWorkspace::in_memory(&graph, &index).coverage();
    assert_eq!(coverage.total_public_symbols, 4);
    assert_eq!(coverage.modeled_public_symbols, 2);
}

const SEALED_CORE: &str =
    "use crate::forbidden::hidden;\npub fn sealed_op(x: i32) -> i32 { hidden() + x }\n";
const WIDER_SEALED_CORE: &str =
    "use crate::forbidden::hidden;\npub fn sealed_op(x: i64) -> i64 { hidden() }\n";

#[test]
fn signature_drift_severity_and_frozen_spec_files() {
    let mut repo = TestRepo::new();
    repo.write("src/core/a.rs", SEALED_CORE);
    repo.commit("initial commit");
    repo.write("src/core/a.rs", WIDER_SEALED_CORE);

    let check_inv = invariant("check_inv", "component", "core");
    let graph = graph(
        vec![component("core"), operation("core", "sealed_op"), check_inv],
        vec![
            bind_owns("core", &["src/core/**"]),
            bind_operation("core::sealed_op", &["src/core/a.rs#sealed_op"]),
            bind_verified(EntityKind::Invariant, "check_inv", missing_verifier()),
        ],
    );
    let diags = workspace_drift(&repo, &graph);

    // A signature change vs the base is an error on the concretely bound operation; a verifier
    // file that does not exist is a missing verifier.
    let signature = only_owned(&diags, Rule::DriftSignatureChanged);
    assert_eq!(signature.severity, Severity::Error);
    assert_eq!(signature.entity, Some(op_key("core::sealed_op")));
    let missing = only_owned(&diags, Rule::BindMissingVerifier);
    let cites_verifier = missing.message.contains("missing.tla");
    assert!(cites_verifier, "{}", missing.message);

    // `.ael/` is writable while the base has none, then read-only except for `.ael/.gen/**`.
    repo.spec("seed.k", "# seed\n");
    let root = repo.root().to_path_buf();
    let git = GitRepo::new(&root);
    assert!(git.check_readonly_spec(&GitRev::head()).unwrap().is_empty());
    repo.commit("add a spec");
    repo.spec(".gen/generated.k", "# gen\n");
    let frozen_head = GitRev::head();
    assert!(git.check_readonly_spec(&frozen_head).unwrap().is_empty());
    repo.spec("tamper.k", "# tamper\n");
    let frozen = git.check_readonly_spec(&frozen_head).unwrap();
    assert_eq!(frozen.len(), 1, "{frozen:?}");
    assert_eq!(frozen[0].rule, Rule::ModelReadonlySpec);
}

#[test]
fn diff_handles_aliases_layer3_extra_fields_granularity_and_git_revisions() {
    let g_before = Graph::build(
        vec![entity(json!({
            "kind": "component",
            "id": "old_engine",
            "statement": "Old engine.",
            "custom_tier": "bronze"
        }))],
        Vec::new(),
    );
    let g_after = Graph::build(
        vec![
            entity(json!({
                "kind": "component",
                "id": "new_engine",
                "aliases": ["old_engine"],
                "statement": "Old engine.",
                "custom_tier": "gold"
            })),
            entity(json!({
                "kind": "component",
                "id": "extra_comp",
                "statement": "Pure structural addition."
            })),
        ],
        Vec::new(),
    );

    let report = DiffReport::from_graphs(
        GitRev::parse("base").unwrap(),
        DiffTarget::Revision(GitRev::parse("head").unwrap()),
        &g_before,
        &g_after,
        Vec::new(),
    );
    assert_eq!(report.base.as_str(), "base");
    assert_eq!(
        report.head,
        DiffTarget::Revision(GitRev::parse("head").unwrap())
    );

    // Alias-matched rename captures extension `extra` field change (`custom_tier`).
    let (key, from_key, fields) = report
        .diff
        .changes
        .iter()
        .find_map(|c| match c {
            EntityChange::RenamedEntity {
                key,
                from_key,
                fields,
                ..
            } => Some((key, from_key, fields)),
            _ => None,
        })
        .expect("expected alias-matched RenamedEntity change");
    assert_eq!(key.id.as_str(), "new_engine");
    assert_eq!(from_key.id.as_str(), "old_engine");
    assert!(
        fields
            .iter()
            .any(|fc| fc.field == "custom_tier" && fc.after == Some(json!("gold"))),
        "extension extra field must diff cleanly: {fields:?}"
    );

    // End-to-end `Engine::diff` against a real Git repo.
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec(
            "system.k",
            "import ael\nimport ael.impl\nimport ael.ref\n\nael.Component(\"alpha\") {\n    title = \"Fixture\", statement = \"Alpha.\"\n}\nimpl.Bind(ref.component(\"alpha\")) {\n    owns = [impl.glob(\"src/lib.rs\")]\n    code = [impl.symbol(\"run\")]\n}\n",
        )
        .write(
            "src/lib.rs",
            "pub fn run() -> i32 { internal_helper(1) }\nfn internal_helper(a: i32) -> i32 { a }\n",
        );
    repo.commit("v1");

    repo.spec(
        "system.k",
        "import ael\nimport ael.impl\nimport ael.ref\n\nael.Component(\"alpha\") {\n    title = \"Fixture\", statement = \"Alpha v2.\"\n    visibility = \"internal\"\n}\nimpl.Bind(ref.component(\"alpha\")) {\n    owns = [impl.glob(\"src/lib.rs\")]\n    code = [impl.symbol(\"run\")]\n}\n",
    )
    .write(
        "src/lib.rs",
        "pub fn run(x: i32) -> i32 { internal_helper(x as i64) as i32 }\nfn internal_helper(a: i64) -> i64 { a }\n",
    );

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let git_diff = engine.diff(&GitRev::head(), &DiffTarget::Worktree).unwrap();
    assert!(git_diff.has_breaking_changes());
    assert!(git_diff.diff.breaking_changes.iter().any(|b| matches!(
        b,
        BreakingChange::FieldChanged { key, field }
            if *key == EntityKey::new(EntityKind::Component, "alpha") && field == "visibility"
    )));
    assert_diag(
        &git_diff.drift_findings,
        Rule::DriftSignatureChanged,
        None,
        "run",
        "concretely anchored `run`",
    );
    assert!(
        !git_diff
            .drift_findings
            .iter()
            .any(|d| d.rule == Rule::DriftSignatureChanged && d.message.contains("internal_helper")),
        "unanchored private helper must not fire DriftSignatureChanged: {:?}",
        git_diff.drift_findings
    );
}

#[test]
fn symbol_bindings_language_agnostic_import_specificity() {
    let repo = TestRepo::non_git();
    let caller = "use crate::inner::leaf::leaf_fn;\npub fn call() { leaf_fn(); }\n";
    repo.write("src/inner/leaf.rs", "pub fn leaf_fn() {}\n")
        .write("src/caller.rs", caller);

    let index = SymbolIndex::build(repo.root(), &[]);
    let binds = vec![
        bind_owns("outer", &["src/**"]),
        bind_owns("inner", &["src/inner/**"]),
    ];
    let graph = graph(vec![component("outer"), component("inner")], binds);
    let import = index.file("src/caller.rs").iter().find(|s| s.is_import());
    let resolved = BoundWorkspace::in_memory(&graph, &index).import_components(import.unwrap());

    let inner = resolved.get(&comp_key("inner"));
    let outer = resolved.get(&comp_key("outer"));
    assert_eq!(inner, Some(&ImportPrecedence::Primary));
    assert_eq!(outer, Some(&ImportPrecedence::Secondary));
}

#[test]
fn resolve_scoped_anchor_disambiguates_c_prototypes_from_definitions() {
    let mut index = SymbolIndex::default();
    let header = "typedef struct client client;\nextern int global_counter;\n";
    let source = "struct client { int fd; };\nint global_counter = 0;\nstatic void local_step(void);\nstatic void local_step(void) {}\nvoid processCommand(void) {}\n";
    index.insert(
        "src/server.h",
        &format!("{header}void processCommand(void);\n"),
    );
    index.insert("src/server.c", source);
    index.insert("src/other.c", "void dupFn(void) {}\n");
    index.insert("src/second.c", "void dupFn(void) {}\n");
    let owned: BTreeSet<String> = [
        "src/server.h",
        "src/server.c",
        "src/other.c",
        "src/second.c",
    ]
    .map(str::to_owned)
    .into();

    for sym in [
        "processCommand",
        "client",
        "global_counter",
        "src/server.c#local_step",
    ] {
        let (resolved, _) = AnchorResolution::resolve_scoped(&index, &owned, sym);
        let found = matches!(resolved, AnchorResolution::Unique(span)
            if span.file == "src/server.c" && span.is_definition());
        assert!(found, "{sym} must resolve to src/server.c: {resolved:?}");
    }

    let (duplicate, _) = AnchorResolution::resolve_scoped(&index, &owned, "dupFn");
    assert!(matches!(duplicate, AnchorResolution::Ambiguous));
}

fn grpc_key() -> EntityKey {
    EntityKey::new(EntityKind::Interface, "grpc_api")
}

/// A spec body binding a wire interface whose only `code` anchor is `file_ref`.
fn interface_file_body(file_ref: &str) -> String {
    let wire = format!(
        r#"ael.Component("api") {{ title = "Fixture", statement = "API service." }}
ael.Interface("grpc_api") {{ mechanism = "wire", title = "Fixture", statement = "Wire." }}
impl.Bind(ref.component("api")) {{ owns = [impl.glob("src/**")] }}
impl.Bind(ref.interface("grpc_api")) {{ code = [impl.file("{file_ref}")] }}
"#
    );
    kcl(&wire)
}

/// The interface workspace whose only `code` anchor is `file_ref`.
fn interface_file_repo(file_ref: &str) -> TestRepo {
    let repo = TestRepo::non_git();
    let proto = "syntax = \"proto3\";\nservice Api {}\n";
    repo.with_kcl_mod("repo", &[])
        .write("proto/api.proto", proto)
        .write("src/lib.rs", "pub fn serve() {}\n")
        .spec("system.k", &interface_file_body(file_ref));
    repo
}

/// Anchor diagnostics for the interface body, loaded from `repo`.
fn interface_file_diags(repo: &TestRepo) -> Vec<Diagnostic> {
    let graph = ael_kcl::load_workspace(repo.root()).unwrap().graph;
    let ignore = effective_ignore_filter(&[]);
    let index = SymbolIndex::build(repo.root(), ignore.patterns());
    BoundWorkspace::new(repo.root(), &graph, &index).verify_anchors()
}

#[rstest]
#[case::existing_file("proto/api.proto", None)]
#[case::missing_file("proto/missing.proto", Some("proto/missing.proto"))]
#[case::path_traversal("../outside.proto", Some("../outside.proto"))]
fn impl_bind_files_verifies_existing_repo_files_and_flags_missing_or_escaping(
    #[case] file_ref: &str,
    #[case] broken: Option<&str>,
) {
    let repo = interface_file_repo(file_ref);
    let diags = interface_file_diags(&repo);
    let Some(path) = broken else {
        assert!(diags.is_empty(), "expected clean, got {diags:?}");
        return;
    };
    assert_diag(&diags, Rule::BindBrokenAnchor, None, path, "file anchor");
    assert_eq!(
        only_owned(&diags, Rule::BindBrokenAnchor).entity,
        Some(grpc_key())
    );
}

#[cfg(unix)]
#[test]
fn impl_bind_files_refuses_a_symlink_escaping_the_repo() {
    use std::os::unix::fs::symlink;

    let repo = interface_file_repo("proto/escape.proto");
    let outside = TestRepo::non_git();
    outside.write("secret.proto", "syntax = \"proto3\";\n");
    fs::create_dir_all(repo.path("proto")).unwrap();
    let link = repo.path("proto/escape.proto");
    symlink(outside.path("secret.proto"), link).unwrap();

    let diags = interface_file_diags(&repo);
    assert_diag(
        &diags,
        Rule::BindBrokenAnchor,
        None,
        "proto/escape.proto",
        "symlink",
    );
}

#[test]
fn grounding_lock_end_to_end_drift_and_readonly_lockfile() {
    let write_src = |repo: &TestRepo, body_expr: &str, sig: &str, guard_stmt: &str| {
        repo.write(
            "src/lib.rs",
            &format!(
                r#"pub fn {sig} {{
{body_expr}
}}

pub fn enforce_invariant(flag: bool) -> i32 {{
    // @ael-label safety_barrier
    if flag {{
        {guard_stmt}
    }} else {{
        0
    }}
}}
"#
            ),
        );
    };
    let reset_baseline = |repo: &TestRepo| {
        write_src(repo, "    x + 1", "process(x: i32) -> i32", "1");
        repo.write("config/settings.toml", "mode = \"strict\"\n");
    };

    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[]).spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("core") {
    title = "Fixture", statement = "Core component."
}

ael.Invariant("positive_output") {
    category = "safety"
    title = "Fixture", statement = "Guard check must protect critical update."
    scope = [ref.component("core")]
}

ael.Operation(ref.component("core"), "process") {
    title = "Fixture", statement = "Process input value."
    preserves = [ref.invariant("positive_output")]
}

impl.Bind(ref.component("core")) {
    owns = [impl.glob("src/**")]
}

impl.Bind(ref.component("core").operation("process")) {
    code = [
        impl.file("config/settings.toml")
        impl.symbol("process", file = "src/lib.rs")
    ]
}

impl.Bind(ref.invariant("positive_output")) {
    verified_by = [impl.label("safety_barrier")]
}
"#,
    );
    reset_baseline(&repo);
    repo.commit("initial corpus");

    let mut locker = Engine::new(EngineConfig::new(repo.root())).unwrap();

    // 1. Lock, verify LockReport counts + on-disk lockfile, and commit it.
    let report = locker.lock().unwrap();
    assert_eq!(report.path, LOCK_REL_PATH);
    assert_eq!(report.entities, 2);
    assert_eq!(report.signatures, 1);
    assert_eq!(report.verifiers, 0);
    assert_eq!(report.labels, 1);
    assert!(repo.path(LOCK_REL_PATH).is_file());
    assert!(SpecDir::new(repo.root()).read_lock().unwrap().is_some());
    repo.commit("commit ael lock");

    let clean = locker.check(&strict_opts()).unwrap();
    assert!(clean.passed(), "expected clean check, got: {clean:?}");

    // 2. Named mutation table against the committed lockfile (each case commits its change
    //    so post-commit drift is verified via `.ael/ael.lock`, not merely worktree diff).
    struct LockCase {
        name: &'static str,
        mutate: fn(&TestRepo),
        expect_strict_pass: bool,
        want: &'static [(Rule, Severity, &'static str)],
    }

    let cases: &[LockCase] = &[
        LockCase {
            name: "whitespace_and_comment_only",
            mutate: |r| {
                r.write(
                    "src/lib.rs",
                    "pub fn process(x: i32) -> i32 {\n    // comment only\n\n    x   +   1\n}\n\npub fn enforce_invariant(flag: bool) -> i32 {\n    // @ael-label safety_barrier\n    if flag {\n        1\n    } else {\n        0\n    }\n}\n",
                );
            },
            expect_strict_pass: true,
            want: &[],
        },
        LockCase {
            name: "body_token_change",
            mutate: |r| {
                r.write(
                    "src/lib.rs",
                    "pub fn process(x: i32) -> i32 {\n    x + 2\n}\n\npub fn enforce_invariant(flag: bool) -> i32 {\n    // @ael-label safety_barrier\n    if flag {\n        1\n    } else {\n        0\n    }\n}\n",
                );
            },
            // The lock holds signatures, not code bodies.
            expect_strict_pass: true,
            want: &[],
        },
        LockCase {
            name: "bound_file_edit",
            mutate: |r| {
                r.write("config/settings.toml", "mode = \"relaxed\"\n");
            },
            // `code` files are not locked.
            expect_strict_pass: true,
            want: &[],
        },
        LockCase {
            name: "signature_change",
            mutate: |r| {
                r.write(
                    "src/lib.rs",
                    "pub fn process(x: i64) -> i64 {\n    x + 2\n}\n\npub fn enforce_invariant(flag: bool) -> i32 {\n    // @ael-label safety_barrier\n    if flag {\n        1\n    } else {\n        0\n    }\n}\n",
                );
            },
            expect_strict_pass: false,
            want: &[(Rule::DriftSignatureChanged, Severity::Error, "process")],
        },
        LockCase {
            name: "labeled_scope_change",
            mutate: |r| {
                r.write(
                    "src/lib.rs",
                    "pub fn process(x: i32) -> i32 {\n    x + 1\n}\n\npub fn enforce_invariant(flag: bool) -> i32 {\n    // @ael-label safety_barrier\n    if flag {\n        42\n    } else {\n        0\n    }\n}\n",
                );
            },
            expect_strict_pass: false,
            want: &[(Rule::DriftLabelModified, Severity::Error, "safety_barrier")],
        },
        LockCase {
            name: "label_detached_from_protected_scope",
            mutate: |r| {
                r.write(
                    "src/lib.rs",
                    "pub fn process(x: i32) -> i32 {\n    x + 1\n}\n\npub fn enforce_invariant(flag: bool) -> i32 {\n    let _ = flag;\n    0\n}\n// @ael-label safety_barrier\n",
                );
            },
            expect_strict_pass: false,
            want: &[(Rule::DriftLabelModified, Severity::Error, "safety_barrier")],
        },
    ];

    for case in cases {
        reset_baseline(&repo);
        (case.mutate)(&repo);
        repo.commit(case.name);

        let strict_res = locker.check(&strict_opts()).unwrap();
        assert_eq!(
            strict_res.passed(),
            case.expect_strict_pass,
            "{}: strict pass mismatch: {:?}",
            case.name,
            strict_res.diagnostics()
        );
        for &(rule, sev, needle) in case.want {
            assert_diag(strict_res.diagnostics(), rule, Some(sev), needle, case.name);
        }
    }

    // 3. Refresh via engine.lock() -> an accepted strict check passes, while a plain check
    //    blocks an uncommitted or tampered `.ael/ael.lock` via ModelReadonlySpec.
    write_src(&repo, "    x + 2", "process(x: i64) -> i64", "42");
    repo.commit("drifted state before relock");
    assert_eq!(locker.lock().unwrap().entities, 2);
    let accepted = locker.check(&accepted_strict_opts()).unwrap();
    assert!(accepted.passed(), "{accepted:?}");

    let uncommitted_lock = locker.check(&CheckOptions::default()).unwrap();
    assert!(!uncommitted_lock.passed());
    assert_diag(
        uncommitted_lock.diagnostics(),
        Rule::ModelReadonlySpec,
        None,
        "",
        "uncommitted lockfile",
    );

    repo.commit("commit refreshed lockfile");
    assert!(locker.check(&CheckOptions::default()).unwrap().passed());

    repo.write(LOCK_REL_PATH, "{\"entities\":{}}\n");
    let tampered_lock = locker.check(&CheckOptions::default()).unwrap();
    assert!(!tampered_lock.passed());
    assert_diag(
        tampered_lock.diagnostics(),
        Rule::ModelReadonlySpec,
        None,
        "",
        "tampered lockfile",
    );
}

#[test]
fn ambiguous_checks_symbol_fails_with_shortest_unique_suffix_suggestions() {
    let repo = TestRepo::non_git();
    let test = "#[test]\nfn test_dup() {}\n";
    repo.write("src/lib.rs", "pub fn run() {}\n")
        .write("tests/alpha.rs", test)
        .write("tests/beta.rs", test);

    let binds = vec![
        bind_owns("core", &["src/**"]),
        bind_verified(
            EntityKind::Invariant,
            "inv_dup",
            vec![vref_symbol("test_dup")],
        ),
    ];
    let scoped = invariant("inv_dup", "component", "core");
    let graph = graph(vec![component("core"), scoped], binds);

    let diags = workspace_drift(&repo, &graph);
    let diag = only_owned(&diags, Rule::BindMissingVerifier);
    assert!(diag.message.contains("ambiguous"), "{}", diag.message);
    for suffix in ["alpha::test_dup", "beta::test_dup"] {
        assert!(diag.message.contains(suffix), "{suffix} suggestion");
    }
}

const VERIFIER_SPEC: &str = r#"
ael.Component("core") { title = "Fixture", statement = "Core component." }
ael.Invariant("inv_checked") { category = "safety", title = "Fixture", statement = "Proved.", scope = [ref.component("core")] }
ael.Operation(ref.component("core"), "op") { title = "Fixture", statement = "Op.", preserves = [ref.invariant("inv_checked")] }
impl.Bind(ref.component("core")) { owns = [impl.glob("src/**")] }
impl.Bind(ref.invariant("inv_checked")) { verified_by = [impl.symbol("tests::spec::test_invariant"), impl.file("proofs/inv.tla")] }
"#;
const INVARIANT_TEST: &str = "#[test]\nfn test_invariant() {\n    assert_eq!(1, 1);\n}\n";
const INVARIANT_PROOF: &str = "---- MODULE inv ----\nInv == TRUE\n====\n";
const EDITED_PROOF: &str = "---- MODULE inv ----\nInv == FALSE\n====\n";

#[rstest]
#[case::whitespace_and_comment_only(
    "#[test]\nfn test_invariant() {\n    // harmless comment\n    assert_eq!(1,   1);\n}\n",
    INVARIANT_PROOF,
    &[]
)]
#[case::modified_test_body_and_proof_file(
    "#[test]\nfn test_invariant() {\n    assert_eq!(2, 2);\n}\n",
    EDITED_PROOF,
    &["tests/spec.rs", "proofs/inv.tla"]
)]
fn modifying_bound_checks_symbol_or_file_triggers_drift_check_modified(
    #[case] test_src: &str,
    #[case] proof_src: &str,
    #[case] modified: &[&str],
) {
    let files = [
        ("src/lib.rs", "pub fn op() {}\n"),
        ("tests/spec.rs", INVARIANT_TEST),
        ("proofs/inv.tla", INVARIANT_PROOF),
    ];
    let mut fixture = DriftFixture::new(VERIFIER_SPEC, &files);
    assert_eq!(fixture.lock().verifiers, 2);
    fixture.commit("lock verifiers");
    fixture.write("tests/spec.rs", test_src);
    fixture.write("proofs/inv.tla", proof_src);

    // `--yes` accepts `.ael/` changes only: a modified verifier stays an error either way, while
    // a whitespace-only edit keeps the strict check clean.
    for opts in [strict_opts(), accepted_opts()] {
        let report = fixture.check(&opts);
        let clean = report.passed();
        assert_eq!(clean, modified.is_empty(), "{report:?}");
        assert_eq!(report.diagnostics().len(), modified.len());
        let found = hits(report.diagnostics(), Rule::DriftVerifierModified);
        assert_eq!(found.len(), modified.len(), "{found:?}");
        assert!(found.iter().all(|d| d.severity == Severity::Error));
        for file in modified {
            let cited = found.iter().any(|d| cites(d.loc.as_ref(), file));
            assert!(cited, "{file} missing from {found:?}");
        }
    }
}

/// A spec body binding `core.work`'s signature through `code_expr`.
fn relocation_body(code_expr: &str) -> String {
    let core = r#"ael.Component("core") { title = "Fixture", statement = "Core." }"#;
    let work = r#"ael.Operation(ref.component("core"), "work") { title = "Fixture", statement = "Work." }"#;
    let owns = r#"impl.Bind(ref.component("core")) { owns = [impl.glob("src/**")] }"#;
    let code =
        format!(r#"impl.Bind(ref.component("core").operation("work")) {{ code = {code_expr} }}"#);
    kcl(&format!("{core}\n{work}\n{owns}\n{code}\n"))
}

const RELOCATION_FILES: &[(&str, &str)] = &[
    ("src/lib.rs", "pub mod a;\npub mod b;\n"),
    (
        "src/a.rs",
        "pub fn do_work(x: i32) -> i32 { x + 1 }\npub fn bar() {}\n",
    ),
    ("src/b.rs", "pub fn placeholder() {}\n"),
];

#[test]
fn lock_anchor_relocation_respelling_and_unrecorded_table() {
    let body = relocation_body("[impl.symbol(\"do_work\")]");
    let mut fixture = DriftFixture::new(&body, RELOCATION_FILES);
    fixture.lock();
    fixture.commit("lock");

    // Re-spelling `do_work` as `a::do_work` names the same canonical symbol: no drift, no warning.
    let respelled_body = relocation_body("[impl.symbol(\"a::do_work\")]");
    fixture.spec(&respelled_body);
    let respelled = fixture.check(&accepted_strict_opts());
    assert!(respelled.passed(), "{respelled:?}");
    assert_eq!(respelled.warning_count(), 0);

    // Adding an unrecorded anchor warns `drift/needs-lock` on the operation that binds it.
    let unrecorded_body = "[impl.symbol(\"a::do_work\"), impl.symbol(\"bar\")]";
    fixture.spec(&relocation_body(unrecorded_body));
    let unrecorded = fixture.check(&accepted_opts());
    let hit = only(unrecorded.diagnostics(), Rule::DriftNeedsLock);
    assert_eq!(hit.severity, Severity::Warning);
    assert_eq!(hit.entity, Some(op_key("core::work")));
    assert!(cites(hit.loc.as_ref(), "src/a.rs"), "{hit:?}");

    // Moving `do_work` unchanged into another file warns on the new file and cites the old one.
    fixture.spec(&body);
    fixture.write("src/a.rs", "pub fn placeholder_a() {}\n");
    fixture.write("src/b.rs", "pub fn do_work(x: i32) -> i32 { x + 1 }\n");
    let moved_report = fixture.check(&CheckOptions::default());
    let moved = only(moved_report.diagnostics(), Rule::DriftNeedsLock);
    assert_eq!(moved.severity, Severity::Warning);
    assert!(cites(moved.loc.as_ref(), "src/b.rs"), "{moved:?}");
    assert!(moved.message.contains("moved from `src/a.rs`"));
}

#[cfg(unix)]
#[test]
fn read_lock_rejects_symlinked_ael_dir_and_lockfile() {
    use std::os::unix::fs::symlink;

    let outside = TestRepo::non_git();
    outside.write("ael.lock", "{\"entities\":{}}\n");

    // 1. Missing `.ael/` returns Ok(None).
    let empty_repo = TestRepo::non_git();
    assert!(
        SpecDir::new(empty_repo.root())
            .read_lock()
            .unwrap()
            .is_none()
    );

    // 2. Symlinked `.ael/` directory must be refused.
    let symlink_dir_repo = TestRepo::non_git();
    symlink(outside.root(), symlink_dir_repo.path(".ael")).unwrap();
    let dir_err = SpecDir::new(symlink_dir_repo.root())
        .read_lock()
        .unwrap_err();
    assert!(format!("{dir_err:#}").contains("symlink"), "{dir_err:#}");

    // 3. Real `.ael/` directory containing symlinked `ael.lock` must be refused.
    let symlink_file_repo = TestRepo::non_git();
    fs::create_dir_all(symlink_file_repo.path(".ael")).unwrap();
    symlink(
        outside.path("ael.lock"),
        symlink_file_repo.path(LOCK_REL_PATH),
    )
    .unwrap();
    let file_err = SpecDir::new(symlink_file_repo.root())
        .read_lock()
        .unwrap_err();
    assert!(format!("{file_err:#}").contains("symlink"), "{file_err:#}");
}

#[test]
fn workspace_drift_in_monorepo_subdirectory_uses_relative_git_paths() {
    let mut repo = TestRepo::new();
    let lib = "packages/service/src/lib.rs";
    repo.write(lib, "pub fn work(x: i32) -> i32 { x }\n");
    repo.commit("initial monorepo commit");
    repo.write(lib, "pub fn work(x: i64) -> i64 { x }\n");

    let graph = graph(
        vec![component("svc"), operation("svc", "work")],
        vec![
            bind_owns("svc", &["src/**"]),
            bind_operation("svc::work", &["src/lib.rs#work"]),
        ],
    );

    let sub = repo.path("packages/service");
    let ignore = effective_ignore_filter(&[]);
    let index = SymbolIndex::build(&sub, ignore.patterns());
    let head = GitRev::head();
    let base = DriftBase::new(&head);
    let diags = BoundWorkspace::new(&sub, &graph, &index).verify_code(&base, &ignore);

    // The drift cites the subdirectory checkout, not repository-root paths.
    let signature = only_owned(&diags, Rule::DriftSignatureChanged);
    assert_eq!(signature.entity, Some(op_key("svc::work")));
    assert!(cites(signature.loc.as_ref(), "src/lib.rs"), "{signature:?}");
}

const TWO_GATES: &str = "pub fn guard_a(ok: bool) -> i32 {\n    // @ael-label safety_gate\n    if ok { 1 } else { 0 }\n}\n\npub fn guard_b(ok: bool) -> i32 {\n    // @ael-label safety_gate\n    if ok { 1 } else { 0 }\n}\n";
const ONE_GATE: &str = "pub fn guard_a(ok: bool) -> i32 {\n    // @ael-label safety_gate\n    if ok { 1 } else { 0 }\n}\n\npub fn guard_b(ok: bool) -> i32 {\n    if ok { 1 } else { 0 }\n}\n";
const NO_GATE: &str = "pub fn guard_a(ok: bool) -> i32 {\n    if ok { 1 } else { 0 }\n}\n\npub fn guard_b(ok: bool) -> i32 {\n    if ok { 1 } else { 0 }\n}\n";

#[test]
fn label_partial_and_complete_deletion_drift_and_flow_scoping() {
    let mut repo = TestRepo::new();
    repo.write("src/lib.rs", TWO_GATES);
    repo.commit("two safety_gate labels");

    let verified = vec![vref_label("safety_gate")];
    let gate_bind = bind_verified(EntityKind::Invariant, "gate_inv", verified);
    let graph = graph(
        vec![
            component("core"),
            operation("core", "guard_a"),
            flow("guarded_flow", "core::guard_a"),
            invariant("gate_inv", "flow", "guarded_flow"),
        ],
        vec![bind_owns("core", &["src/**"]), gate_bind],
    );
    let ignore = effective_ignore_filter(&[]);
    let gate = EntityKey::new(EntityKind::Invariant, "gate_inv");

    // The Flow-scoped label resolves, so the baseline anchor check is clean.
    let base_index = SymbolIndex::build(repo.root(), ignore.patterns());
    let bound = BoundWorkspace::new(repo.root(), &graph, &base_index);
    assert!(bound.verify_anchors().is_empty());

    // Dropping one label keeps the verifier resolving while changing what it protects; dropping
    // both removes it. `verify_code` and `check_drift` see each deletion differently.
    for (src, rule, needle) in [
        (ONE_GATE, Rule::DriftLabelModified, "fewer occurrences"),
        (NO_GATE, Rule::BindMissingVerifier, "removed"),
    ] {
        repo.write("src/lib.rs", src);
        let index = SymbolIndex::build(repo.root(), ignore.patterns());
        let head = GitRev::head();
        let check = BoundWorkspace::new(repo.root(), &graph, &index);
        let base = DriftBase::new(&head);
        let diags = check.verify_code(&base, &ignore);
        assert_diag(&diags, rule, None, "", "label deletion");

        let drift = worktree_drift(&repo, &graph);
        let label = only_owned(&drift, Rule::DriftLabelModified);
        assert_eq!(label.entity.as_ref(), Some(&gate));
        assert!(label.message.contains(needle), "{}", label.message);
    }
}

#[test]
fn worktree_diff_catches_untracked_forbidden_imports_and_unowned_errors() {
    let spec = r#"
ael.Component("api") { title = "Fixture", statement = "API.", forbids = [ref.component("db")] }
ael.Component("db") { title = "Fixture", statement = "Storage." }
impl.Bind(ref.component("api")) { owns = [impl.glob("src/api/**")] }
impl.Bind(ref.component("db")) { owns = [impl.glob("src/db/**")] }
"#;
    let files = [
        ("src/api/mod.rs", "pub fn handle() {}\n"),
        ("src/db/mod.rs", "pub fn save() {}\n"),
    ];
    let mut fixture = DriftFixture::new(spec, &files);

    // Two untracked production files: a forbidden import inside `api`, and an unowned orphan.
    fixture.write("src/rogue.rs", "pub fn rogue() {}\n");
    fixture.write(
        "src/api/bypass.rs",
        "use crate::db::save;\nfn s() { save(); }\n",
    );

    let report = fixture.diff(&GitRev::head());
    assert!(report.has_breaking_changes());
    let forbidden = only_owned(&report.drift_findings, Rule::ArchForbiddenDep);
    assert!(cites(forbidden.loc.as_ref(), "src/api/bypass.rs"));
    let unowned = only_owned(&report.drift_findings, Rule::BindUnownedFile);
    assert_eq!(unowned.severity, Severity::Error);
    assert!(cites(unowned.loc.as_ref(), "src/rogue.rs"));
}

#[test]
fn deleting_last_indexed_source_file_still_flags_broken_anchors() {
    let spec = r#"
ael.Component("core") { title = "Fixture", statement = "Core.", preserves = [ref.invariant("check")] }
ael.Invariant("check") { category = "safety", title = "Fixture", statement = "Guarded.", scope = [ref.component("core")] }
impl.Bind(ref.component("core")) { owns = [impl.glob("src/**")], code = [impl.symbol("run")] }
impl.Bind(ref.invariant("check")) { verified_by = [impl.label("guard")] }
"#;
    let lib = "pub fn run(ok: bool) -> i32 {\n    // @ael-label guard\n    if !ok {\n        return -1;\n    }\n    0\n}\n";
    let fixture = DriftFixture::new(spec, &[("src/lib.rs", lib)]);
    fixture.repo.remove("src/lib.rs");

    let report = fixture.cold().check(&CheckOptions::default()).unwrap();
    assert!(!report.passed());
    let diags = report.diagnostics();
    assert_diag(diags, Rule::BindBrokenAnchor, None, "", "deleted source");
    assert_diag(diags, Rule::BindMissingVerifier, None, "", "deleted source");
}

#[test]
fn base_protected_lock_handles_test_only_edits_fake_relock_stale_restore_and_removed_verifiers() {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("core") { title = "Fixture", statement = "Core service." }
ael.Invariant("durable") {
    category = "safety"
    title = "Fixture", statement = "Committed state survives crash."
    scope = [ref.component("core")]
}
impl.Bind(ref.component("core")) { owns = [impl.glob("src/**")] }
impl.Bind(ref.invariant("durable")) {
    verified_by = [impl.symbol("test_durable")]
}
"#,
        )
        .write("src/lib.rs", "pub fn save() -> bool { true }\n")
        .write(
            "tests/durable_test.rs",
            "#[test]\nfn test_durable() { assert!(true); }\n",
        );

    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    engine.lock().expect("initial lock");
    let v1 = repo.commit("v1 locked");

    // 1. Edit ONLY the locked test file (zero production file changes): must STILL fail diff!
    repo.write(
        "tests/durable_test.rs",
        "#[test]\nfn test_durable() { /* weakened */ }\n",
    );
    let unlocked = engine
        .diff(&GitRev::parse(&v1).unwrap(), &DiffTarget::Worktree)
        .unwrap();
    assert!(unlocked.has_breaking_changes());
    assert_diag(
        &unlocked.drift_findings,
        Rule::DriftVerifierModified,
        Some(Severity::Error),
        "test_durable",
        "test-only edit without a re-lock",
    );

    // 2. Tamper `.ael/ael.lock` with a bogus hash that does NOT match live test source:
    //    must STILL fail (a matching re-lock requires lock entry == live head source).
    let raw_lock = std::fs::read_to_string(repo.path(".ael/ael.lock")).unwrap();
    let fake_lock = raw_lock.replace("\"body_hash\": \"", "\"body_hash\": \"deadbeef");
    assert_ne!(raw_lock, fake_lock);
    std::fs::write(repo.path(".ael/ael.lock"), fake_lock).unwrap();
    let fake_diff = engine
        .diff(&GitRev::parse(&v1).unwrap(), &DiffTarget::Worktree)
        .unwrap();
    assert!(
        fake_diff.has_breaking_changes(),
        "fake lock hash that disagrees with live source must fail"
    );

    // 3. Stale-base restoration: commit the drifted test while lockfile still holds v1 hash,
    //    then restore test source back to v1 without changing `.ael/ael.lock` -> clean!
    std::fs::write(repo.path(".ael/ael.lock"), &raw_lock).unwrap();
    let stale_base = repo.commit("v2 stale base lock");
    repo.write(
        "tests/durable_test.rs",
        "#[test]\nfn test_durable() { assert!(true); }\n",
    );
    let restored = engine
        .diff(&GitRev::parse(&stale_base).unwrap(), &DiffTarget::Worktree)
        .unwrap();
    assert!(
        !restored.has_breaking_changes() && restored.locked_changes.is_empty(),
        "restoring source back to base lock hash must be a clean restoration: {restored:?}"
    );

    // 4. Remove the bound check in `.ael/system.k`: non-blocking `LockedChange (RemovedOrRepointed)`.
    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("core") { title = "Fixture", statement = "Core service." }
ael.Invariant("durable") {
    category = "safety"
    title = "Fixture", statement = "Committed state survives crash."
    scope = [ref.component("core")]
}
impl.Bind(ref.component("core")) { owns = [impl.glob("src/**")] }
"#,
    );
    let removed_check = engine
        .diff(&GitRev::parse(&v1).unwrap(), &DiffTarget::Worktree)
        .unwrap();
    assert!(
        !removed_check.has_breaking_changes(),
        "removing check binding touches .ael/ (CODEOWNERS) and is advisory: {:?}",
        removed_check.diff.breaking_changes
    );
    assert_eq!(removed_check.locked_changes.len(), 1);
    assert_eq!(
        removed_check.locked_changes[0].status,
        ael_engine::LockedChangeStatus::RemovedOrRepointed
    );
    assert_eq!(
        removed_check.locked_changes[0].entity,
        EntityKey::new(EntityKind::Invariant, "durable")
    );
}

#[test]
fn shared_symbol_body_edit_passes_signature_drift_dedups_and_lock_preflight() {
    let spec = r#"
ael.Component("core") { title = "Fixture", statement = "Core." }
ael.Operation(ref.component("core"), "run") { title = "Fixture", statement = "Run." }
impl.Bind(ref.component("core")) {
    owns = [impl.glob("src/**")]
    code = [impl.symbol("run", file = "src/lib.rs")]
}
impl.Bind(ref.component("core").operation("run")) { code = [impl.symbol("run", file = "src/lib.rs")] }
"#;
    let mut fixture = DriftFixture::locked(spec, &[("src/lib.rs", "pub fn run() -> i32 { 1 }\n")]);

    // A body-only edit passes strict: the lock holds signatures, not bodies.
    fixture.write("src/lib.rs", "pub fn run() -> i32 { 2 }\n");
    let mut cold = fixture.cold();
    let body = cold.check(&strict_opts()).unwrap();
    assert!(body.diagnostics().is_empty(), "{body:?}");

    // A signature edit is one deduplicated finding, owned by the operation.
    fixture.write("src/lib.rs", "pub fn run() -> i64 { 2 }\n");
    let drifted = cold.check(&strict_opts()).unwrap();
    let [signature] = drifted.diagnostics() else {
        panic!("expected one finding:\n{drifted:?}");
    };
    assert_eq!(signature.rule, Rule::DriftSignatureChanged);
    let owner = signature.entity.as_ref().map(|e| e.kind);
    assert_eq!(owner, Some(EntityKind::Operation));
    assert!(cites(signature.loc.as_ref(), "src/lib.rs"));
    assert!(signature.message.contains("also bound to component.core"));

    // A corrupt prior lockfile recovers; a broken anchor is refused without clobbering the lock.
    let lock_path = fixture.repo.path(LOCK_REL_PATH);
    fs::write(&lock_path, "{corrupt json").unwrap();
    fixture.lock();
    let good_lock = fs::read_to_string(&lock_path).unwrap();
    fixture.write("src/lib.rs", "pub fn renamed_run() -> i32 { 2 }\n");
    assert!(
        fixture.engine.lock().is_err(),
        "lock must refuse a broken anchor"
    );
    assert_eq!(fs::read_to_string(&lock_path).unwrap(), good_lock);
}

#[test]
fn changed_files_includes_untracked_but_excludes_git_ignored_paths() {
    let mut repo = TestRepo::new();
    repo.write(".gitignore", "/src/ignored/\n")
        .write("src/modified.rs", "fn old() {}\n");
    repo.commit("baseline");
    repo.write("src/modified.rs", "fn updated() {}\n")
        .write("src/new/nested.rs", "fn added() {}\n")
        .write("src/ignored/hidden.rs", "fn hidden() {}\n");

    let paths = GitRepo::new(repo.root());
    let paths = paths.changed_files(&GitRev::head(), &DiffTarget::Worktree);
    assert_eq!(paths.unwrap(), ["src/modified.rs", "src/new/nested.rs"]);
}

#[test]
fn base_drift_reports_an_invalid_explicit_revision() {
    let mut repo = TestRepo::new();
    repo.write("src/main.rs", "pub fn run() {}\n");
    repo.commit("baseline");

    let revision = GitRev::parse("missing-base").unwrap();
    let ignore = effective_ignore_filter(&[]);
    let index = SymbolIndex::build(repo.root(), ignore.patterns());
    let empty = graph(Vec::new(), Vec::new());
    let bound = BoundWorkspace::new(repo.root(), &empty, &index);
    let diags = bound.verify_code(&DriftBase::new(&revision), &ignore);
    let broken = only_owned(&diags, Rule::BindBrokenAnchor);
    assert_eq!(broken.severity, Severity::Error);
    assert!(
        broken.message.contains("missing-base"),
        "{}",
        broken.message
    );
}

#[test]
fn glob_ownership_resolves_prospective_ignored_and_directory_paths() {
    let index = SymbolIndex::default();
    let graph = graph(
        vec![
            entity(json!({"kind": "component", "id": "adapter", "statement": "Adapter."})),
            entity(json!({"kind": "component", "id": "middleware", "statement": "Middleware."})),
            entity(json!({
                "kind": "component", "id": "auth_middleware", "statement": "Bearer auth.",
                "parent": {"kind": "component", "id": "middleware"}
            })),
            entity(json!({"kind": "component", "id": "peer", "statement": "Overlapping peer."})),
        ],
        vec![
            bind_owns("adapter", &["src/adapter/**"]),
            bind_owns("middleware", &["src/middleware/**"]),
            bind_owns("auth_middleware", &["src/middleware/bearer-auth/**"]),
            bind_owns("peer", &["src/middleware/bearer-auth/**"]),
        ],
    );
    let bound = BoundWorkspace::in_memory(&graph, &index);
    let ids = |owners: Vec<&EntityKey>| {
        owners
            .into_iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(bound.owners_for_any_path("src/adapter/bun/bearer-auth.ts")),
        ["component.adapter"]
    );
    assert_eq!(
        ids(bound.owners_for_any_path("./src/middleware/bearer-auth/")),
        [
            "component.auth_middleware",
            "component.middleware",
            "component.peer"
        ]
    );
    assert_eq!(
        ids(bound
            .file_components("src/adapter/bun/index.ts")
            .into_iter()
            .collect()),
        ["component.adapter"]
    );
}

#[test]
fn inherited_forbidden_import_reports_the_leaf_and_finds_an_allowed_precedent() {
    let mut repo = TestRepo::new();
    let file = "src/middleware/auth/auth.ts";
    let related = "src/middleware/auth/example.ts";
    let violation = "import { getConnInfo } from '../../adapter';\n";
    repo.write(file, violation)
        .write(related, "import { GetConnInfo } from '../../helper';\n")
        .write("src/adapter/index.ts", "export function getConnInfo() {}\n")
        .write("src/helper.ts", "export function GetConnInfo() {}\n")
        .write("src/middleware/a_bad.ts", violation)
        .write(
            "src/middleware/z_peer.ts",
            "import { GetConnInfo } from '../helper';\n",
        );
    repo.commit("baseline");

    let graph = graph(
        vec![
            forbidding("middleware", "adapter"),
            child_of("auth_middleware", "middleware"),
            component("adapter"),
            component("helper"),
        ],
        vec![
            bind_owns("middleware", &["src/middleware/**"]),
            bind_owns("auth_middleware", &["src/middleware/auth/**"]),
            bind_owns("adapter", &["src/adapter/**"]),
            bind_owns("helper", &["src/helper.ts"]),
        ],
    );
    let ignore = effective_ignore_filter(&["src/adapter/index.ts".to_string()]);
    let index = SymbolIndex::build(repo.root(), ignore.patterns());
    let bound = BoundWorkspace::new(repo.root(), &graph, &index);
    let diagnostics = bound.verify_code(&DriftBase::new(&GitRev::head()), &ignore);

    // The leaf component is blamed, not the ancestor that declares the forbid.
    let hit = only_owned(&diagnostics, Rule::ArchForbiddenDep);
    assert!(cites(hit.loc.as_ref(), file), "{diagnostics:?}");
    assert_eq!(hit.entity, Some(comp_key("auth_middleware")));
    let inherited = hit
        .message
        .contains("inherited from `component.middleware`");
    assert!(inherited, "{}", hit.message);

    let precedent = bound.forbidden_dep_precedent(hit).expect("precedent");
    let origin = format!("precedent: {related}:1");
    assert!(precedent.starts_with(&origin), "{precedent}");
}

#[test]
fn scoped_governing_decisions_include_direct_and_leaf_governance_once() {
    let by_operation = json!([{"kind": "operation", "id": "auth::bearer"}]);
    let by_component = json!([{"kind": "component", "id": "auth"}]);
    let both = json!([{"kind": "operation", "id": "auth::bearer"},
        {"kind": "component", "id": "auth"}]);
    let decision = |id: &str, governs: Value| {
        entity(json!({"kind": "decision", "id": id, "governs": governs}))
    };
    let graph = graph(
        vec![
            component("middleware"),
            child_of("auth", "middleware"),
            operation("auth", "bearer"),
            decision(
                "compression",
                json!([{"kind": "component", "id": "middleware"}]),
            ),
            decision("tokens", by_component),
            decision("auth_headers", both),
            decision("validate", by_operation),
        ],
        Vec::new(),
    );

    let index = SymbolIndex::default();
    let bound = BoundWorkspace::in_memory(&graph, &index);
    let decisions = bound.scoped_governing_decisions(&op_key("auth::bearer"));
    let keys: Vec<_> = decisions.iter().map(|d| d.key.to_string()).collect();
    let expected = [
        "decision.auth_headers",
        "decision.tokens",
        "decision.validate",
    ];
    assert_eq!(keys, expected);
}

/// Change waiving `drift/signature-changed` for `core.first` only.
const WAIVE_FIRST_OPERATION_CHANGE: &str = r#"import ael.change
import ael.ref

change.Change("waive_first") {
    title = "Fixture", statement = "Migrate the first.", base = "HEAD"
    rationale = "The second operation still depends on the signature."
    waivers = [change.Waiver { rule = "drift/signature-changed", scope = [ref.component("core").operation("first")], reason = "It accepts the new signature." }]
}
"#;

const RUN_U32: &str = "pub fn run() -> u32 { 1 }\n";
const RUN_U64: &str = "pub fn run() -> u64 { 1 }\n";

#[test]
fn scoped_signature_waiver_covers_plain_check_and_revision_diff() {
    let spec = r#"
ael.Component("core") { title = "Fixture", statement = "Core." }
ael.Operation(ref.component("core"), "first") { title = "Fixture", statement = "First." }
ael.Operation(ref.component("core"), "second") { title = "Fixture", statement = "Second." }
impl.Bind(ref.component("core")) { owns = [impl.glob("src/**")] }
impl.Bind(ref.component("core").operation("first")) { code = [impl.symbol("run", file = "src/lib.rs")] }
impl.Bind(ref.component("core").operation("second")) { code = [impl.symbol("run")] }
"#;
    let mut fixture = DriftFixture::new(spec, &[("src/lib.rs", RUN_U32)]);
    fixture.write(".ael/changes/waive_first.k", WAIVE_FIRST_OPERATION_CHANGE);
    fixture.lock();

    // The waiver is scoped by the spec, so an unlocked and a locked lockfile both waive
    // `core::first` and only `core::first`.
    let lock = SpecDir::new(fixture.repo.root()).read_lock().unwrap();
    for (locked, lock) in [("none", None), ("full", lock.as_ref())] {
        fixture.write("src/lib.rs", RUN_U32);
        if let Some(lock) = lock {
            let spec_dir = SpecDir::new(fixture.repo.root());
            spec_dir.write_lock(lock).unwrap();
        } else {
            fixture.repo.remove(LOCK_REL_PATH);
        }
        let base = fixture.commit("baseline");
        fixture.write("src/lib.rs", RUN_U64);

        // A plain check against the frozen `HEAD` reports only the unwaived operation.
        let mut cold = fixture.cold();
        let report = cold.check(&frozen_head_opts()).unwrap();
        let signature = only(report.diagnostics(), Rule::DriftSignatureChanged);
        let owner = signature.entity.as_ref().unwrap().id.as_str();
        assert_eq!(owner, "core::second", "{locked}");

        // The same scoped waiver holds for a two-revision diff.
        let head = DiffTarget::Revision(fixture.commit("change signature"));
        let diff = cold.diff(&base, &head).unwrap();
        let diffed = only_owned(&diff.drift_findings, Rule::DriftSignatureChanged);
        assert_eq!(diffed.entity.as_ref().unwrap().id.as_str(), "core::second");
        assert_eq!(diff.waived_drift.len(), 1, "{locked}");
        assert_eq!(diff.waived_drift[0].change_id, "change.waive_first");
        assert!(diff.unmatched_waivers.is_empty(), "{locked}");
    }
}

/// Change waiving `arch/forbidden-dep` for sibling `a` only.
const WAIVE_SIBLING_A_CHANGE: &str = r#"import ael.change
import ael.ref

change.Change("waive_a") {
    title = "Fixture", statement = "Migrate the first.", base = "HEAD"
    rationale = "Only the first sibling may use the target temporarily."
    waivers = [change.Waiver { rule = "arch/forbidden-dep", scope = [ref.component("a")], reason = "Temporary migration dependency." }]
}
"#;

#[test]
fn scoped_forbidden_waiver_leaves_the_other_sibling_and_collapses_target_owners() {
    let spec = r#"
ael.Component("parent") {
    title = "Fixture", statement = "Parent.", forbids = [ael.Forbid(ref.component("target")) { per = [ref.decision("boundary")] }]
}
ael.Component("a") { title = "Fixture", statement = "A.", parent = ref.component("parent") }
ael.Component("b") { title = "Fixture", statement = "B.", parent = ref.component("parent") }
ael.Component("target") { title = "Fixture", statement = "Target." }
ael.Component("nested") { title = "Fixture", statement = "Nested.", parent = ref.component("target") }
ael.Decision("irrelevant") {
    title = "Fixture", statement = "gzip", rationale = "Reduce bandwidth.", governs = [ref.component("b")]
}
ael.Decision("boundary") {
    title = "Fixture", statement = "Isolate.", rationale = "Stay portable.", governs = [ref.component("parent")]
}
impl.Bind(ref.component("a")) { owns = [impl.glob("src/caller.ts")] }
impl.Bind(ref.component("b")) { owns = [impl.glob("src/caller.ts")] }
impl.Bind(ref.component("target")) { owns = [impl.glob("src/vendor/**")] }
impl.Bind(ref.component("nested")) { owns = [impl.glob("src/vendor/child.ts")] }
"#;
    let files = [
        ("src/caller.ts", "export function call() {}\n"),
        ("src/vendor/child.ts", "export function run() {}\n"),
    ];
    let mut fixture = DriftFixture::new(spec, &files);
    fixture.write(".ael/changes/waive_a.k", WAIVE_SIBLING_A_CHANGE);
    let base = fixture.commit("waiver");
    let import = "import { run } from './vendor/child';\nexport const call = run;\n";
    fixture.write("src/caller.ts", import);

    let report = fixture.check(&frozen_head_opts());
    assert!(!report.passed(), "{report:?}");
    let forbidden = only(report.diagnostics(), Rule::ArchForbiddenDep);
    assert_eq!(forbidden.entity.as_ref().unwrap().id.as_str(), "b");
    let decisions: Vec<_> = forbidden
        .governing_decisions
        .iter()
        .map(|d| d.key.id.as_str())
        .collect();
    assert_eq!(decisions, ["boundary"]);

    // A two-revision diff applies the same sibling waiver before collapsing the forbid owners.
    let head = DiffTarget::Revision(fixture.commit("import"));
    let diff = fixture.diff_to(&base, &head);
    let source = only_owned(&diff.drift_findings, Rule::ArchForbiddenDep);
    assert_eq!(source.entity.as_ref().unwrap().id.as_str(), "b", "{diff:?}");
    assert!(diff.has_breaking_changes());
    assert_eq!(diff.waived_drift.len(), 1);
    assert_eq!(diff.waived_drift[0].change_id, "change.waive_a");
}

#[test]
fn historical_diff_ignores_unindexed_import_targets_in_the_live_tree() {
    let spec = r#"
ael.Component("caller") { title = "Fixture", statement = "Caller.", forbids = [ref.component("target")] }
ael.Component("target") { title = "Fixture", statement = "Target." }
impl.Bind(ref.component("caller")) { owns = [impl.glob("src/caller.ts")] }
impl.Bind(ref.component("target")) { owns = [impl.glob("src/vendor/**")] }
"#;
    let files = [
        ("src/caller.ts", "export function call() {}\n"),
        ("src/vendor/other.ts", "export function other() {}\n"),
    ];
    let mut fixture = DriftFixture::new(spec, &files);
    let base = fixture.commit("base");
    let caller = "import './vendor/live';\nexport function call() {}\n";
    fixture.write("src/caller.ts", caller);
    let head = DiffTarget::Revision(fixture.commit("import without a target"));

    // A file that only exists in the live tree cannot change a historical comparison.
    let before = fixture.diff_to(&base, &head);
    fixture.write("src/vendor/live.ts", "export function run() {}\n");
    let after = fixture.diff_to(&base, &head);
    assert!(hits_owned(&before.drift_findings, Rule::ArchForbiddenDep).is_empty());
    assert_eq!(before.drift_findings, after.drift_findings);

    let worktree = fixture.diff(&base);
    assert_diag(
        &worktree.drift_findings,
        Rule::ArchForbiddenDep,
        None,
        "src/caller.ts",
        "live",
    );
}

#[test]
fn forbidden_import_precedent_skips_violating_files_and_same_component_shims() {
    let spec = r#"
ael.Component("caller") { title = "Fixture", statement = "Caller.", forbids = [ref.component("target")] }
ael.Component("helper") { title = "Fixture", statement = "Portable helper." }
ael.Component("target") { title = "Fixture", statement = "Forbidden target." }
impl.Bind(ref.component("caller")) { owns = [impl.glob("src/caller/**")] }
impl.Bind(ref.component("helper")) { owns = [impl.glob("src/helper.ts")] }
impl.Bind(ref.component("target")) { owns = [impl.glob("src/target.ts")] }
"#;
    let files = [
        (
            "src/caller/a_bad.ts",
            "import { run } from '../target';\nexport const a = run;\n",
        ),
        (
            "src/caller/b_shim.ts",
            "import { run } from './shim';\nexport const b = run;\n",
        ),
        (
            "src/caller/c_good.ts",
            "import { run } from '../helper';\nexport const c = run;\n",
        ),
        ("src/caller/shim.ts", "export const run = 1;\n"),
        ("src/helper.ts", "export const run = 1;\n"),
        ("src/target.ts", "export const run = 1;\n"),
    ];
    let mut fixture = DriftFixture::new(spec, &files);

    let report = fixture.check(&CheckOptions::default());
    let original = report
        .diagnostics()
        .iter()
        .find(|diag| cites(diag.loc.as_ref(), "src/caller/a_bad.ts"))
        .expect("forbidden import in a_bad.ts");
    assert_eq!(original.rule, Rule::ArchForbiddenDep);

    // The precedent must come from `c_good.ts`: a same-component shim cannot justify the import.
    assert!(
        original
            .fix_in_code
            .contains("precedent: src/caller/c_good.ts:1")
    );
}

#[test]
fn revision_diff_resolves_committed_assets_without_the_live_file() {
    let spec = r#"
ael.Component("caller") { title = "Fixture", statement = "Caller.", forbids = [ref.component("private")] }
ael.Component("private") { title = "Fixture", statement = "Private policy." }
impl.Bind(ref.component("caller")) { owns = [impl.glob("src/**")] }
impl.Bind(ref.component("private")) { owns = [impl.glob("private/**")] }
"#;
    let files = [
        ("src/caller.ts", "export function call() {}\n"),
        ("private/helper.ts", "export function helper() {}\n"),
    ];
    let mut fixture = DriftFixture::new(spec, &files);
    let base = fixture.commit("base");
    fixture.write("private/policy.json", "{}\n");
    fixture.write("src/caller.ts", "import '../private/policy.json';\n");
    let head = DiffTarget::Revision(fixture.commit("import asset"));
    let workspace = ael_kcl::load_workspace(fixture.repo.root()).unwrap();

    // Both the live tree and a checkout without the imported asset must resolve the commit.
    for live_file_exists in [true, false] {
        if !live_file_exists {
            fixture.repo.remove("private/policy.json");
        }
        let mut cold = Engine::new(EngineConfig::new(fixture.repo.root())).unwrap();
        for report in [
            cold.diff(&base, &head).unwrap(),
            fixture.diff_to(&base, &head),
        ] {
            assert!(report.has_breaking_changes(), "{report:?}");
            let hit = only_owned(&report.drift_findings, Rule::ArchForbiddenDep);
            assert_eq!(hit.entity, Some(comp_key("caller")));
            assert!(hit.message.contains("policy.json"), "{}", hit.message);
        }
        let drift = CodeDriftComparer::check_drift(
            fixture.repo.root(),
            &workspace.graph,
            &[],
            &base,
            &head,
        );
        assert_diag(
            &drift.unwrap(),
            Rule::ArchForbiddenDep,
            None,
            "policy",
            "asset",
        );
    }
}

#[test]
fn manifest_only_esm_change_invalidates_warm_engine_and_fails_revision_diff() {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("caller") {
    title = "Fixture", statement = "Caller."
    forbids   = [ref.component("private")]
}
ael.Component("permitted") { title = "Fixture", statement = "Permitted." }
ael.Component("private") { title = "Fixture", statement = "Private." }
impl.Bind(ref.component("caller")) { owns = [impl.glob("src/caller/**")] }
impl.Bind(ref.component("permitted")) { owns = [impl.glob("src/permitted/**")] }
impl.Bind(ref.component("private")) { owns = [impl.glob("src/private/**")] }
"#,
        )
        .write("package.json", r#"{"type":"commonjs"}"#)
        .write("src/private/origin.mjs", "export const hidden = 17;\n")
        .write("src/permitted/empty.js", "void 0;\n")
        .write(
            "src/permitted/gateway.mjs",
            "export * from '../private/origin.mjs';\nexport * from './empty.js';\n",
        )
        .write(
            "src/caller/index.mjs",
            "import { hidden } from '../permitted/gateway.mjs';\nexport const value = hidden;\n",
        );
    let base_sha = repo.commit("commonjs base");
    let base = GitRev::parse(base_sha).unwrap();

    // Warm engine sees clean check under CommonJS manifest.
    let mut engine =
        ael_engine::Engine::new(ael_engine::EngineConfig::new(repo.root().to_path_buf())).unwrap();
    let initial = engine.check(&ael_engine::CheckOptions::default()).unwrap();
    assert!(initial.passed(), "{initial:?}");

    // Flip ONLY package.json to ESM; warm engine MUST immediately invalidate and catch the dep.
    repo.write("package.json", r#"{"type":"module"}"#);
    let after_edit = engine.check(&ael_engine::CheckOptions::default()).unwrap();
    assert!(!after_edit.passed(), "{after_edit:?}");
    assert!(
        after_edit
            .diagnostics()
            .iter()
            .any(|d| d.rule == Rule::ArchForbiddenDep),
        "{after_edit:?}"
    );

    // Commit manifest-only change; two-revision diff MUST catch the newly exposed forbidden dep.
    let head = DiffTarget::Revision(GitRev::parse(repo.commit("switch to esm")).unwrap());
    let diff = Engine::new(EngineConfig::new(repo.root()))
        .unwrap()
        .diff(&base, &head)
        .unwrap();
    assert!(diff.has_breaking_changes(), "{diff:?}");
    assert!(
        diff.drift_findings
            .iter()
            .any(|d| d.rule == Rule::ArchForbiddenDep),
        "{diff:?}"
    );
}

const LOCK_SPEC: &str = r#"
ael.Component("core") { title = "Fixture", statement = "Core." }
ael.Operation(ref.component("core"), "run") { title = "Fixture", statement = "Run.", preserves = [ref.invariant("safe")] }
ael.Invariant("safe") {
    category = "safety", title = "Fixture", statement = "Safe.", scope = [ref.component("core")]
}
impl.Bind(ref.component("core")) { owns = [impl.glob("src/**")], code = [impl.file("src/data.txt"), impl.symbol("run", file = "src/lib.rs")] }
impl.Bind(ref.component("core").operation("run")) { code = [impl.symbol("run", file = "src/lib.rs")] }
impl.Bind(ref.invariant("safe")) { verified_by = [impl.symbol("tests::spec::run_is_safe"), impl.file("proofs/safe.tla"), impl.label("guard")] }
"#;

const LOCK_LIB: &str = "pub fn run(x: i32) -> i32 {\n    x * 2\n}\n\nfn guard(x: i32) -> i32 {\n    // @ael-label guard\n    if x < 0 {\n        return 0;\n    }\n    x\n}\n";

/// A locked corpus: a shared signature, a `code` file, a verifier symbol, a verifier file, and a
/// label.
fn lock_fixture() -> DriftFixture {
    let files = [
        ("src/lib.rs", LOCK_LIB),
        ("src/data.txt", "mode = strict\n"),
        (
            "tests/spec.rs",
            "#[test]\nfn run_is_safe() {\n    assert_eq!(1, 1);\n}\n",
        ),
        ("proofs/safe.tla", "---- MODULE safe ----\n====\n"),
    ];
    DriftFixture::locked(LOCK_SPEC, &files)
}

#[test]
fn lock_records_signatures_verifiers_and_labels_but_no_code_bodies_or_files() {
    let mut fixture = lock_fixture();
    let raw = fs::read(fixture.repo.path(LOCK_REL_PATH)).unwrap();
    let lock: Value = serde_json::from_slice(&raw).unwrap();
    let entities = lock["entities"].as_object().unwrap();
    for key in ["component.core", "operation.core::run"] {
        let entry = entities[key].as_object().unwrap();
        assert_eq!(entry.keys().collect::<Vec<_>>(), ["signatures"], "{key}");
        let signatures = entry["signatures"].as_object().unwrap();
        assert_eq!(signatures.len(), 1, "{key}");
        let fields = signatures.values().next().unwrap().as_object().unwrap();
        assert_eq!(
            fields.keys().collect::<Vec<_>>(),
            ["file", "signature_hash"]
        );
    }
    let invariant = entities["invariant.safe"].as_object().unwrap();
    let mut invariant_keys: Vec<_> = invariant.keys().collect();
    invariant_keys.sort();
    assert_eq!(
        invariant_keys,
        ["labels", "verifier_files", "verifier_symbols"]
    );
    let verifier = invariant["verifier_symbols"].as_object().unwrap().values();
    assert!(verifier.into_iter().next().unwrap()["body_hash"].is_string());

    // What `ael lock` computes, lock verification accepts; a `code` file or an anchored body edit
    // changes nothing the lock records.
    fixture.write("src/data.txt", "mode = relaxed\n");
    fixture.write("src/lib.rs", &LOCK_LIB.replace("x * 2", "x * 3"));
    let clean = fixture.check(&strict_opts());
    assert!(clean.diagnostics().is_empty(), "{clean:?}");
    assert!(fixture.engine.lock_is_current().unwrap());
}

#[test]
fn lock_entries_the_spec_no_longer_binds_need_lock_until_relocked() {
    let mut fixture = lock_fixture();
    let bind = "impl.Bind(ref.component(\"core\").operation(\"run\"))";
    let bind = format!("{bind} {{ code = [impl.symbol(\"run\", file = \"src/lib.rs\")] }}\n");
    let proof = "impl.file(\"proofs/safe.tla\"), ";
    fixture.spec(&LOCK_SPEC.replace(&bind, "").replace(proof, ""));

    // The spec edit and the relock are `.ael/` changes, accepted as an architect would.
    let report = fixture.check(&accepted_opts());
    assert!(report.passed(), "{report:?}");
    let leftovers = hits(report.diagnostics(), Rule::DriftNeedsLock);
    assert_eq!(leftovers.len(), 2, "{report:?}");
    assert!(leftovers.iter().all(|d| d.severity == Severity::Warning));
    let operation = |d: &&AgentDiagnostic| {
        d.entity
            .as_ref()
            .is_some_and(|e| e.kind == EntityKind::Operation)
    };
    assert!(leftovers.iter().any(operation), "{leftovers:?}");
    assert!(
        leftovers
            .iter()
            .any(|d| d.message.contains("verifier file"))
    );
    assert!(!fixture.check(&accepted_strict_opts()).passed());

    fixture.lock();
    let relocked = fixture.check(&accepted_strict_opts());
    assert!(relocked.diagnostics().is_empty(), "{relocked:?}");
}

#[test]
fn diff_lists_a_relocked_signature_as_review_required_and_an_unlocked_one_as_a_blocker() {
    let mut fixture = lock_fixture();
    let base = GitRev::head();
    let edited = LOCK_LIB.replace("run(x: i32) -> i32", "run(x: i64) -> i64");
    fixture.write("src/lib.rs", &edited);

    // Not re-locked: a blocking `drift/signature-changed` error, and no review item.
    let unlocked = fixture.diff(&base);
    assert!(unlocked.has_breaking_changes());
    assert!(unlocked.locked_changes.is_empty());
    let signature = only_owned(&unlocked.drift_findings, Rule::DriftSignatureChanged);
    assert_eq!(signature.severity, Severity::Error);

    // Re-locked: review required, not breaking, and typed as a signature on the live file.
    fixture.lock();
    let relocked = fixture.diff(&base);
    assert!(hits_owned(&relocked.drift_findings, Rule::DriftSignatureChanged).is_empty());
    assert!(
        !relocked.has_breaking_changes(),
        "{:?}",
        relocked.diff.breaking_changes
    );
    assert!(relocked.has_review_required());
    assert_eq!(relocked.locked_changes.len(), 2);
    for change in &relocked.locked_changes {
        assert_eq!(change.kind, LockedChangeKind::Signature);
        assert_eq!(change.status, LockedChangeStatus::Relocked);
        assert!(change.target.ends_with("run"), "{}", change.target);
        assert_eq!(change.file.as_deref(), Some("src/lib.rs"));
    }
}
#[test]
fn ambiguous_anchor_suggests_only_its_own_declarations_never_a_near_name() {
    let repo = TestRepo::non_git();
    repo.write(
        "src/app.py",
        "def render():\n    pass\n\ndef render():\n    return 1\n\ndef render_x():\n    pass\n",
    );
    let graph = graph(
        vec![entity(
            json!({"kind": "component", "id": "core", "statement": "Core component."}),
        )],
        vec![
            bind_owns("core", &["src/**"]),
            bind_symbols(EntityKind::Component, "core", &["render"]),
        ],
    );
    let ignore = effective_ignore_filter(&[]);
    let index = SymbolIndex::build(repo.root(), ignore.patterns());
    let diags = BoundWorkspace::new(repo.root(), &graph, &index).verify_anchors();
    let diag = diags
        .iter()
        .find(|d| d.rule == Rule::BindBrokenAnchor)
        .expect("expected BindBrokenAnchor for an ambiguous symbol");
    assert!(diag.message.contains("ambiguous"), "got: {}", diag.message);
    assert!(!diag.message.contains("render_x"), "got: {}", diag.message);
}

#[test]
fn go_build_variants_resolve_to_one_declaration_but_separate_packages_stay_ambiguous() {
    let repo = TestRepo::non_git();
    repo.write(
        "binding/binding.go",
        "//go:build !nomsgpack\n\npackage binding\n\ntype Binding interface{}\n",
    )
    .write(
        "binding/binding_nomsgpack.go",
        "//go:build nomsgpack\n\npackage binding\n\ntype Binding interface{}\n",
    )
    .write("cmd/a/main.go", "package main\n\nfunc Run() {}\n")
    .write("cmd/b/main.go", "package main\n\nfunc Run() {}\n");
    let ignore = effective_ignore_filter(&[]);
    let index = SymbolIndex::build(repo.root(), ignore.patterns());
    let owned: BTreeSet<String> = BTreeSet::new();
    for anchor in ["Binding", "binding.Binding", "binding::Binding"] {
        let (resolution, _) = AnchorResolution::resolve_scoped(&index, &owned, anchor);
        let AnchorResolution::Unique(span) = resolution else {
            panic!("{anchor}: {resolution:?}")
        };
        assert_eq!(span.file.as_str(), "binding/binding.go", "{anchor}");
    }
    let (resolution, matches) = AnchorResolution::resolve_scoped(&index, &owned, "main.Run");
    assert_eq!(resolution, AnchorResolution::Ambiguous, "{matches:?}");
}

/// The forbidden-import precedent offered for `file` in a graph where `api` forbids `store`, and
/// `facade` and `other` are allowed.
fn facade_precedent(repo: &TestRepo, file: &str) -> Option<String> {
    let graph = graph(
        vec![
            entity(json!({
                "kind": "component", "id": "api", "statement": "API.",
                "forbids": [{"kind": "component", "id": "store"}]
            })),
            entity(json!({"kind": "component", "id": "store", "statement": "Store."})),
            entity(json!({"kind": "component", "id": "facade", "statement": "Facade."})),
            entity(json!({"kind": "component", "id": "other", "statement": "Other."})),
        ],
        vec![
            bind_owns("api", &["api/**"]),
            bind_owns("store", &["store/**"]),
            bind_owns("facade", &["facade/**"]),
            bind_owns("other", &["other/**"]),
        ],
    );
    let ignore = effective_ignore_filter(&[]);
    let index = SymbolIndex::build(repo.root(), ignore.patterns());
    let bound = BoundWorkspace::new(repo.root(), &graph, &index);
    let diagnostics = bound.verify_code(&DriftBase::new(&GitRev::head()), &ignore);
    let forbidden: Vec<_> = diagnostics
        .iter()
        .filter(|d| {
            d.rule == Rule::ArchForbiddenDep
                && d.loc
                    .as_ref()
                    .is_some_and(|loc| loc.file == std::path::Path::new(file))
        })
        .collect();
    assert_eq!(forbidden.len(), 1, "{diagnostics:?}");
    bound.forbidden_dep_precedent(forbidden[0])
}

#[test]
fn go_forbidden_import_precedent_is_a_package_declaring_every_name_the_import_reads() {
    let mut repo = TestRepo::new();
    repo.write("go.mod", "module example.com/app\n")
        .write(
            "store/store.go",
            "package store\n\ntype Client struct{}\n\nfunc Open() {}\n",
        )
        .write(
            "facade/facade.go",
            "package facade\n\nimport \"example.com/app/store\"\n\ntype Client = store.Client\n\nfunc Open() {}\n",
        )
        .write("other/other.go", "package other\n\ntype Client struct{}\n")
        .write(
            "api/bad.go",
            "package api\n\nimport \"example.com/app/store\"\n\nvar bad store.Client\n\nfunc Bad() { store.Open() }\n",
        )
        .write(
            "api/coincidence.go",
            "package api\n\nimport \"example.com/app/other\"\n\nvar same other.Client\n",
        )
        .write(
            "api/good.go",
            "package api\n\nimport \"example.com/app/facade\"\n\nvar good facade.Client\n",
        );
    repo.commit("baseline");
    // `other` also declares a `Client`, but not the `Open` the forbidden import reads too.
    assert_eq!(
        facade_precedent(&repo, "api/bad.go"),
        Some(
            "precedent: api/good.go:3 imports `Client` from `example.com/app/facade` \
             (component.facade)."
                .to_owned()
        )
    );
}

#[test]
fn python_forbidden_import_precedent_reads_the_same_name_through_an_allowed_module() {
    let mut repo = TestRepo::new();
    repo.write("store/__init__.py", "")
        .write("store/client.py", "class Client:\n    pass\n")
        .write(
            "facade/__init__.py",
            "from store.client import Client as _Client\n\nclass Client(_Client):\n    pass\n",
        )
        .write("api/__init__.py", "")
        .write("api/bad.py", "from store.client import Client\n")
        .write(
            "api/good.py",
            "import facade\n\ndef run():\n    return facade.Client()\n",
        );
    repo.commit("baseline");
    // A module that only re-exports the store's class would reach the store itself.
    assert_eq!(
        facade_precedent(&repo, "api/bad.py"),
        Some(
            "precedent: api/good.py:1 imports `Client` from `facade` (component.facade)."
                .to_owned()
        )
    );
}

#[test]
fn diff_flags_narrowed_owns_glob_as_breaking_and_allows_widening() {
    let mut repo = TestRepo::new();
    repo.with_kcl_mod("repo", &[])
        .spec(
            "system.k",
            r#"import ael
import ael.impl
import ael.ref

ael.Component("engine") { title = "Engine", statement = "Engine." }
impl.Bind(ref.component("engine")) { owns = [impl.glob("packages/engine/src/**")] }
"#,
        )
        .write("packages/engine/src/index.ts", "export const x = 1;\n")
        .write("packages/engine/src/sim.ts", "export const y = 2;\n");
    let base = GitRev::parse(repo.commit("base")).unwrap();

    // Narrowing `packages/engine/src/**` -> `packages/engine/src/index.ts` is breaking.
    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("engine") { title = "Engine", statement = "Engine." }
impl.Bind(ref.component("engine")) { owns = [impl.glob("packages/engine/src/index.ts")] }
"#,
    );
    let narrowed_rev = GitRev::parse(repo.commit("narrow owns")).unwrap();
    let mut engine = Engine::new(EngineConfig::new(repo.root())).unwrap();
    let narrowed = engine
        .diff(&base, &DiffTarget::Revision(narrowed_rev.clone()))
        .unwrap();
    assert!(narrowed.has_breaking_changes(), "{narrowed:?}");
    assert!(
        narrowed.diff.breaking_changes.iter().any(|bc| matches!(
            bc,
            BreakingChange::FieldChanged { key, field }
                if key.to_string() == "component.engine" && field == "impl.owns"
        )),
        "{:?}",
        narrowed.diff.breaking_changes
    );

    // Widening back `packages/engine/src/index.ts` -> `packages/engine/src/**` is not breaking.
    repo.spec(
        "system.k",
        r#"import ael
import ael.impl
import ael.ref

ael.Component("engine") { title = "Engine", statement = "Engine." }
impl.Bind(ref.component("engine")) { owns = [impl.glob("packages/engine/src/**")] }
"#,
    );
    let widened_rev = GitRev::parse(repo.commit("widen owns")).unwrap();
    let widened = engine
        .diff(&narrowed_rev, &DiffTarget::Revision(widened_rev))
        .unwrap();
    assert!(
        !widened.has_breaking_changes(),
        "{:?}",
        widened.diff.breaking_changes
    );
}

#[test]
fn git_drift_rechecks_zig_boundaries_when_build_zig_changes_module_target() {
    let mut fixture = DriftFixture::new(
        r#"
ael.Component("caller") {
    title = "Caller", statement = "Caller."
    forbids = [ref.component("secret")]
}
ael.Component("public_api") { title = "Public", statement = "Public." }
ael.Component("secret") { title = "Secret", statement = "Secret." }
impl.Bind(ref.component("caller")) { owns = [impl.glob("build.zig"), impl.glob("src/caller.zig")] }
impl.Bind(ref.component("public_api")) { owns = [impl.glob("src/public.zig")] }
impl.Bind(ref.component("secret")) { owns = [impl.glob("src/secret.zig")] }
"#,
        &[
            (
                "build.zig",
                "const std = @import(\"std\");\npub fn build(b: *std.Build) void {\n    _ = b.addModule(\"dep\", .{ .root_source_file = b.path(\"src/public.zig\") });\n}\n",
            ),
            ("src/public.zig", "pub fn val() u32 { return 1; }\n"),
            ("src/secret.zig", "pub fn val() u32 { return 2; }\n"),
            (
                "src/caller.zig",
                "const dep = @import(\"dep\");\npub fn run() u32 { return dep.val(); }\n",
            ),
        ],
    );
    let base = GitRev::parse(fixture.repo.commit("base")).unwrap();

    // Repointing `dep` in `build.zig` to `src/secret.zig` introduces a forbidden dependency
    // in `src/caller.zig` without touching `src/caller.zig`.
    fixture.write(
        "build.zig",
        "const std = @import(\"std\");\npub fn build(b: *std.Build) void {\n    _ = b.addModule(\"dep\", .{ .root_source_file = b.path(\"src/secret.zig\") });\n}\n",
    );
    let check = fixture.check(&CheckOptions {
        base: Some(base.clone()),
        ..accepted_opts()
    });
    assert!(
        check
            .diagnostics()
            .iter()
            .any(|d| d.rule == Rule::ArchForbiddenDep
                && d.loc
                    .as_ref()
                    .is_some_and(|l| l.file.to_string_lossy() == "src/caller.zig")
                && d.message.contains("component.secret")),
        "{:?}",
        check.diagnostics()
    );
    let diff = fixture.diff(&base);
    assert!(
        diff.drift_findings.iter().any(|d| {
            d.rule == Rule::ArchForbiddenDep
                && d.loc
                    .as_ref()
                    .is_some_and(|l| l.file.to_string_lossy() == "src/caller.zig")
                && d.message.contains("component.secret")
        }),
        "{:?}",
        diff.drift_findings
    );
}
