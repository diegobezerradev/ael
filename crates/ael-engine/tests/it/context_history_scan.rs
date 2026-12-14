use std::collections::BTreeSet;
use std::fmt::Write as _;

use ael_ast::SymbolIndex;
use ael_engine::context::ContextBuilder;
use ael_engine::{
    BoundWorkspace, ContextEnvelope, ContextOptions, ContextScope, RepoScan, SnippetOptions,
    UnresolvedAnchor, effective_ignore_filter, init_workspace_with_auto_ignores,
};
use ael_model::{
    CodeRef, Effect, EntityKey, EntityKind, FileRef, GlobRef, Graph, ImplBinding, Privilege,
    SecurityBinding, VerifierRef,
};
use ael_testkit::TestRepo;
use serde_json::json;

use crate::{bind_owns, empty_bind, entity, graph as build_graph, impl_bind};

/// Shorthand [`EntityKey`] construction inside assertions.
fn key(kind: EntityKind, id: &str) -> EntityKey {
    EntityKey::new(kind, id)
}

/// Entity keys present in a built envelope, for set-membership assertions.
fn present(env: &ContextEnvelope) -> BTreeSet<EntityKey> {
    env.entities.iter().map(|e| e.key.clone()).collect()
}

fn build_context(
    bound: &BoundWorkspace<'_>,
    queries: &[String],
    options: &ContextOptions,
) -> ContextEnvelope {
    ContextBuilder::new(bound, *options).build(queries)
}

/// Build the envelope for one query with default options.
fn ctx(bound: &BoundWorkspace<'_>, query: &str) -> ContextEnvelope {
    ctx_with(bound, query, ContextOptions::default())
}

/// Build the envelope for one query with explicit snippet and scope options.
fn ctx_with(bound: &BoundWorkspace<'_>, query: &str, options: ContextOptions) -> ContextEnvelope {
    build_context(bound, &[query.to_owned()], &options)
}

/// `security.Bind` overlay granting `privilege` to `target`.
fn security_bind(target: EntityKey, privilege: Privilege) -> SecurityBinding {
    SecurityBinding {
        target,
        privilege: Some(privilege),
        integrity: None,
        confidentiality: None,
        sanitizes: Vec::new(),
        loc: None,
    }
}

#[test]
fn context_builds_transitive_footprints_snippets() {
    let repo = TestRepo::non_git();
    let mut long_fn = String::from("pub fn entry_fn() {\n");
    for i in 0..35 {
        let _ = writeln!(long_fn, "    let step_{i} = {i};");
    }
    long_fn.push_str("}\npub fn leaf_fn() {}\n");
    repo.write("src/lib.rs", &long_fn);

    let index = SymbolIndex::build(repo.root(), &[]);
    let graph = Graph::build_with_overlays(
        vec![
            entity(json!({"kind": "component", "id": "core", "statement": "Core component."})),
            entity(json!({
                "kind": "state",
                "id": "core::ledger",
                "component": {"kind": "component", "id": "core"},
                "form": "log",
                "statement": "Append-only ledger."
            })),
            entity(json!({
                "kind": "config",
                "id": "core::sync_mode",
                "component": {"kind": "component", "id": "core"},
                "set_at": "boot",
                "values": ["strict", "relaxed"],
                "default": "strict",
                "statement": "Synchronization mode."
            })),
            entity(json!({
                "kind": "operation",
                "id": "core::leaf",
                "component": {"kind": "component", "id": "core"},
                "statement": "Leaf operation.",
                "writes": [{"kind": "state", "id": "core::ledger"}],
                "effects": ["blocking"],
                "when": [{"config": {"kind": "config", "id": "core::sync_mode"}, "any_of": ["strict"]}]
            })),
            entity(json!({
                "kind": "operation",
                "id": "core::entry",
                "component": {"kind": "component", "id": "core"},
                "statement": "Entry operation.",
                "calls": [{"kind": "operation", "id": "core::leaf"}],
                "effects": ["allocates"]
            })),
            entity(json!({
                "kind": "invariant",
                "id": "durability",
                "category": "safety",
                "statement": "Ledger writes must flush before ack.",
                "scope": [{"kind": "operation", "id": "core::leaf"}, {"kind": "state", "id": "core::ledger"}]
            })),
        ],
        vec![
            impl_bind(EntityKind::Component, "core", &["src/lib.rs"], &[]),
            impl_bind(
                EntityKind::Operation,
                "core::leaf",
                &[],
                &["src/lib.rs#leaf_fn"],
            ),
            impl_bind(
                EntityKind::Operation,
                "core::entry",
                &[],
                &["src/lib.rs#entry_fn", "entry_fn"],
            ),
        ],
        Vec::new(),
        BTreeSet::new(),
        Vec::new(),
    );

    // Full envelope with snippets.
    let opts = ContextOptions {
        snippets: Some(SnippetOptions {
            max_lines: 6,
            max_total_bytes: 1024,
        }),
        scope: ContextScope::Full,
    };
    let bound = BoundWorkspace::new(repo.root(), &graph, &index);
    let env = build_context(&bound, &["operation.core::entry".into()], &opts);
    assert_eq!(env.snippets.len(), 1); // scoped to direct anchors of `operation.core::entry` (entry_fn deduplicated across 2 anchors)
    let entry_fp = env
        .operation_footprints
        .iter()
        .find(|fp| fp.operation == EntityKey::new(EntityKind::Operation, "core::entry"))
        .expect("entry footprint");
    assert!(
        entry_fp
            .transitive_writes
            .contains(&EntityKey::new(EntityKind::State, "core::ledger"))
    );
    assert!(entry_fp.transitive_effects.contains(&Effect::Blocking));
    assert!(entry_fp.transitive_effects.contains(&Effect::Allocates));
    assert_eq!(entry_fp.config_gates.len(), 1);

    // A callee's invariant is transitive for the caller.
    let essential = ctx_with(
        &bound,
        "operation.core::entry",
        ContextOptions {
            scope: ContextScope::Essential,
            snippets: None,
        },
    );
    assert!(!present(&essential).contains(&key(EntityKind::Invariant, "durability")));

    // Unresolved anchor reporting.
    let broken_graph = Graph::build_with_overlays(
        vec![entity(json!({
            "kind": "operation",
            "id": "none::missing_op",
            "component": {"kind": "component", "id": "none"},
            "statement": "Missing operation."
        }))],
        vec![impl_bind(
            EntityKind::Operation,
            "none::missing_op",
            &[],
            &["no_such_symbol"],
        )],
        Vec::new(),
        BTreeSet::new(),
        Vec::new(),
    );
    let empty_idx = SymbolIndex::default();
    let env_missing = build_context(
        &BoundWorkspace::new(repo.root(), &broken_graph, &empty_idx),
        &["operation.none::missing_op".into()],
        &ContextOptions::default(),
    );
    assert_eq!(
        env_missing.unresolved_anchors,
        vec![UnresolvedAnchor {
            entity: EntityKey::new(EntityKind::Operation, "none::missing_op"),
            anchor: "no_such_symbol".to_string()
        }]
    );
}

#[test]
fn scan_escapes_globs_and_emits_file_anchors() {
    let make_cmp = |id: &str, owns: &[String]| {
        (
            entity(json!({
                "kind": "component",
                "id": id,
                "statement": format!("Component {id}.")
            })),
            ImplBinding {
                owns: owns.iter().map(GlobRef::new).collect(),
                ..empty_bind(EntityKind::Component, id)
            },
        )
    };

    // 1. Escaped `[id]` directory and literal file globs verified through real SymbolBindings.
    let glob_repo = TestRepo::non_git();
    glob_repo
        .write("src/routes/[id]/page.ts", "export function renderId() {}\n")
        .write("src/routes/i/page.ts", "export function renderI() {}\n")
        .write("src/routes/[id].ts", "export function flatId() {}\n")
        .write("src/routes/i.ts", "export function flatI() {}\n");

    let glob_index = SymbolIndex::build(glob_repo.root(), &[]);
    let glob_scan = RepoScan::from_index(&glob_index);
    assert!(
        glob_scan
            .groups
            .items
            .iter()
            .any(|g| g.group == "src/routes/[id]"),
        "{:?}",
        glob_scan.groups.items
    );

    let (c1, b1) = make_cmp("route_id_dir", &["src/routes/[[]id[]]/**".to_string()]);
    let (c2, b2) = make_cmp("route_id_file", &["src/routes/[[]id[]].ts".to_string()]);
    let graph = Graph::build_with_overlays(
        vec![c1, c2],
        vec![b1, b2],
        Vec::new(),
        BTreeSet::new(),
        Vec::new(),
    );
    let bindings = BoundWorkspace::in_memory(&graph, &glob_index);
    let owners_of = |path: &str| -> Vec<String> {
        bindings
            .entities_for_path(path)
            .into_iter()
            .map(|e| e.key.id.as_str().to_string())
            .collect()
    };
    assert_eq!(owners_of("src/routes/[id]/page.ts"), vec!["route_id_dir"]);
    assert!(owners_of("src/routes/i/page.ts").is_empty());
    assert_eq!(owners_of("src/routes/[id].ts"), vec!["route_id_file"]);
    assert!(owners_of("src/routes/i.ts").is_empty());
}
#[test]
fn context_projection_preserves_roots_and_invariants() {
    let repo = TestRepo::non_git();
    let mut entities = vec![
        entity(json!({"kind": "component", "id": "root", "statement": "Primary root component"})),
        entity(json!({
            "kind": "invariant",
            "id": "core_safety",
            "statement": "Root invariant applies to every state",
            "scope": [{ "kind": "component", "id": "root" }]
        })),
        entity(json!({
            "kind": "constraint",
            "id": "storage",
            "category": "compatibility",
            "statement": "Support local storage.",
            "scope": [{ "kind": "component", "id": "root" }]
        })),
    ];
    for i in 0..2 {
        entities.push(entity(json!({
            "kind": "state",
            "id": format!("root::state_{i:02}"),
            "component": { "kind": "component", "id": "root" },
            "form": "store",
            "statement": format!("Detailed architectural state store #{i}.")
        })));
    }
    let graph = Graph::build_with_overlays(
        entities,
        vec![impl_bind(EntityKind::Component, "root", &["src/**"], &[])],
        Vec::new(),
        BTreeSet::new(),
        Vec::new(),
    );
    let index = SymbolIndex::default();

    let bound = BoundWorkspace::new(repo.root(), &graph, &index);
    let roots = ["component.root".into(), "state.root::state_01".into()];
    for scope in [ContextScope::Full, ContextScope::Essential] {
        let env = build_context(
            &bound,
            &roots,
            &ContextOptions {
                scope,
                snippets: None,
            },
        );
        let keys = present(&env);
        assert!(keys.contains(&key(EntityKind::Component, "root")));
        assert!(keys.contains(&key(EntityKind::State, "root::state_01")));
        assert!(keys.contains(&key(EntityKind::Invariant, "core_safety")));
        assert!(keys.contains(&key(EntityKind::Constraint, "storage")));
        assert_eq!(
            keys.contains(&key(EntityKind::State, "root::state_00")),
            scope == ContextScope::Full
        );
        assert!(env.entities[..2].iter().all(|e| env.roots.contains(&e.key)));
    }
}

#[test]
fn hub_context_skips_uses_peer_internals_and_protects_root_owned_states() {
    let repo = TestRepo::non_git();
    let mut entities = vec![
        entity(json!({
            "kind": "component",
            "id": "dispatch",
            "statement": "Central command dispatcher",
            "uses": [
                { "kind": "component", "id": "peer_a" },
                { "kind": "component", "id": "peer_b" }
            ]
        })),
        entity(json!({
            "kind": "state",
            "id": "dispatch::dispatch_state",
            "component": { "kind": "component", "id": "dispatch" },
            "form": "store",
            "statement": "Dispatch command table owned by root."
        })),
        entity(json!({
            "kind": "decision",
            "id": "dispatch_dec",
            "governs": [{ "kind": "component", "id": "dispatch" }],
            "statement": "Single-threaded dispatch loop",
            "rationale": "Avoids lock contention on the command hot path."
        })),
        entity(
            json!({"kind": "component", "id": "peer_a", "statement": "Networking peer component"}),
        ),
        entity(json!({
            "kind": "decision",
            "id": "peer_a_internal_dec",
            "governs": [{ "kind": "component", "id": "peer_a" }],
            "statement": "Dedicated IO threads for socket reads",
            "rationale": "Peer-internal design decision."
        })),
        entity(json!({
            "kind": "invariant",
            "id": "peer_a_inv",
            "statement": "Peer cross-cutting invariant must remain visible.",
            "scope": [{ "kind": "component", "id": "peer_a" }]
        })),
        entity(json!({
            "kind": "component",
            "id": "peer_b",
            "statement": "Persistence peer."
        })),
    ];
    for i in 0..8 {
        entities.push(entity(json!({
            "kind": "component",
            "id": format!("extra_peer_{i}"),
            "statement": format!("Extra peer #{i}."),
            "uses": [{ "kind": "component", "id": "dispatch" }]
        })));
    }
    let graph = Graph::build(entities, Vec::new());
    let index = SymbolIndex::default();

    let bound = BoundWorkspace::new(repo.root(), &graph, &index);
    // Full scope: peer_a's internal decision and private invariant are NOT pulled.
    let full = build_context(
        &bound,
        &["component.dispatch".to_string()],
        &ContextOptions {
            snippets: None,
            scope: ContextScope::Full,
        },
    );
    assert!(
        full.entities
            .iter()
            .any(|e| e.key == EntityKey::new(EntityKind::Decision, "dispatch_dec"))
    );
    assert!(
        !full
            .entities
            .iter()
            .any(|e| e.key == EntityKey::new(EntityKind::Invariant, "peer_a_inv")),
        "uses-only peer's private invariant must not flood hub context"
    );
    assert!(
        !full
            .entities
            .iter()
            .any(|e| e.key == EntityKey::new(EntityKind::Decision, "peer_a_internal_dec")),
        "uses-only peer's internal decision must not flood hub context"
    );

    let essential = ctx_with(
        &bound,
        "component.dispatch",
        ContextOptions {
            scope: ContextScope::Essential,
            snippets: None,
        },
    );
    let keys = present(&essential);
    assert!(keys.contains(&key(EntityKind::Decision, "dispatch_dec")));
    assert!(!keys.contains(&key(EntityKind::State, "dispatch::dispatch_state")));
    assert!(!keys.contains(&key(EntityKind::Component, "peer_a")));
}

#[test]
fn context_projects_bounds_without_dangling_bindings() {
    let repo = TestRepo::non_git();
    let mut entities = vec![
        entity(json!({"kind": "component", "id": "root", "statement": "Root component."})),
        entity(
            json!({"kind": "measure", "id": "latency_p99", "unit": "ms", "statement": "Tail read latency."}),
        ),
        entity(json!({
            "kind": "requirement",
            "id": "fast_reads",
            "statement": "Reads complete within 50ms at p99.",
            "bounds": [{"measure": {"kind": "measure", "id": "latency_p99"}, "op": "<=", "limit": 50.0}]
        })),
        entity(json!({
            "kind": "component",
            "id": "api",
            "statement": "RPC gateway.",
            "implements": [{"kind": "interface", "id": "wire_proto"}]
        })),
        entity(json!({
            "kind": "interface",
            "id": "wire_proto",
            "mechanism": "wire",
            "statement": "Client-server binary RPC protocol."
        })),
    ];
    let mut impl_bindings = vec![
        impl_bind(EntityKind::Component, "root", &["src/root.rs"], &[]),
        ImplBinding {
            code: vec![CodeRef::File(FileRef::new("proto/rpc.proto"))],
            ..empty_bind(EntityKind::Interface, "wire_proto")
        },
    ];
    let mut security_bindings = vec![security_bind(
        key(EntityKind::Component, "root"),
        Privilege::Privileged,
    )];
    let measured = |metric: &str, bench: String| ImplBinding {
        verified_by: vec![VerifierRef::File(FileRef::new(bench))],
        ..empty_bind(EntityKind::Measure, metric)
    };

    for i in 0..12 {
        let metric = format!("metric_{i:02}");
        let peer = format!("peer_{i:02}");
        entities.extend([
            entity(json!({
                "kind": "measure",
                "id": metric,
                "unit": "ms",
                "scope": [{"kind": "component", "id": "root"}],
                "statement": format!("Performance measure #{i}.")
            })),
            entity(json!({
                "kind": "requirement",
                "id": format!("req_{i:02}"),
                "statement": format!("SLO requirement #{i}."),
                "bounds": [{
                    "measure": {"kind": "measure", "id": metric},
                    "op": "<=",
                    "limit": 100.0
                }]
            })),
            entity(json!({
                "kind": "component",
                "id": peer,
                "statement": format!("Peer component #{i}."),
                "uses": [{"kind": "component", "id": "root"}]
            })),
        ]);
        impl_bindings.push(measured(&metric, format!("benches/m_{i:02}.rs")));
        impl_bindings.push(bind_owns(&peer, &[&format!("src/{peer}.rs")]));
        security_bindings.push(security_bind(
            key(EntityKind::Component, &peer),
            Privilege::Untrusted,
        ));
    }

    let graph = Graph::build_with_overlays(
        entities,
        impl_bindings,
        security_bindings,
        BTreeSet::new(),
        Vec::new(),
    );
    let index = SymbolIndex::default();
    let bound = BoundWorkspace::new(repo.root(), &graph, &index);

    // A targeted Requirement keeps its bounds; a targeted Interface keeps its file anchor.
    let req = ctx(&bound, "requirement.fast_reads");
    let bounds = &req.entity_bounds[&key(EntityKind::Requirement, "fast_reads")];
    assert_eq!(bounds.len(), 1);
    assert_eq!(
        bounds[0].bound.measure,
        key(EntityKind::Measure, "latency_p99")
    );
    let iface = ctx(&bound, "interface.wire_proto");
    let iface_key = key(EntityKind::Interface, "wire_proto");
    assert!(present(&iface).contains(&iface_key));
    assert!(present(&iface).contains(&key(EntityKind::Component, "api")));
    assert_eq!(
        iface.impl_bindings[&iface_key].code,
        [CodeRef::File(FileRef::new("proto/rpc.proto"))]
    );

    let env = ctx_with(
        &bound,
        "component.root",
        ContextOptions {
            snippets: None,
            scope: ContextScope::Essential,
        },
    );
    let kept = present(&env);
    assert_eq!(kept, BTreeSet::from([key(EntityKind::Component, "root")]));
    let mut dangling: Vec<&EntityKey> = Vec::new();
    dangling.extend(env.impl_bindings.keys().filter(|k| !kept.contains(*k)));
    dangling.extend(env.security_bindings.keys().filter(|k| !kept.contains(*k)));
    dangling.extend(env.measure_bounds.keys().filter(|k| !kept.contains(*k)));
    assert!(
        dangling.is_empty(),
        "dangling entries for excluded entities: {dangling:?}"
    );
}

#[test]
fn snippet_byte_truncation_matches_end_line_and_respects_tiny_budget() {
    let repo = TestRepo::non_git();
    repo.write(
        "src/lib.rs",
        "pub fn demo() {\n    let alpha = 1;\n    let beta = 2;\n    let gamma = 3;\n    let delta = 4;\n}\n",
    );
    let index = SymbolIndex::build(repo.root(), &[]);
    let graph = build_graph(
        vec![
            entity(json!({"kind": "component", "id": "core", "statement": "Core component."})),
            entity(json!({
                "kind": "operation",
                "id": "core::demo",
                "component": {"kind": "component", "id": "core"},
                "statement": "Demo op."
            })),
        ],
        vec![
            impl_bind(EntityKind::Component, "core", &["src/lib.rs"], &[]),
            impl_bind(
                EntityKind::Operation,
                "core::demo",
                &[],
                &["src/lib.rs#demo"],
            ),
        ],
    );
    let bound = BoundWorkspace::new(repo.root(), &graph, &index);

    // Byte truncation keeps `end_line` on the last line actually present in `body`, including
    // when the budget is smaller than the truncation marker itself.
    for max_total_bytes in [55_usize, 10] {
        let env = ctx_with(
            &bound,
            "operation.core::demo",
            ContextOptions {
                snippets: Some(SnippetOptions {
                    max_lines: 40,
                    max_total_bytes,
                }),
                scope: ContextScope::Full,
            },
        );
        assert_eq!(env.snippets.len(), 1, "{max_total_bytes}");
        let snip = &env.snippets[0];
        assert!(snip.truncated, "{max_total_bytes}");
        assert!(snip.body.len() <= max_total_bytes, "{snip:?}");
        let body_lines = snip
            .body
            .lines()
            .filter(|l| !l.starts_with("// ... truncated"));
        assert_eq!(
            snip.end_line,
            snip.start_line + body_lines.count() - 1,
            "{snip:?}"
        );
    }

    // A file can grow after indexing. Skip its snippet without losing its anchor.
    repo.write("src/lib.rs", &"x".repeat(2 * 1024 * 1024 + 1));
    let env = ctx_with(
        &bound,
        "operation.core::demo",
        ContextOptions {
            snippets: Some(SnippetOptions::default()),
            ..ContextOptions::default()
        },
    );
    assert!(!env.resolved_anchors.is_empty());
    assert!(env.snippets.is_empty());
}

#[test]
fn init_seeds_fixture_generated_and_extra_ignores_but_keeps_barrels_owned() {
    let repo = TestRepo::non_git();
    for (path, body) in [
        ("src/app.ts", "export function run() { return 1; }\n"),
        ("src/adapter/bun/index.ts", "export { run } from './run';\n"),
        ("src/adapter/types.ts", "export type R = string;\n"),
        (
            "src/adapter/ambient.d.ts",
            "declare const ambient: string;\n",
        ),
        ("src/adapter/fixtures/data.ts", "export const data = 1;\n"),
        ("fixtures/sample.ts", "export const x = 1;\n"),
        ("src/types.d.ts", "export type T = string;\n"),
        ("vite.config.ts", "export default {};\n"),
    ] {
        repo.write(path, body);
    }

    let report = init_workspace_with_auto_ignores(
        repo.root(),
        Some("demo"),
        &[],
        &["scratch/**".to_owned()],
    )
    .unwrap();
    assert!(!report.created_files.iter().any(|p| p.ends_with("system.k")));

    let ignores = ael_kcl::load_ignore_patterns(&repo.path(".ael")).unwrap();
    let filter = effective_ignore_filter(&ignores);
    for kept in [
        "src/app.ts",
        "src/adapter/bun/index.ts",
        "src/adapter/types.ts",
    ] {
        assert!(!filter.is_ignored(kept), "{kept} in {ignores:?}");
    }
    for ignored in [
        "src/adapter/ambient.d.ts",
        "src/adapter/fixtures/data.ts",
        "src/types.d.ts",
        "fixtures/sample.ts",
        "vite.config.ts",
    ] {
        assert!(filter.is_ignored(ignored), "{ignored} in {ignores:?}");
    }

    // A second init refuses cleanly instead of overwriting the manifest.
    assert!(init_workspace_with_auto_ignores(repo.root(), Some("demo"), &[], &[]).is_err());
}

#[test]
fn scan_makes_each_nested_go_module_and_named_python_project_a_build_unit() {
    let repo = TestRepo::new();
    repo.write("go.mod", "module example.com/root\n\ngo 1.22\n")
        .write("cmd/main.go", "package main\n\nfunc main() {}\n")
        .write(
            "server/go.mod",
            "module example.com/root/server\n\ngo 1.22\n",
        )
        .write("server/api/api.go", "package api\n\nfunc Serve() {}\n")
        .write("server/store/store.go", "package store\n\nfunc Open() {}\n")
        .write("examples/demo/go.mod", "module example.com/demo\n")
        .write("examples/demo/main.go", "package main\n\nfunc main() {}\n")
        .write(
            "libs/core/pyproject.toml",
            "[project]\nname = \"acme-core\"\n",
        )
        .write(
            "libs/core/acme_core/models.py",
            "def load():\n    return 1\n",
        )
        .write(
            "libs/tools/pyproject.toml",
            "[tool.ruff]\nline-length = 100\n",
        )
        .write("libs/tools/run.py", "def run():\n    return 2\n");

    let mut engine = ael_engine::Engine::new(ael_engine::EngineConfig::new(repo.root())).unwrap();
    let scan = engine
        .scan_report(&ael_engine::ScanOptions::default())
        .unwrap();
    let units: Vec<(ael_engine::BuildUnitKind, &str, &str)> = scan
        .build_units
        .items
        .iter()
        .map(|unit| (unit.kind, unit.root.as_str(), unit.name.as_str()))
        .collect();
    assert_eq!(
        units,
        [
            (ael_engine::BuildUnitKind::Go, ".", "example.com/root"),
            (ael_engine::BuildUnitKind::Python, "libs/core", "acme-core"),
            (
                ael_engine::BuildUnitKind::Go,
                "server",
                "example.com/root/server"
            ),
        ],
        "a module under an ignored directory and a project without a name are not units"
    );
    assert_eq!(scan.group_by, "unit");
    let groups: Vec<(&str, usize)> = scan
        .groups
        .items
        .iter()
        .map(|row| (row.group.as_str(), row.files))
        .collect();
    assert_eq!(
        groups.iter().find(|(group, _)| *group == "server"),
        Some(&("server", 2)),
        "{groups:?}"
    );
    assert!(
        groups
            .iter()
            .all(|(group, _)| !group.starts_with("server/")),
        "{groups:?}"
    );

    let jsonl = engine
        .scan_jsonl(&ael_engine::ScanOptions::default())
        .unwrap();
    let unit_of = |path: &str| {
        jsonl
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|row| row["record_type"] == "file" && row["file"] == path)
            .map(|row| row["unit"].clone())
    };
    assert_eq!(
        unit_of("server/store/store.go"),
        Some(json!("example.com/root/server"))
    );
    assert_eq!(
        unit_of("libs/core/acme_core/models.py"),
        Some(json!("acme-core"))
    );
    assert_eq!(unit_of("cmd/main.go"), Some(json!("example.com/root")));
}

#[test]
fn scan_counts_go_and_python_importers_per_package_level_name() {
    let repo = TestRepo::new();
    repo.write("go.mod", "module example.com/app\n")
        .write(
            "store/store.go",
            "package store\n\nfunc Get() {}\n\ntype Client struct{}\n\nfunc (c *Client) Get() {}\n\ntype Unused struct{}\n",
        )
        .write(
            "api/api.go",
            "package api\n\nimport \"example.com/app/store\"\n\nfunc Serve() { store.Get() }\n",
        )
        .write(
            "web/web.go",
            "package web\n\nimport \"example.com/app/store\"\n\nfunc Handle(c *store.Client) { store.Get() }\n",
        )
        .write(
            "py/conf.py",
            "class Config:\n    def load(self):\n        pass\n\ndef load():\n    pass\n",
        )
        .write("py/app.py", "from py.conf import Config\n\ndef run():\n    Config.load()\n");

    let mut engine = ael_engine::Engine::new(ael_engine::EngineConfig::new(repo.root())).unwrap();
    let scan = engine
        .scan_report(&ael_engine::ScanOptions {
            symbols: true,
            limit: 100,
            ..Default::default()
        })
        .unwrap();
    let rows: BTreeSet<(&str, usize, &str)> = scan
        .symbols
        .as_ref()
        .unwrap()
        .items
        .iter()
        .filter(|row| matches!(row.file.as_str(), "store/store.go" | "py/conf.py"))
        .map(|row| {
            (
                row.symbol.as_str(),
                row.importer_count,
                row.precision.as_str(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        BTreeSet::from([
            ("Get", 2, "symbol-level"),
            ("Client", 1, "symbol-level"),
            ("Client::Get", 0, "symbol-level"),
            ("Unused", 0, "symbol-level"),
            ("Config", 1, "symbol-level"),
            ("Config::load", 0, "symbol-level"),
            ("load", 0, "symbol-level"),
        ])
    );
}

#[test]
fn scan_leaves_generated_go_symbols_out_of_counts_and_lists_but_indexes_them() {
    let repo = TestRepo::new();
    repo.write("go.mod", "module example.com/app\n")
        .write(
            "api/rpc.pb.go",
            "// Copyright the authors.\n\n// Code generated by protoc-gen-go. DO NOT EDIT.\n// source: rpc.proto\n\npackage api\n\ntype KVServer interface{}\n\nfunc NewKV() {}\n",
        )
        .write(
            "api/serve.go",
            "package api\n\n// Code generated by nothing. DO NOT EDIT.\nfunc Serve() {}\n",
        );

    let mut engine = ael_engine::Engine::new(ael_engine::EngineConfig::new(repo.root())).unwrap();
    let scan = engine
        .scan_report(&ael_engine::ScanOptions {
            symbols: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!((scan.public_type_count, scan.public_fn_count), (0, 1));
    let symbols: Vec<&str> = scan
        .symbols
        .as_ref()
        .unwrap()
        .items
        .iter()
        .map(|row| row.symbol.as_str())
        .collect();
    assert_eq!(
        symbols,
        ["Serve"],
        "a header after the package clause does not mark a file generated"
    );
    let summary = scan.ignore_summary.as_deref().unwrap_or_default();
    assert!(summary.contains("1 generated file"), "{summary}");
    assert_eq!(scan.file_count, 2, "generated files stay in scope");

    let jsonl = engine
        .scan_jsonl(&ael_engine::ScanOptions::default())
        .unwrap();
    assert!(!jsonl.contains("\"symbol\":\"KVServer\""), "{jsonl}");

    let index = SymbolIndex::build(repo.root(), &[]);
    assert!(index.is_generated("api/rpc.pb.go"));
    assert!(
        index
            .file("api/rpc.pb.go")
            .iter()
            .any(|span| span.qualified == "KVServer" && span.is_public_declaration()),
        "generated declarations stay indexed for anchors"
    );
}

#[test]
fn scan_discovers_zig_units_symbol_level_importers_and_test_links() {
    let repo = TestRepo::new();
    repo.write(
        "build.zig.zon",
        ".{\n    .name = .zig_workspace,\n    .version = \"0.1.0\",\n}\n",
    )
    .write(
        "build.zig",
        r#"
const std = @import("std");
pub fn build(b: *std.Build) void {
    _ = b.addModule("store", .{ .root_source_file = b.path("src/store.zig") });
}
"#,
    )
    .write(
        "src/store.zig",
        "pub fn get() u32 { return 1; }\npub fn unused() u32 { return 2; }\n",
    )
    .write(
        "src/app.zig",
        "const store = @import(\"store\");\npub fn run() u32 { return store.get(); }\n",
    )
    .write(
        "tests/store_test.zig",
        "test \"reads store\" {\n    const store = @import(\"store\");\n    _ = store.get();\n}\n",
    );

    let mut engine = ael_engine::Engine::new(ael_engine::EngineConfig::new(repo.root())).unwrap();
    let scan = engine
        .scan_report(&ael_engine::ScanOptions {
            symbols: true,
            tests: true,
            ..Default::default()
        })
        .unwrap();

    let units: Vec<(ael_engine::BuildUnitKind, &str, &str)> = scan
        .build_units
        .items
        .iter()
        .map(|u| (u.kind, u.root.as_str(), u.name.as_str()))
        .collect();
    assert_eq!(
        units,
        [(ael_engine::BuildUnitKind::Zig, ".", "zig_workspace")]
    );

    let symbols: BTreeSet<(&str, usize, &str)> = scan
        .symbols
        .as_ref()
        .unwrap()
        .items
        .iter()
        .filter(|row| row.file == "src/store.zig")
        .map(|row| {
            (
                row.symbol.as_str(),
                row.importer_count,
                row.precision.as_str(),
            )
        })
        .collect();
    assert_eq!(
        symbols,
        BTreeSet::from([("get", 1, "symbol-level"), ("unused", 0, "symbol-level"),])
    );

    let tests_section = scan.tests.as_ref().unwrap();
    assert!(
        tests_section.items.iter().any(|row| {
            row.test_file == "tests/store_test.zig"
                && row.imports_prod.iter().any(|cov| cov == "src/store.zig")
        }),
        "{tests_section:?}"
    );
}
