use super::*;
use ael_engine::session::DepthAdvisory;
use ael_model::Rule;
use rstest::rstest;

#[test]
fn skill_is_an_unknown_topic() {
    for topic in ["skill", " Skill "] {
        assert!(matches!(
            doc_report(&[topic.to_owned()], false),
            Err(EngineError::UnknownTopic(ref t)) if t.eq_ignore_ascii_case("skill")
        ));
    }
}

#[test]
fn doc_report_keeps_request_order_around_cli_topics() {
    let topics = [
        "rules".to_owned(),
        "Commands".to_owned(),
        "kcl.mod".to_owned(),
    ];
    let report = doc_report(&topics, false).expect("mixed topics resolve");
    let kinds: Vec<&str> = report.sections.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(kinds, ["rules", "commands", "guide"]);
    assert_eq!(report.topics, ["rules", "commands", "kcl.mod"]);
}

#[test]
fn doc_report_empty_index_is_compact_and_complete() {
    let report = doc_report(&[], false).expect("empty doc index");
    assert!(report.topics.is_empty());
    assert!(!report.full);
    assert_eq!(report.sections.len(), 1);
    assert_eq!(report.sections[0].kind, "index");

    let md = report.render_markdown();
    assert!(
        md.len() < 2 * 1024,
        "expected compact doc index < 2 KB, got {} bytes",
        md.len()
    );
    for needle in [
        "`overview`",
        "`authoring`",
        "`onboarding`",
        "`workflow`",
        "`commands`",
        "`languages`",
        "## Handbook",
        "## Reference",
        "`kcl.mod`",
        "`schema`",
        "`ael`",
        "`ael.ref`",
        "`ael.impl`",
        "`ael.change`",
        "`packs.security`",
        "`rules`",
        "`model`",
        "`arch`",
        "`security`",
        "`bind`",
        "`drift`",
        "`lint`",
        "ael skill list",
        "ael doc authoring",
        "ael doc Component impl.Bind kcl.mod",
        "ael doc arch/forbidden-dep",
        "--full",
    ] {
        assert!(md.contains(needle), "doc index missing `{needle}`:\n{md}");
    }
}

#[test]
fn doc_report_rejects_command_names() {
    for topic in [
        "map", "contract", "inspect", "history", "scan", "check", "diff", "lock", "init", "hook",
        "mcp", "serve",
    ] {
        let err =
            doc_report(&[topic.to_owned()], false).expect_err("command names are not doc topics");
        assert!(
            matches!(&err, EngineError::UnknownTopic(t) if t == topic),
            "unexpected error for `{topic}`: {err}"
        );
    }
}

#[test]
fn removed_doc_topic_aliases_are_unknown_topics() {
    for alias in [
        "index",
        "brownfield",
        "create",
        "review",
        "kcl_mod",
        "kclmod",
        "manifest",
        "schemas",
        "ontology",
    ] {
        let err = doc_report(&[alias.to_owned()], false).expect_err(alias);
        assert!(
            matches!(err, EngineError::UnknownTopic(_)),
            "`{alias}` must be an unknown topic, got: {err}"
        );
    }
}

#[test]
fn doc_report_schema_compact_vs_full() {
    let compact_md = doc_markdown("schema", false);
    let full_md = doc_markdown("schema", true);
    assert!(
        compact_md.len() < full_md.len(),
        "compact schema ({}) should be shorter than full ({})",
        compact_md.len(),
        full_md.len()
    );
    assert!(compact_md.contains("Component"));
    assert!(!compact_md.contains("| Field | Type | Required |"));
    assert!(full_md.contains("| Field | Type | Required |"));
}

#[test]
fn doc_report_rules_compact_vs_full() {
    let compact_md = doc_markdown("rules", false);
    let full_md = doc_markdown("rules", true);
    assert!(compact_md.contains("| Rule | Category | Severity | Waivable | Statement |"));
    assert!(compact_md.contains("`drift/invariant-changed`"));
    assert!(!compact_md.contains("- **Escalate:**"));
    assert!(full_md.contains("- **Escalate:**"));
    assert!(compact_md.len() < full_md.len());
}

#[test]
fn doc_report_kcl_mod_and_variadic_topics() {
    let kcl_mod = doc_report(&["kcl.mod".to_owned()], false).expect("kcl.mod guide");
    assert_eq!(kcl_mod.sections.len(), 1);
    assert_eq!(kcl_mod.sections[0].kind, "guide");
    assert_eq!(kcl_mod.sections[0].topic, "kcl.mod");
    assert!(kcl_mod.render_markdown().contains("[ael]"));

    let topics = ["Component", "impl.Bind", "kcl.mod"].map(str::to_owned);
    let multi = doc_report(&topics, false).expect("variadic topics");
    assert_eq!(multi.sections.len(), 3);
    assert_eq!(multi.sections[0].kind, "schema");
    assert_eq!(multi.sections[1].kind, "schema");
    assert_eq!(multi.sections[2].kind, "guide");
    let multi_md = multi.render_markdown();
    assert!(multi_md.contains("Component"));
    assert!(multi_md.contains("impl.Bind") || multi_md.contains("`Bind["));
    assert!(multi_md.contains("src/lib.rs"));
    assert!(
        !multi_md.contains("**Examples:**"),
        "multi-topic lookup without --full should omit multi-line schema examples"
    );

    let multi_full = doc_report(&topics, true).expect("variadic topics with full");
    assert!(multi_full.render_markdown().contains("**Examples:**"));
}

#[test]
fn doc_report_resolves_rule_slug_category_and_rejects_unknown() {
    let drift_rule =
        doc_report(&["drift/invariant-changed".to_owned()], false).expect("drift rule");
    assert_eq!(drift_rule.sections.len(), 1);
    assert_eq!(drift_rule.sections[0].kind, "rules");
    assert_eq!(drift_rule.sections[0].topic, "drift/invariant-changed");
    assert!(
        drift_rule
            .render_markdown()
            .contains("drift/invariant-changed")
    );

    let bind_cat = doc_report(&["bind".to_owned()], false).expect("bind rule category");
    assert_eq!(bind_cat.sections[0].kind, "rules");
    assert!(bind_cat.render_markdown().contains("bind/unowned-file"));

    let bind_schema = doc_report(&["Bind".to_owned()], false).expect("Bind schema");
    assert_eq!(bind_schema.sections[0].kind, "schema");
    assert!(bind_schema.render_markdown().contains("`Bind["));

    let err =
        doc_report(&["does-not-exist".to_owned()], false).expect_err("unknown topic must fail");
    assert!(matches!(err, EngineError::UnknownTopic(_)));
    assert_eq!(err.code(), "invalid_input");
    assert!(
        err.to_string()
            .contains("run 'ael doc' for available topics"),
        "unexpected error: {err}"
    );
}

#[test]
fn rule_statements_reach_markdown_and_json() {
    let compact = doc_report(&["rules".to_owned()], false).expect("compact rules");
    let full = doc_report(&["rules".to_owned()], true).expect("full rules");
    let single = doc_report(&["arch/visibility".to_owned()], false).expect("one rule");
    let compact_md = compact.render_markdown();
    let full_md = full.render_markdown();
    for rule in Rule::ALL {
        assert!(
            compact_md.contains(rule.statement()),
            "compact table lacks {rule}"
        );
        assert!(
            full_md.contains(rule.statement()),
            "full reference lacks {rule}"
        );
    }
    assert!(
        single
            .render_markdown()
            .contains(Rule::ArchVisibility.statement())
    );

    let json = serde_json::to_value(&compact).expect("serialize doc report");
    let rules = json["sections"][0]["rules"]["rules"]
        .as_array()
        .expect("structured rules");
    assert_eq!(rules.len(), Rule::ALL.len());
    for (doc, rule) in rules.iter().zip(Rule::ALL) {
        assert_eq!(doc["slug"], rule.as_str());
        assert_eq!(doc["statement"], rule.statement());
    }

    let schema = doc_report(&["schema".to_owned()], false).expect("schema index");
    let schema_json = serde_json::to_value(&schema).expect("serialize doc report");
    assert!(schema_json["sections"][0].get("rules").is_none());
}

#[test]
fn depth_advisories_follow_the_rules_in_markdown_and_json() {
    let compact = doc_report(&["rules".to_owned()], false).expect("compact rules");
    let full = doc_report(&["rules".to_owned()], true).expect("full rules");
    for md in [compact.render_markdown(), full.render_markdown()] {
        let heading = md
            .find("\n## Depth advisories\n")
            .unwrap_or_else(|| panic!("missing depth advisories section:\n{md}"));
        for (slug, statement) in DepthAdvisory::TABLE {
            let line = format!("- `{slug}`: {statement}");
            let at = md
                .find(&line)
                .unwrap_or_else(|| panic!("missing `{line}`:\n{md}"));
            assert!(at > heading, "`{slug}` printed before the section heading");
        }
    }

    // ui/src/ael/schema.test.ts reads rule slugs from the first table column.
    let compact_md = compact.render_markdown();
    let row_slugs: Vec<&str> = compact_md
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split_once("` |"))
        .map(|(slug, _)| slug)
        .collect();
    let rule_slugs: Vec<&str> = Rule::ALL.iter().map(|rule| rule.as_str()).collect();
    assert_eq!(row_slugs, rule_slugs);

    let json = serde_json::to_value(&compact).expect("serialize doc report");
    let advisories = json["sections"][0]["rules"]["advisories"]
        .as_array()
        .expect("structured advisories");
    let slugs: Vec<&str> = advisories
        .iter()
        .filter_map(|advisory| advisory["slug"].as_str())
        .collect();
    assert_eq!(
        slugs,
        [
            "depth/no-transitions",
            "depth/isolated-phase",
            "depth/catchall-component"
        ]
    );

    let category = doc_report(&["drift".to_owned()], false).expect("drift category");
    assert!(!category.render_markdown().contains("## Depth advisories"));
}

/// Markdown printed by `ael doc <topic>` (compact) or `ael doc <topic> --full`.
fn doc_markdown(topic: &str, full: bool) -> String {
    doc_report(&[topic.to_owned()], full)
        .expect(topic)
        .render_markdown()
}

/// Semantic facts documented across agent-facing `ael doc` topics.
#[test]
fn doc_topics_preserve_semantic_facts() {
    const FACTS: &[(&str, bool, &str)] = &[
        (
            "schema",
            true,
            "Write `.ael/` as the system is today. Git keeps the history",
        ),
        ("Operation", true, "dense algorithm or numeric kernel"),
        ("Flow", false, "A `ComponentRef` step is not looked inside"),
        (
            "impl.Bind",
            true,
            "their lists are joined and duplicates are dropped",
        ),
        ("impl.Bind", false, "or by its nearest ancestor with `owns`"),
        (
            "impl.Bind",
            false,
            "A label is looked up only in files that are not ignored",
        ),
        ("impl.Symbol", false, "a bare method name never matches"),
        ("impl.Symbol", false, "a file another component owns"),
        ("impl.Label", true, "Changes to comments do not count."),
        (
            "impl.File",
            false,
            "A path or symlink that leaves the repository is rejected.",
        ),
        ("security.Bind", true, "must have the same value"),
        ("security.Bind", true, "takes in untrusted data when"),
        ("security.Bind", false, "Unset means `\"trusted\"`"),
        ("security.Bind", false, "Unset means `\"internal\"`"),
        ("security.Bind", false, "is protected from untrusted writes"),
        ("security.Bind", false, "`preserves` does not"),
    ];

    let mut cache = std::collections::BTreeMap::<(&str, bool), String>::new();
    for &(topic, full, fact) in FACTS {
        let md = cache
            .entry((topic, full))
            .or_insert_with(|| doc_markdown(topic, full));
        assert!(
            md.contains(fact),
            "`ael doc {topic}{}` must say `{fact}`:\n{md}",
            if full { " --full" } else { "" }
        );
    }
}

/// Topics whose compact templates share modules and helpers with each other.
const DOC_TOPICS: [&str; 5] = ["Component", "State", "Operation", "Flow", "impl.Bind"];

fn compact_doc() -> ael_engine::DocReport {
    doc_report(&DOC_TOPICS.map(str::to_owned), false).expect("variadic compact templates")
}

#[rstest]
#[case::auto_set("# auto-set:")]
#[case::inherits("# inherits Entity:")]
#[case::check("# check:")]
#[case::glob_helper("impl.glob(")]
#[case::symbol_helper("impl.symbol(")]
fn compact_doc_templates_render_each_extension_anchor(#[case] needle: &str) {
    let md = compact_doc().render_markdown();
    assert!(md.contains(needle), "missing {needle:?}:\n{md}");
}

#[test]
fn doc_compact_templates_deduplicate_modules_and_reject_unknown_topics() {
    let report = compact_doc();
    assert!(!report.full);
    assert_eq!(report.topics.len(), DOC_TOPICS.len());
    assert!(
        report
            .sections
            .iter()
            .all(|section| section.kind == "schema")
    );
    let md = report.render_markdown();
    assert!(!md.contains("# AEL ontology schema reference"));
    // Each shared module heading and helper block is inlined exactly once.
    for deduplicated in ["## Module `ael.arch`", "- `EffectSpec`"] {
        assert_eq!(
            md.matches(deduplicated).count(),
            1,
            "{deduplicated:?}:\n{md}"
        );
    }
    let bogus = ["bogus-topic".to_owned()];
    let err = doc_report(&bogus, false).expect_err("unknown topic");
    assert!(matches!(err, EngineError::UnknownTopic(ref topic) if topic == "bogus-topic"));
    assert_eq!(err.code(), "invalid_input");
}

/// Every fact the rendered `kcl.mod` guide must state once: the manifest template, the
/// generated ignore lists, and the failure modes prose cannot drift from.
#[rstest]
#[case::manifest_template("```toml\n")]
#[case::package_table("[package]")]
#[case::dependencies_table("[dependencies]")]
#[case::pack_table("[ael]")]
#[case::unknown_pack_fails("An unknown pack name fails compilation")]
#[case::init_ignores_at_any_depth("adds each of these directories wherever it appears")]
#[case::init_ignores_tool_files(
    "TypeScript `.d.ts` files and Vite, Vitest and ESLint config files"
)]
#[case::barrel_entries("index.ts")]
#[case::python_barrel("__init__.py")]
#[case::rust_barrel("mod.rs")]
fn kcl_mod_guide_states_each_semantic_fact(#[case] needle: &str) {
    let md = doc_markdown("kcl.mod", false);
    assert!(
        md.contains(needle),
        "kcl.mod guide missing `{needle}`:\n{md}"
    );
}

#[test]
fn kcl_mod_guide_renders_the_init_template_and_the_ignore_lists() {
    let md = doc_markdown("kcl.mod", false);
    let data = reference::manifest();
    let manifest = data.example;
    assert!(md.contains(&format!("```toml\n{manifest}```")), "{md}");
    assert!(!md.contains("repository root:"), "{md}");
    for dir in data.excluded_dirs {
        assert!(md.contains(&format!("`{dir}/`")), "missing `{dir}/`:\n{md}");
    }
    for glob in data.production_ignores {
        assert!(md.contains(&format!("`{glob}`")), "missing `{glob}`:\n{md}");
    }
    for dir in data.auto_ignore_dirs {
        assert!(
            md.contains(&format!("`{dir}/**`")),
            "missing `{dir}/**`:\n{md}"
        );
    }
}

#[test]
fn doc_languages_includes_zig_section() {
    let md = doc_markdown("languages", false);
    assert!(md.contains("\n## Zig\n"), "{md}");
    let zig = md.split("\n## Zig\n").nth(1).unwrap();
    let zig = zig.split("\n## ").next().unwrap_or(zig);
    assert!(zig.contains("`.zig`"), "{zig}");
    assert!(zig.contains("`// @ael-label <tag>`"), "{zig}");
    assert!(zig.contains("`::` or `.`"), "{zig}");
    assert!(zig.contains("build.zig"), "{zig}");
}
