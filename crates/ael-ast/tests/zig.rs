use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use ael_ast::model::{DeclKind, ExternalImport};
use ael_ast::{
    CompiledGlobSet, LanguageId, SymbolIndex, SymbolKind, SymbolSpan, extract_labels,
    extract_symbols,
};
use ael_testkit::TestRepo;

fn find_span<'a>(spans: &'a [SymbolSpan], qualified: &str) -> &'a SymbolSpan {
    spans
        .iter()
        .find(|s| s.qualified == qualified)
        .unwrap_or_else(|| panic!("missing span `{qualified}` in {spans:#?}"))
}

#[test]
fn extracts_zig_functions_containers_generics_aliases_values_and_tests() {
    let source = r#"
const std = @import("std");
const Helper = @import("helper.zig");
const Sub = @import("sub.zig").Sub;

pub fn init(x: u32) !void {
    _ = x;
}

export fn c_abi_entry(a: i32) i32 {
    return a;
}

extern fn foreign_hook(ptr: ?*anyopaque) void;

pub const PackedHeader = packed struct(u32) {
    flags: u16,
    len: u16,

    pub fn isValid(self: PackedHeader) bool {
        return self.len > 0;
    }

    pub const Inner = struct {
        id: usize,
        pub fn getId(self: Inner) usize {
            return self.id;
        }
    };
};

const PrivateBox = struct {
    pub fn hidden(self: PrivateBox) void {
        _ = self;
    }
};

pub const Color = enum(u8) { red, green, blue };
pub const Tagged = union(enum) { int: i64, none: void };
pub const RawUnion = union { raw: u64, bytes: [8]u8 };
pub const Handle = opaque {};
pub const ParseError = error{ UnexpectedEof, BadMagic };

pub fn ArrayList(comptime T: type) type {
    return struct {
        items: []T,

        pub fn append(self: *@This(), item: T) !void {
            _ = self;
            _ = item;
        }
    };
}

pub const ByteSlice = []const u8;
pub const AliasType: type = u64;
pub const Callback = fn (usize) void;
pub const MAX_ITEMS = 128;
pub var global_counter: usize = 0;
extern var external_flag: c_int;

test "parses header" {
    const testing = @import("std").testing;
    const dev_helper = @import("dev_helper.zig");
    _ = testing;
    _ = dev_helper;
}

test PackedHeader {
    _ = PackedHeader{ .flags = 1, .len = 2 };
}

test {
    _ = 1 + 1;
}
"#;

    let spans = extract_symbols(Path::new("src/parser.zig"), source);

    // Module span
    assert_eq!(spans[0].kind(), SymbolKind::Module);
    assert_eq!(spans[0].qualified, "src::parser");

    // Imports (top-level `const` imports are Import spans, not Const; test-block `@import` skipped)
    let import_names: Vec<&str> = spans
        .iter()
        .filter(|s| s.is_import())
        .map(|s| s.qualified.as_str())
        .collect();
    assert_eq!(import_names, ["std", "helper.zig", "sub.zig"]);

    // Callables
    let init = find_span(&spans, "init");
    assert_eq!(init.kind(), SymbolKind::Function);
    assert!(init.is_public());
    assert!(init.is_definition());
    assert!(!init.is_test());

    let exported = find_span(&spans, "c_abi_entry");
    assert_eq!(exported.kind(), SymbolKind::Function);
    assert!(exported.is_public());
    assert!(exported.is_definition());

    let extern_fn = find_span(&spans, "foreign_hook");
    assert_eq!(extern_fn.kind(), SymbolKind::Function);
    assert!(!extern_fn.is_public());
    assert!(!extern_fn.is_definition());

    // Containers & nested methods
    let packed_s = find_span(&spans, "PackedHeader");
    assert_eq!(packed_s.kind(), SymbolKind::Struct);
    assert!(packed_s.is_public());
    assert_eq!(
        packed_s.signature(),
        Some("pub const PackedHeader = packed struct(u32)")
    );

    let is_valid = find_span(&spans, "PackedHeader::isValid");
    assert_eq!(is_valid.kind(), SymbolKind::Method);
    assert!(is_valid.is_public());
    assert!(is_valid.matches_anchor("PackedHeader.isValid"));

    let inner = find_span(&spans, "PackedHeader::Inner");
    assert_eq!(inner.kind(), SymbolKind::Struct);
    assert!(inner.is_public());

    let inner_get = find_span(&spans, "PackedHeader::Inner::getId");
    assert_eq!(inner_get.kind(), SymbolKind::Method);
    assert!(inner_get.is_public());
    assert!(inner_get.matches_anchor("PackedHeader.Inner.getId"));

    // Private enclosing container keeps inner `pub fn` non-public
    let hidden = find_span(&spans, "PrivateBox::hidden");
    assert_eq!(hidden.kind(), SymbolKind::Method);
    assert!(!hidden.is_public());

    // Enums, tagged/untagged unions, opaque, error set
    assert_eq!(find_span(&spans, "Color").kind(), SymbolKind::Enum);
    assert_eq!(find_span(&spans, "Tagged").kind(), SymbolKind::Enum);
    assert_eq!(find_span(&spans, "RawUnion").kind(), SymbolKind::Struct);
    assert_eq!(find_span(&spans, "Handle").kind(), SymbolKind::Struct);
    assert_eq!(find_span(&spans, "ParseError").kind(), SymbolKind::Enum);

    // Generic container function + returned struct method
    let array_list = find_span(&spans, "ArrayList");
    assert_eq!(array_list.kind(), SymbolKind::Function);
    assert!(array_list.is_public());

    let append = find_span(&spans, "ArrayList::append");
    assert_eq!(append.kind(), SymbolKind::Method);
    assert!(append.is_public());
    assert!(append.matches_anchor("ArrayList.append"));

    // Type aliases, consts, vars
    assert_eq!(find_span(&spans, "ByteSlice").kind(), SymbolKind::TypeAlias);
    assert_eq!(find_span(&spans, "AliasType").kind(), SymbolKind::TypeAlias);
    assert_eq!(find_span(&spans, "Callback").kind(), SymbolKind::TypeAlias);
    assert_eq!(find_span(&spans, "MAX_ITEMS").kind(), SymbolKind::Const);

    let global = find_span(&spans, "global_counter");
    assert_eq!(global.kind(), SymbolKind::Static);
    assert!(global.is_public());
    assert!(global.is_definition());

    let ext_var = find_span(&spans, "external_flag");
    assert_eq!(ext_var.kind(), SymbolKind::Static);
    assert!(!ext_var.is_public());
    assert!(!ext_var.is_definition());

    // Tests: named string test, decltest (`test::PackedHeader`), anonymous ignored
    let named_test = find_span(&spans, "parses_header");
    assert_eq!(named_test.kind(), SymbolKind::Function);
    assert!(named_test.is_test());
    assert!(!named_test.is_public());

    let decl_test = find_span(&spans, "test::PackedHeader");
    assert_eq!(decl_test.kind(), SymbolKind::Function);
    assert!(decl_test.is_test());
    assert_eq!(
        spans
            .iter()
            .filter(|s| s
                .as_decl()
                .is_some_and(|d| d.kind == DeclKind::Function && d.is_test))
            .count(),
        2
    );
}

#[test]
fn zig_labels_scope_to_fn_and_test_ignore_strings_and_hash_tokens() {
    let v1 = r#"
pub fn process(x: u32) u32 {
    // @ael-label critical-guard
    if (x == 0) return 1;
    const msg = "// @ael-label not-a-label";
    _ = msg;
    return x;
}

test "checks guard" {
    /// @ael-label test-guard
    const y: u32 = 42;
    _ = y;
}
"#;
    let v1_reformatted = r#"
pub fn process(x: u32) u32 {
    // extra comment
    // @ael-label critical-guard
    if (x == 0)   return 1;
    const msg = "// @ael-label not-a-label";
    _ = msg;
    return x;
}

test "checks guard" {
    /// @ael-label test-guard
    const y: u32 = 42;
    _ = y;
}
"#;
    let v2_changed_token = r#"
pub fn process(x: u32) u32 {
    // @ael-label critical-guard
    if (x == 1) return 1;
    const msg = "// @ael-label not-a-label";
    _ = msg;
    return x;
}

test "checks guard" {
    /// @ael-label test-guard
    const y: u32 = 43;
    _ = y;
}
"#;

    let path = Path::new("src/guard.zig");
    let labels_v1 = extract_labels(path, v1);
    let labels_reformatted = extract_labels(path, v1_reformatted);
    let labels_v2 = extract_labels(path, v2_changed_token);

    assert_eq!(labels_v1.len(), 2);
    assert_eq!(labels_v1[0].tag, "critical-guard");
    assert_eq!(labels_v1[1].tag, "test-guard");
    assert_eq!(labels_v1[0].scope_hash, labels_reformatted[0].scope_hash);
    assert_eq!(labels_v1[1].scope_hash, labels_reformatted[1].scope_hash);
    assert_ne!(labels_v1[0].scope_hash, labels_v2[0].scope_hash);
    assert_ne!(labels_v1[1].scope_hash, labels_v2[1].scope_hash);

    let syms_v1 = extract_symbols(path, v1);
    let syms_reformatted = extract_symbols(path, v1_reformatted);
    let syms_v2 = extract_symbols(path, v2_changed_token);
    assert_eq!(
        find_span(&syms_v1, "process").body_hash(),
        find_span(&syms_reformatted, "process").body_hash()
    );
    assert_ne!(
        find_span(&syms_v1, "process").body_hash(),
        find_span(&syms_v2, "process").body_hash()
    );
}

#[test]
fn zig_import_resolution_handles_relatives_barrels_build_zig_zon_cimport_and_verification() {
    let repo = TestRepo::non_git();
    repo.write(
        "build.zig.zon",
        r#".{
    .name = .demo_zig,
    .version = "0.1.0",
    .dependencies = .{
        .local_pkg = .{
            .path = "pkgs/local_pkg",
        },
    },
}
"#,
    )
    .write(
        "build.zig",
        r#"
const std = @import("std");
const manifest = @import("build.zig.zon");

pub fn build(b: *std.Build) void {
    const core_mod = b.createModule(.{
        .root_source_file = b.path("src/core/root.zig"),
    });
    const local_dep = b.dependency("local_pkg", .{});
    const exe = b.addExecutable(.{
        .name = "demo",
        .root_source_file = b.path("src/main.zig"),
    });
    exe.root_module.addImport("core", core_mod);
    exe.root_module.addImport("local_pkg", local_dep.module("local_pkg"));
    _ = b.addModule("util", .{ .root_source_file = b.path("src/util.zig") });
    b.addAnonymousImport("anon", .{ .root_source_file = b.path("src/anon.zig") });
    _ = manifest;
}
"#,
    )
    .write(
        "pkgs/local_pkg/build.zig.zon",
        ".{ .name = \"local_pkg\", .version = \"0.1.0\" }\n",
    )
    .write(
        "pkgs/local_pkg/build.zig",
        r#"
const std = @import("std");
pub fn build(b: *std.Build) void {
    _ = b.addModule("local_pkg", .{ .root_source_file = b.path("src/lib.zig") });
}
"#,
    )
    .write(
        "pkgs/local_pkg/src/lib.zig",
        "pub fn pkgFn() u32 { return 7; }\n",
    )
    .write("src/core/impl.zig", "pub fn coreInit() void {}\n")
    .write(
        "src/core/root.zig",
        "pub const coreInit = @import(\"impl.zig\").coreInit;\n",
    )
    .write("src/util.zig", "pub fn help() void {}\n")
    .write("src/anon.zig", "pub const VERSION = 1;\n")
    .write("include/local.h", "int local_c_fn(void);\n")
    .write(
        "src/barrel_star.zig",
        "pub usingnamespace @import(\"util.zig\");\n",
    )
    .write(
        "src/main.zig",
        r#"
const std = @import("std");
const builtin = @import("builtin");
const core = @import("core");
const util = @import("util");
const anon = @import("anon");
const local_pkg = @import("local_pkg");
const zap = @import("zap");
const star = @import("barrel_star.zig");
const escaped = @import("../../../outside.zig");
const c = @cImport({
    @cInclude("include/local.h");
    @cInclude("sqlite3.h");
});

pub fn run() void {
    core.coreInit();
    util.help();
    _ = anon.VERSION;
    _ = local_pkg.pkgFn();
    zap.listen();
    star.help();
    _ = c.local_c_fn();
    _ = escaped;
    _ = std;
    _ = builtin;
}

test "inline test import ignored in production" {
    const dev = @import("util.zig");
    dev.help();
}
"#,
    )
    .write(
        "src/sub/child.zig",
        "const root = @import(\"root\");\npub fn callRoot() void { root.run(); }\n",
    )
    .write(
        "tests/integration_test.zig",
        r#"
const std = @import("std");
test "calls core and util" {
    const util = @import("../src/util.zig");
    const core = @import("core");
    util.help();
    core.coreInit();
}
"#,
    );

    let index = SymbolIndex::build(
        repo.root(),
        &["src/barrel_star.zig".to_owned(), "tests/**".to_owned()],
    );

    // Inline test `@import` in production `src/main.zig` was skipped.
    let main_imports: BTreeMap<&str, _> = index
        .file_imports("src/main.zig")
        .map(|s| (s.qualified.as_str(), index.resolve_import(s)))
        .collect();
    assert!(!main_imports.contains_key("util.zig"));

    // Builtins (`std`, `builtin`) produce neither files nor externals.
    assert!(main_imports["std"].files.is_empty());
    assert!(main_imports["std"].external.is_empty());
    assert!(main_imports["builtin"].files.is_empty());
    assert!(main_imports["builtin"].external.is_empty());

    // Escaped relative import (`../../../outside.zig`) is confined to repo (empty).
    assert!(main_imports["../../../outside.zig"].files.is_empty());
    assert!(main_imports["../../../outside.zig"].external.is_empty());

    // `core` -> `src/core/root.zig` (re-exporting `coreInit` from `src/core/impl.zig`)
    let core_res = &main_imports["core"];
    assert_eq!(core_res.files.len(), 1);
    assert_eq!(core_res.files[0].file, "src/core/impl.zig");
    assert_eq!(
        core_res.files[0].via_reexport,
        Some(("src/core/root.zig".to_owned(), 1))
    );
    assert_eq!(
        core_res.names.get("src/core/impl.zig"),
        Some(&BTreeSet::from(["coreInit".to_owned()]))
    );

    // Named modules from `build.zig` (`addModule`, `addAnonymousImport`, local dep)
    assert_eq!(main_imports["util"].files[0].file, "src/util.zig");
    assert_eq!(
        main_imports["util"].names.get("src/util.zig"),
        Some(&BTreeSet::from(["help".to_owned()]))
    );
    assert_eq!(main_imports["anon"].files[0].file, "src/anon.zig");
    assert_eq!(
        main_imports["local_pkg"].files[0].file,
        "pkgs/local_pkg/src/lib.zig"
    );

    // Ignored `usingnamespace` barrel forwarding
    assert_eq!(
        main_imports["barrel_star.zig"].files[0].file,
        "src/util.zig"
    );
    assert_eq!(
        main_imports["barrel_star.zig"].files[0].via_reexport,
        Some(("src/barrel_star.zig".to_owned(), 1))
    );

    // External Zig module
    assert_eq!(
        main_imports["zap"].external[0].import,
        ExternalImport::ZigModule("zap".to_owned())
    );

    // `@cInclude` local vs external
    assert_eq!(
        main_imports["include/local.h"].files[0].file,
        "include/local.h"
    );
    assert_eq!(
        main_imports["sqlite3.h"].external[0].import,
        ExternalImport::CHeader("sqlite3.h".to_owned())
    );

    // `@import("root")` resolves to `src/main.zig` from `build.zig`
    let root_import = index
        .file_imports("src/sub/child.zig")
        .find(|s| s.qualified == "root")
        .unwrap();
    let root_res = index.resolve_import(root_import);
    assert_eq!(root_res.files[0].file, "src/main.zig");

    // Verification-only file preserves `@import` inside `test` blocks
    let ver_imports = index.file_verification_imports("tests/integration_test.zig");
    let ver_targets: BTreeSet<String> = ver_imports
        .iter()
        .flat_map(|s| index.resolve_import_targets(s))
        .collect();
    assert!(ver_targets.contains("src/util.zig"), "{ver_targets:?}");
    assert!(ver_targets.contains("src/core/impl.zig"), "{ver_targets:?}");
}

#[test]
fn parallel_zig_index_build_matches_sequential_insertion() {
    let repo = TestRepo::non_git();
    let files = [
        (
            "build.zig.zon",
            ".{ .name = .par_zig, .version = \"0.1.0\" }\n",
        ),
        (
            "build.zig",
            "const std = @import(\"std\");\npub fn build(b: *std.Build) void {\n    _ = b.addModule(\"core\", .{ .root_source_file = b.path(\"src/core.zig\") });\n}\n",
        ),
        ("src/core.zig", "pub fn coreFn() u32 { return 1; }\n"),
        (
            "src/main.zig",
            "const core = @import(\"core\");\npub fn main() void { _ = core.coreFn(); }\n",
        ),
        (
            "tests/smoke_test.zig",
            "test \"smoke\" { const c = @import(\"core\"); _ = c.coreFn(); }\n",
        ),
    ];
    for (p, body) in files {
        repo.write(p, body);
    }
    let ignores = vec!["tests/**".to_owned()];

    let parallel = SymbolIndex::build(repo.root(), &ignores);
    let mut sequential = SymbolIndex::default();
    sequential.set_workspace_root(std::path::absolute(repo.root()).unwrap());
    let ignore_set = CompiledGlobSet::compile(&ignores);
    for file in SymbolIndex::source_inputs(repo.root()) {
        if let Ok(bytes) = fs::read(repo.root().join(&file)) {
            let src = String::from_utf8_lossy(&bytes);
            if !ignore_set.is_match(&file) || file.ends_with("build.zig.zon") {
                sequential.insert(&file, &src);
            } else {
                sequential.insert_verification_only(&file, &src);
            }
        }
    }

    assert_eq!(
        parallel.parsed_files().collect::<Vec<_>>(),
        sequential.parsed_files().collect::<Vec<_>>()
    );
    assert_eq!(
        parallel.indexed_languages(),
        &BTreeSet::from([LanguageId::Zig])
    );
    assert_eq!(parallel.spans(), sequential.spans());
    assert_eq!(
        parallel.verification_spans(),
        sequential.verification_spans()
    );
    assert!(parallel.has_same_zig_manifests(&sequential));
}
