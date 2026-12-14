"""Implementation bindings — File ownership, external packages, code anchors, and verifiers.

Import via `import ael.impl` and construct targets with `impl.glob(...)`, `impl.symbol(...)`, `impl.file(...)`, and `impl.label(...)`.
"""
import ael

schema Glob:
    """Repo-relative path glob claiming source files for a `Component` (`impl.glob(...)`; longest literal prefix wins)."""
    kind: "glob" = "glob"
    pattern: str # Repo-relative glob with `/` separators (e.g. `"crates/storage/src/**"`; no `./` or `/`).
    purpose?: str # What the files under this glob provide. Write it here, not in the entity `description`, so the note stays tied to its anchor.

    check:
        len(pattern) > 0, "Glob pattern must be non-empty"
        len(purpose) > 0 if purpose, "Glob purpose must be non-empty when specified"

schema Symbol:
    """Tree-sitter AST symbol anchor (`impl.symbol(...)`); prefer qualified names like `"wal::append"` or `"pkg.Handler"`."""
    kind: "symbol" = "symbol"
    name: str # Symbol name or qualified suffix (`::` or `.` for Go/Python/TS/Zig), unique in scope. A method needs at least `Type::method`; a bare method name never matches.
    file?: str # Repo-relative file to search in. Use it to pick between duplicate names, or to anchor code in a file another component owns.
    purpose?: str # What this symbol does for the entity: guard, entrypoint, state holder or regression test. Write it here, not in the entity `description`, so the note stays tied to its anchor.

    check:
        len(name) > 0, "Symbol name must be non-empty"
        len(file) > 0 if file, "Symbol file must be non-empty when specified"
        len(purpose) > 0 if purpose, "Symbol purpose must be non-empty when specified"

schema Label:
    """Inline `@ael-label <tag>` source marker anchor (`impl.label(...)`) hashed into `.ael/ael.lock`.

    Inside a function, a label covers that function. Above a top-level item, it covers that item. Changes to comments do not count.
    """
    kind: "label" = "label"
    tag: str # Exact tag matching `// @ael-label <tag>` (or `# @ael-label <tag>` in Python).
    purpose?: str # What the labeled section enforces. Write it here, not in the entity `description`, so the note stays tied to its anchor.

    check:
        len(tag) > 0, "Label tag must be non-empty"
        len(purpose) > 0 if purpose, "Label purpose must be non-empty when specified"

schema File:
    """Exact repo-relative file anchor (`impl.file(...)`) for non-AST assets or whole-file proofs."""
    kind: "file" = "file"
    path: str # Repo-relative file path with forward slashes (e.g. `"Cargo.toml"`). It must be a regular file. A path or symlink that leaves the repository is rejected.
    purpose?: str # What this file provides or verifies; for a test file, name the exact test or assertion. Write it here, not in the entity `description`, so the note stays tied to its anchor.

    check:
        len(path) > 0, "File path must be non-empty"
        len(purpose) > 0 if purpose, "File purpose must be non-empty when specified"

# Construct a `Glob` territory pattern for `impl.Bind.owns` (e.g. `impl.glob("crates/foo/src/**")`).
glob = lambda pattern: str, purpose: str = "" -> Glob {
    Glob {
        pattern = pattern
        if purpose:
            purpose = purpose
    }
}

# Construct a `Symbol` anchor for `impl.Bind.code` or `verified_by` (e.g. `impl.symbol("mod::fn")` or `impl.symbol("fn", "src/a.rs")`).
symbol = lambda name: str, file: str = "", purpose: str = "" -> Symbol {
    Symbol {
        name = name
        if file:
            file = file
        if purpose:
            purpose = purpose
    }
}

# Construct an exact `File` anchor for `impl.Bind.code` or `verified_by` (e.g. `impl.file("Cargo.toml")`).
file = lambda path: str, purpose: str = "" -> File {
    File {
        path = path
        if purpose:
            purpose = purpose
    }
}

# Construct an inline `@ael-label <tag>` anchor for `impl.Bind.code` or `verified_by` (e.g. `impl.label("wal-fsync")`).
label = lambda tag: str, purpose: str = "" -> Label {
    Label {
        tag = tag
        if purpose:
            purpose = purpose
    }
}

schema Bind[ref: ael.Ref]:
    """Attaches file ownership, external packages, code anchors, or verifiers to an entity.

    Multiple `impl.Bind` blocks on the same `ref` merge deterministically; `ael check` resolves the anchors and `ael lock` records them.

    When several blocks target one entity, their lists are joined and duplicates are dropped.

    Examples
    --------
    ```kcl
    impl.Bind(ref.component("storage")) { owns = [impl.glob("crates/storage/src/**")] }
    impl.Bind(ref.invariant("wal_before_ack")) { verified_by = [impl.symbol("wal_tests::fsync_before_ack")] }
    ```
    """
    target: ael.Ref = ref
    owns?: [Glob] # File globs claiming repo files (non-external `Component` targets only; unowned files fail `bind/unowned-file`).
    packages?: [str] # Import specifiers for an external `Component`, in addition to its ID.
    code?: [Symbol | File | Label] # Live code anchors (valid on `Component`, `Interface`, `State`, `Operation`, `Flow`, `Config`). A symbol or label is looked up in the files owned by this entity's component, or by its nearest ancestor with `owns`. With none, as for an interface or a flow, every file that is not ignored is searched. A file anchor may name any file in the repository.
    verified_by?: [Symbol | File | Label] # Verifiers: tests, property tests, benchmarks, or proofs that verify this entity. A symbol resolves in any indexed file, ignored test files included, and a file anchor may name any file in the repository. A label is looked up only in files that are not ignored, and only in those owned by the components tied to this entity when there are any.

    check:
        (owns and len(owns) > 0) or (packages and len(packages) > 0) or (code and len(code) > 0) or (verified_by and len(verified_by) > 0), "impl.Bind must declare at least one non-empty binding field"
        target.kind == "component" if (owns and len(owns) > 0), "impl.Bind.owns is only valid on component targets"
        target.kind in ["component", "interface", "state", "operation", "flow", "config"] if (code and len(code) > 0), "impl.Bind.code is only valid on architecture or behavior targets"
