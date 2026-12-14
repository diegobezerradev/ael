use ael_engine::{reference, render::code_list};

pub(super) fn render() -> String {
    let data = reference::manifest();
    let manifest = data.example;
    let excluded_dirs = code_list(data.excluded_dirs.iter().map(|dir| format!("{dir}/")));
    let production_ignores = code_list(data.production_ignores);
    let auto_ignores = code_list(data.auto_ignore_dirs.iter().map(|dir| format!("{dir}/**")));
    format!(
        r#"# AEL manifest (`.ael/kcl.mod`)

`.ael/kcl.mod` configures the KCL package, generated dependencies, optional packs, and production ignore globs. `ael init` creates it.

```toml
{manifest}```

- `[package]`: KCL package metadata. `ael init` infers `name` from `Cargo.toml`, `package.json`, `go.mod`, `pyproject.toml`, `build.zig.zon`, or the directory name.
- `[dependencies]`: Generated ontology in `.ael/.gen/` (gitignored; materialized by `ael init` and `ael check`).
- `[ael] packs`: Optional packs. `"security"` enables `import packs.security as security` and `security.Bind(...)`. An unknown pack name fails compilation, and the error lists the packs that exist.
- `[ael] ignore`: Repo-relative globs excluded from production ownership (`bind/unowned-file`) and drift indexing.

## Ignored by default

These directories are never indexed, at any depth: {excluded_dirs}.

These globs are left out of production ownership but stay indexed repo-wide for verifier symbols in `impl.Bind.verified_by`: {production_ignores}.

## Globs & barrel files

- Paths are repo-relative with `/` separators and no leading `./` or `/`.
- `*` matches within one path segment (`src/*.rs` is non-recursive); `**` matches any depth. An `owns` glob matching zero files fails `bind/broken-anchor`.
- Put vendored, fixture, or generated directories in `[ael] ignore`. `ael init` adds each of these directories wherever it appears: {auto_ignores}. It also adds TypeScript `.d.ts` files and Vite, Vitest and ESLint config files. Keep pure re-export barrels (`src/lib.rs`, `mod.rs`, `index.ts`, `__init__.py`) and C umbrella headers owned when possible. Ignored pure barrels and headers still route imports for verification. See `ael doc languages` for language-specific routing.
"#
    )
}
