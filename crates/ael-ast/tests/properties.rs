use std::path::Path;

use ael_ast::{LanguageId, extract_labels, extract_symbols};
use hegel::Database;
use hegel::TestCase;
use hegel::generators as gs;

const SAMPLE_PATHS: &[(&str, LanguageId)] = &[
    ("src/lib.rs", LanguageId::Rust),
    ("src/core.c", LanguageId::C),
    ("include/core.h", LanguageId::C),
    ("src/app.ts", LanguageId::TypeScript),
    ("src/view.tsx", LanguageId::TypeScript),
    ("pkg/service.go", LanguageId::Go),
    ("app/worker.py", LanguageId::Python),
    ("src/main.zig", LanguageId::Zig),
];

/// Compute byte offsets for each 1-based line `(start_byte, end_byte)` in `source`.
fn line_byte_ranges(source: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0usize;
    for (idx, ch) in source.char_indices() {
        if ch == '\n' {
            ranges.push((start, idx));
            start = idx + 1;
        }
    }
    ranges.push((start, source.len()));
    ranges
}

fn assert_spans_within_source_and_utf8_boundaries(path: &Path, source: &str) {
    let ranges = line_byte_ranges(source);
    let max_line = ranges.len();

    let symbols = extract_symbols(path, source);
    let symbols_again = extract_symbols(path, source);
    assert_eq!(symbols, symbols_again, "extraction must be deterministic");

    for sym in &symbols {
        let start = sym.start_line();
        let end = sym.end_line();
        assert!(
            1 <= start && start <= end && end <= max_line,
            "symbol {} span {start}..={end} out of source bounds 1..={max_line} for {}",
            sym.qualified,
            path.display()
        );

        let (start_byte, _) = ranges[start - 1];
        let (_, end_byte) = ranges[end - 1];
        assert!(start_byte <= end_byte && end_byte <= source.len());
        assert!(
            source.is_char_boundary(start_byte),
            "span start byte {start_byte} is not a UTF-8 boundary"
        );
        assert!(
            source.is_char_boundary(end_byte),
            "span end byte {end_byte} is not a UTF-8 boundary"
        );
        let _slice = &source[start_byte..end_byte];

        if let Some(hash) = sym.body_hash() {
            assert_eq!(hash.len(), 64, "BLAKE3 body_hash must be 64 hex chars");
            assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }

    let labels = extract_labels(path, source);
    for label in &labels {
        assert!(
            1 <= label.line && label.line <= max_line,
            "label {} line {} out of source bounds 1..={max_line}",
            label.tag,
            label.line
        );
        assert!(!label.tag.is_empty());
    }
}

#[hegel::test(database = Database::Disabled)]
fn extract_symbols_never_panics_on_arbitrary_utf8_across_all_languages(tc: TestCase) {
    let idx = tc.draw(gs::integers::<usize>().max_value(SAMPLE_PATHS.len() - 1));
    let (rel_path, expected_lang) = SAMPLE_PATHS[idx];
    let path = Path::new(rel_path);
    assert_eq!(LanguageId::from_path(path), Some(expected_lang));

    let source = tc.draw(gs::text().max_size(400));
    assert_spans_within_source_and_utf8_boundaries(path, &source);
}

#[hegel::test(database = Database::Disabled)]
fn extract_symbols_preserves_utf8_boundaries_inside_valid_multilingual_syntax(tc: TestCase) {
    let idx = tc.draw(gs::integers::<usize>().max_value(SAMPLE_PATHS.len() - 1));
    let (rel_path, lang) = SAMPLE_PATHS[idx];
    let path = Path::new(rel_path);

    let ident = tc.draw(gs::from_regex("[a-z][a-z0-9_]{0,12}"));
    let raw_comment = tc.draw(gs::text().max_size(80));
    let comment_line = raw_comment.replace(['\r', '\n'], " ");
    let raw_literal = tc.draw(gs::text().max_size(60));
    let escaped_literal = raw_literal
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\r', '\n'], " ");
    let label_tag = tc.draw(gs::from_regex("[a-z][a-z0-9_-]{0,10}"));

    let source = match lang {
        LanguageId::Rust => format!(
            "// {comment_line}\n// @ael-label {label_tag}\npub fn {ident}() -> &'static str {{\n    \"{escaped_literal}\"\n}}\n"
        ),
        LanguageId::C => format!(
            "// {comment_line}\n// @ael-label {label_tag}\nconst char *{ident}(void) {{\n    return \"{escaped_literal}\";\n}}\n"
        ),
        LanguageId::TypeScript => format!(
            "// {comment_line}\n// @ael-label {label_tag}\nexport function {ident}(): string {{\n    return \"{escaped_literal}\";\n}}\n"
        ),
        LanguageId::Go => format!(
            "package sample\n// {comment_line}\n// @ael-label {label_tag}\nfunc {ident}() string {{\n    return \"{escaped_literal}\"\n}}\n"
        ),
        LanguageId::Python => format!(
            "# {comment_line}\n# @ael-label {label_tag}\ndef {ident}():\n    return \"{escaped_literal}\"\n"
        ),
        LanguageId::Zig => format!(
            "// {comment_line}\n// @ael-label {label_tag}\npub fn {ident}() []const u8 {{\n    return \"{escaped_literal}\";\n}}\n"
        ),
    };

    assert_spans_within_source_and_utf8_boundaries(path, &source);
}

#[test]
fn sample_paths_cover_every_supported_language_id() {
    for &lang in LanguageId::ALL {
        assert!(
            SAMPLE_PATHS.iter().any(|(_, l)| *l == lang),
            "LanguageId::{lang:?} missing from SAMPLE_PATHS"
        );
    }
}

#[hegel::test(database = Database::Disabled)]
fn unsupported_extensions_return_empty_and_never_panic(tc: TestCase) {
    let paths = ["README.md", "notes.txt", "Cargo.toml", "data.json"];
    let idx = tc.draw(gs::integers::<usize>().max_value(paths.len() - 1));
    let source = tc.draw(gs::text().max_size(200));
    assert!(extract_symbols(Path::new(paths[idx]), &source).is_empty());
    assert!(extract_labels(Path::new(paths[idx]), &source).is_empty());
}
