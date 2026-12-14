// Syntax highlighting for source snippets with @pierre/highlights `/core`. Only the grammars of
// the languages the engine indexes (plus `cue` for KCL) are loadable, each in its own chunk and
// only when a snippet in that language is shown. The language modules carry their lexers as
// base64, so no `.wasm` asset or bundler configuration is involved.
import type { Language, RegisteredHighlighter, Theme, ThemedToken } from '@pierre/highlights/core';
import { staticDemo } from '../ael/api';
import { tokenizeAel } from './aelHighlight';

const GRAMMARS = {
  rust: () => import('@pierre/highlights/langs/rust'),
  c: () => import('@pierre/highlights/langs/c'),
  typescript: () => import('@pierre/highlights/langs/typescript'),
  tsx: () => import('@pierre/highlights/langs/tsx'),
  go: () => import('@pierre/highlights/langs/go'),
  python: () => import('@pierre/highlights/langs/python'),
  zig: () => import('@pierre/highlights/langs/zig'),
} satisfies Record<string, () => Promise<{ default: Language }>>;

export type Grammar = keyof typeof GRAMMARS | 'ael';

const BY_EXTENSION: Record<string, Grammar> = {
  rs: 'rust',
  c: 'c',
  h: 'c',
  ...(staticDemo ? { js: 'typescript', jsx: 'tsx' } : {}),
  ts: 'typescript',
  mts: 'typescript',
  cts: 'typescript',
  tsx: 'tsx',
  go: 'go',
  py: 'python',
  zig: 'zig',
  k: 'ael',
};

/** The grammar for a file by extension; undefined means plain lines. */
export const grammarOf = (file: string): Grammar | undefined =>
  BY_EXTENSION[file.slice(file.lastIndexOf('.') + 1)];

/**
 * One Zed-compatible theme in palette mode: every colour names a theme token and is emitted as
 * `var(--ael-<token>)`, so the same tokens serve light and dark and follow `data-theme` without
 * re-highlighting. Status colours stay out of code: emphasis is by tone, weight and italics.
 */
const SNIPPET_THEME: Theme = {
  name: 'ael',
  appearance: 'light',
  cssVariables: { prefix: '--ael-', defaults: { foreground: 'var(--ael-ink)' } },
  style: {
    foreground: 'ink',
    background: 'ground',
    syntax: {
      comment: { color: 'tertiary', font_style: 'italic' },
      keyword: { color: 'ink', font_weight: 600 },
      string: 'secondary',
      number: 'secondary',
      boolean: 'secondary',
      constant: 'secondary',
      attribute: 'secondary',
      preproc: 'secondary',
      operator: 'secondary',
      punctuation: 'secondary',
      type: 'ink',
      function: 'ink',
    },
  },
};

const highlighters = new Map<keyof typeof GRAMMARS, Promise<RegisteredHighlighter>>();

function highlighter(grammar: keyof typeof GRAMMARS): Promise<RegisteredHighlighter> {
  let pending = highlighters.get(grammar);
  if (pending === undefined) {
    pending = Promise.all([import('@pierre/highlights/core'), GRAMMARS[grammar]()])
      .then(([core, lang]) =>
        core.createHighlighter({ langs: [lang.default], themes: [SNIPPET_THEME] }),
      )
      .catch((err) => {
        highlighters.delete(grammar);
        throw err;
      });
    highlighters.set(grammar, pending);
  }
  return pending;
}

/** Tokens per line of `code`. */
export async function tokenize(grammar: Grammar, code: string): Promise<ThemedToken[][]> {
  if (grammar === 'ael') return tokenizeAel(code);
  const h = await highlighter(grammar);
  return h.codeToTokens(code, { lang: grammar, theme: SNIPPET_THEME.name }).tokens;
}
