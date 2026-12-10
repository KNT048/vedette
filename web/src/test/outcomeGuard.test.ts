// After an action the app says what came of it, not what it hopes will happen. A success sentence written before the result is
// known ("Saved. Vedette checks the device again.", "Findings are matched again.", "this list updates in a moment") ends the action
// with no result: the person never learns whether anything changed. This guard reads every non-test .ts/.tsx under features/ and
// components/, finds the success copy (the text of `toast.success(…)`, `toast.info(…)`, `toast.message(…)` and `toast(…)`, of a
// dialog's `done` as a prop, an object field or a local `done` function, and of a switch's `saved`), resolves its t() keys in
// src/locales/en/*.json (a template key such as t(`a.${x}Done`) as a pattern), and fails when such copy promises a later check
// instead of a result. A named exception is listed in ALLOWED with its reason; each must still be used.
// What it does not see: copy reached through a name defined elsewhere (a helper in another file that returns the sentence, a
// variable passed in), a key built from a variable alone (t(key)), a status line drawn in JSX rather than said after the action, and
// toast.warning/toast.error, which carry failures and partial results.
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = resolve(process.cwd(), 'src') // vitest runs from web/

/** Copy that promises a later check instead of saying a result. */
export const PROMISE = /\bchecks? [^.]*\bagain\b|\bmatched again\b|\bin a moment\b/i

/** The named exceptions, by locale key: success copy whose write does not return what came of it yet. */
const ALLOWED: { key: string; why: string }[] = [
  { key: 'inventory:software.edited', why: 'a version typed on the device page: the write returns no match result yet, the findings list updates on its own' },
  { key: 'inventory:software.editedNone', why: 'the same write, the version removed' },
  { key: 'inventory:software.editedPkg', why: 'the same write, the package release typed' },
  { key: 'inventory:software.editedPkgNone', why: 'the same write, the package release removed' },
]

type Locale = Map<string, string>

/** Every English string by "ns:key" (nested objects joined by dots). */
function locale(): Locale {
  const out: Locale = new Map()
  const dir = join(SRC, 'locales', 'en')
  const flatten = (ns: string, o: unknown, path: string[]) => {
    if (typeof o === 'string') out.set(`${ns}:${path.join('.')}`, o)
    else if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) flatten(ns, v, [...path, k])
  }
  for (const f of readdirSync(dir).filter((f) => f.endsWith('.json'))) flatten(f.replace(/\.json$/, ''), JSON.parse(readFileSync(join(dir, f), 'utf8')), [])
  return out
}

function sources() {
  return ['features', 'components'].flatMap((root) => readdirSync(join(SRC, root), { recursive: true, encoding: 'utf8' })
    .filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f) && !/mocks|Mock\.ts$/i.test(f))
    .map((f) => ({ file: relative(SRC, join(SRC, root, f)).split('\\').join('/'), text: readFileSync(join(SRC, root, f), 'utf8') })))
}

/** The index of the bracket that closes the one at `open` (strings skipped). */
function closeOf(text: string, open: number): number {
  let depth = 0
  let quote = ''
  for (let i = open; i < text.length; i++) {
    const c = text[i]
    if (quote) { if (c === quote && text[i - 1] !== '\\') quote = ''; continue }
    if (c === '"' || c === "'" || c === '`') quote = c
    else if (c === '(' || c === '{' || c === '[') depth++
    else if (c === ')' || c === '}' || c === ']') { depth--; if (depth === 0) return i }
  }
  return text.length
}

/** The success copy of a file: the text inside `toast.success(…)`, `done={…}`, `done: …` and `saved={…}`. */
export function successSpans(text: string): string[] {
  const spans: string[] = []
  for (const m of text.matchAll(/\btoast(?:\.(?:success|info|message))?\(|\b(?:done|saved)=\{/g)) {
    const open = m.index + m[0].length - 1
    spans.push(text.slice(open, closeOf(text, open) + 1))
  }
  // a local `done` function (what a dialog says from the server's answer), its whole body
  for (const m of text.matchAll(/\b(?:const|function) done\b[^\n]*?(?:=>|\{)/g)) {
    const open = text.indexOf('{', m.index + m[0].length - 2)
    spans.push(open < 0 ? text.slice(m.index, text.indexOf('\n', m.index)) : text.slice(m.index, closeOf(text, open) + 1))
  }
  // an object's `done:` (an Undo's sentence), up to the end of its value
  for (const m of text.matchAll(/\bdone: /g)) spans.push(text.slice(m.index, text.indexOf('\n', m.index)).split(/,\s*\w+:/)[0]!)
  return spans
}

/** The locale keys a span names: t('ns:key'), t('key') in the file's namespaces, t(`key.${x}`) as a pattern. */
export function keysOf(span: string, namespaces: string[], all: Locale): string[] {
  const out = new Set<string>()
  for (const m of span.matchAll(/\bt\((['`])([^'`]+)\1/g)) {
    const raw = m[2]!
    const [ns, key] = raw.includes(':') ? [[raw.slice(0, raw.indexOf(':'))], raw.slice(raw.indexOf(':') + 1)] : [namespaces, raw]
    const pattern = new RegExp(`^(?:${ns.join('|')}):${key.replace(/[.*+?^()|[\]\\]/g, '\\$&').replace(/\$\{[^}]*\}/g, '[\\w.]+')}(?:_(?:zero|one|two|few|many|other))?$`)
    for (const k of all.keys()) if (pattern.test(k)) out.add(k.replace(/_(?:zero|one|two|few|many|other)$/, ''))
  }
  return [...out]
}

/** The namespaces a file's bare keys are read in: its useTranslation('ns') calls, and common. */
const namespacesOf = (text: string) => [...new Set([...[...text.matchAll(/useTranslation\('([\w-]+)'\)/g)].map((m) => m[1]!), 'common'])]

/** What success copy in the sources promises a later check: the locale keys, and literal sentences by file. */
function promises(all: Locale) {
  const keys = new Map<string, string[]>()
  const literals: string[] = []
  for (const { file, text } of sources()) {
    for (const span of successSpans(text)) {
      for (const k of keysOf(span, namespacesOf(text), all)) {
        const hit = [...all].some(([key, v]) => key.replace(/_(?:zero|one|two|few|many|other)$/, '') === k && PROMISE.test(v))
        if (hit) keys.set(k, [...(keys.get(k) ?? []), file])
      }
      for (const m of span.matchAll(/(['"])([^'"\n]{12,})\1/g)) if (PROMISE.test(m[2]!)) literals.push(`${file}: ${m[2]}`)
    }
  }
  return { keys, literals }
}

describe('outcome guard', () => {
  const all = locale()
  const found = promises(all)

  it('reads the locales and the sources', () => {
    expect(all.size).toBeGreaterThan(3000)
    expect(sources().length).toBeGreaterThan(200)
  })

  it('success copy says what happened, not that Vedette checks again later', () => {
    const bad = [...found.keys.keys()].filter((k) => !ALLOWED.some((a) => a.key === k)).map((k) => `${k} (${found.keys.get(k)!.join(', ')}): ${all.get(k) ?? all.get(`${k}_other`)}`)
    expect(bad, 'say the result the write returned (or keep the dialog open on it), or add a named exception with its reason').toEqual([])
    expect(found.literals).toEqual([])
  })

  it('every exception says why and is still used', () => {
    expect(ALLOWED.filter((a) => !a.why || !found.keys.has(a.key)).map((a) => a.key)).toEqual([])
  })

  it('finds the success copy of toasts, dialogs and switches, and leaves the rest', () => {
    const loc: Locale = new Map([['x:a.saved', 'Saved. Vedette checks {{device}} again.'], ['x:a.done_one', 'Removed {{count}}.'], ['x:a.done_other', 'Removed {{count}}.'], ['x:b.info', 'Vedette checks it again every day.']])
    const spans = successSpans(`toast.success(t('a.saved', { device }))\n<AskDialog done={t(\`a.\${k}\`)} />\n<Switch saved={(v) => t('x:a.done')} />\nconst u = { label: 'Undo', done: t('a.saved'), run }\n<p>{t('b.info')}</p>\ntoast.info(t('a.saved'))\ntoast(t('a.done'))\nconst done = (res: R): AskDone => {\n  if (res.n) return t('a.saved')\n  return { tone: 'warn', text: t('a.done') }\n}\ntoast.error(t('b.info'))`)
    expect(spans).toHaveLength(7)
    expect(spans.flatMap((s) => keysOf(s, ['x'], loc)).sort()).toEqual(['x:a.done', 'x:a.done', 'x:a.done', 'x:a.done', 'x:a.saved', 'x:a.saved', 'x:a.saved', 'x:a.saved', 'x:a.saved'].sort())
    expect(PROMISE.test(loc.get('x:a.saved')!)).toBe(true)
    expect(PROMISE.test('Recorded: CVE-2026-1 doesn\'t affect OpenSSH on core-1.')).toBe(false)
    expect(PROMISE.test('Findings are matched again.')).toBe(true)
    expect(PROMISE.test('This list updates in a moment.')).toBe(true)
  })
})
