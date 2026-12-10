// After an action the app says what came of it, not what it hopes will happen. A success sentence written before the result is
// known ("Saved. Vedette checks the device again.", "Findings are matched again.", "this list updates in a moment") ends the action
// with no result: the person never learns whether anything changed. This guard reads every non-test .ts/.tsx under features/ and
// components/, finds the success copy (the text of `toast.success(…)`, `toast.info(…)`, `toast.message(…)` and `toast(…)`, of a
// dialog's `done` as a prop, an object field or a local `done` function, and of a switch's `saved`), resolves its t() keys in
// src/locales/en/*.json (a template key such as t(`a.${x}Done`) as a pattern), and fails when such copy promises a later check
// instead of a result. A named exception is listed in ALLOWED with its reason; each must still be used.
// The write's own sentence given to the outcome words (`said: …`, useOutcomeWords) is success copy too.
// What it does not see: copy reached through a name defined elsewhere (a helper in another file that returns the sentence, a
// variable passed in), a key built from a variable alone (t(key)), a status line drawn in JSX rather than said after the action, and
// toast.warning/toast.error, which carry failures and partial results.
//
// A write that answers what came of it (`outcome`, web/src/lib/outcome.ts) cannot drop it. From the contracts, every write whose
// response declares `outcome`; in the sources, every call of such a write (api.post/patch/put/del with its path) must type its answer
// with the outcome (WithOutcome) and pass it through `follow` (web/src/lib/outcomeFollow.ts: the device page reads a pending result
// later); and every file that sends it through its hook must say it (useOutcomeWords) or hand `.outcome` on. What that does not see:
// a file that says one write's outcome and drops another's, and a hook whose result travels to another file through props.
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { allEndpoints } from '@/lib/openapi'
import { Outcome } from '@/lib/outcome'

const SRC = resolve(process.cwd(), 'src') // vitest runs from web/

/** Copy that promises a later check instead of saying a result. */
export const PROMISE = /\bchecks? [^.]*\bagain\b|\bmatched again\b|\bin a moment\b/i

/** The named exceptions, by locale key: success copy whose write does not return what came of it yet. */
const ALLOWED: { key: string; why: string }[] = []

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
  // an object's `done:` (an Undo's sentence) and the `said:` given to the outcome words, up to the end of its value
  for (const m of text.matchAll(/\b(?:done|said): /g)) spans.push(text.slice(m.index, text.indexOf('\n', m.index)).split(/,\s*(?!count\b|name\b|version\b)\w+:/)[0]!)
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

/** The writes whose answer says what came of them: method and a pattern of their path. */
export function outcomeWrites(): { method: string; path: string; re: RegExp }[] {
  // the shared Outcome (an `outcome` of another module, such as an AI hook test's, is something else)
  const shared = (x: unknown) => x === Outcome || (x as { unwrap?: () => unknown } | undefined)?.unwrap?.() === Outcome
  return allEndpoints.filter((e) => e.method !== 'get' && e.response && typeof e.response === 'object' && 'shape' in e.response
    && shared((e.response as { shape: Record<string, unknown> }).shape.outcome))
    .map((e) => ({ method: e.method, path: e.path, re: new RegExp(`^${e.path.replace(/[.*+?^()|[\]\\]/g, '\\$&').replace(/\{\w+\}/g, '[^/]+')}$`) }))
}

const VERB: Record<string, string> = { post: 'post', patch: 'patch', put: 'put', del: 'delete' }

/** Every api write call of a file: its verb, its type argument, its path (a local `const x = \`…\`` it starts with filled in, every
 *  other `${…}` one segment, the query left out), what follows the call, and where it is. */
export function writeCalls(text: string) {
  const consts = new Map([...text.matchAll(/\bconst (\w+) = `([^`]*)`/g)].map((m) => [m[1]!, m[2]!]))
  const out: { verb: string; type: string; path: string; after: string; at: number }[] = []
  for (const m of text.matchAll(/\bapi\.(post|patch|put|del)\b/g)) {
    let i = m.index + m[0].length
    let type = ''
    if (text[i] === '<') { // the type argument, nested brackets and all
      let depth = 0
      const start = i
      for (; i < text.length; i++) {
        if (text[i] === '<' || text[i] === '{') depth++
        else if ((text[i] === '>' && text[i - 1] !== '=') || text[i] === '}') { depth--; if (depth === 0) { i++; break } }
      }
      type = text.slice(start, i)
    }
    if (text[i] !== '(') continue
    const close = closeOf(text, i)
    const arg = text.slice(i + 1, close).trim().match(/^(['`])(.*?)\1/s)
    if (!arg) continue
    const path = arg[2]!.replace(/^\$\{(\w+)\}/, (_, n: string) => consts.get(n) ?? `\${${n}}`).replace(/\?.*$/, '').replace(/\$\{[^}]*\}/g, '{x}')
    out.push({ verb: VERB[m[1]!]!, type, path, after: text.slice(close + 1, close + 40), at: m.index })
  }
  return out
}

/** The hook a call is made in: the nearest `name: useMutation(` member before it, else the nearest exported use… function. */
function hookOf(text: string, at: number): { name: string; member: boolean } | null {
  const before = text.slice(0, at)
  const member = [...before.matchAll(/\n\s+(\w+): useMutation\(/g)].at(-1)
  const fn = [...before.matchAll(/export (?:const|function) (use\w+)/g)].at(-1)
  if (member && (!fn || member.index > fn.index)) {
    // a member of the hook that returns an object of mutations (useDeviceAction, useSameDevice)
    const owner = [...before.matchAll(/export function (use\w+)/g)].at(-1)
    return { name: `${owner?.[1] ?? '?'}.${member[1]}`, member: true }
  }
  return fn ? { name: fn[1]!, member: false } : null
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

  const writes = outcomeWrites()

  it('reads the writes that answer an outcome from the contracts', () => {
    const names = writes.map((w) => `${w.method} ${w.path}`)
    for (const w of ['patch /inventory/devices/{id}', 'delete /inventory/devices/{id}/software/{sid}', 'post /findings/questions/{id}/answer', 'post /findings/{id}/identity/reject', 'post /inventory/box/check']) {
      expect(names).toContain(w)
    }
  })

  it('a write that answers what came of it is typed with it and passes it through follow', () => {
    const bad: string[] = []
    let seen = 0
    for (const { file, text } of sources()) {
      for (const c of writeCalls(text)) {
        if (!writes.some((w) => w.method === c.verb && w.re.test(c.path))) continue
        seen++
        if (!/Outcome/.test(c.type)) bad.push(`${file}: api.${c.verb} ${c.path} is not typed with its outcome (WithOutcome<…>)`)
        if (!/^\.then\(follow\)/.test(c.after)) bad.push(`${file}: api.${c.verb} ${c.path} does not pass its answer through .then(follow)`)
      }
    }
    expect(seen).toBeGreaterThan(15)
    expect(bad).toEqual([])
  })

  it('every place that sends such a write says what came of it', () => {
    const all = sources()
    const hooks = new Map<string, { member: boolean; file: string }>()
    for (const { file, text } of all) {
      for (const c of writeCalls(text)) {
        if (!writes.some((w) => w.method === c.verb && w.re.test(c.path))) continue
        const h = hookOf(text, c.at)
        if (h) hooks.set(h.name, { member: h.member, file })
      }
    }
    expect(hooks.size).toBeGreaterThan(15)
    const bad: string[] = []
    for (const { file, text } of all) {
      const says = /\buseOutcomeWords\(|\.outcome\b/.test(text)
      for (const [name, h] of hooks) {
        if (file === h.file) continue
        const [owner, member] = name.split('.')
        const uses = h.member ? new RegExp(`\\b${owner}\\(`).test(text) && new RegExp(`\\.${member}\\.mutate(?:Async)?\\(`).test(text) : new RegExp(`\\b${name}\\(`).test(text)
        if (uses && !says) bad.push(`${file} sends ${name} and never says its outcome (useOutcomeWords)`)
      }
    }
    expect(bad).toEqual([])
  })

  it('reads a write call: its verb, type, path and what follows', () => {
    const calls = writeCalls("const base = `/inventory/devices/${encodeURIComponent(id)}`\nx: useMutation({ mutationFn: (sid: string) => api.del<WithOutcome<{ a: { b: 1 } }>>(`${base}/software/${encodeURIComponent(sid)}`).then(follow) }),\napi.post('/findings/questions/ignore', v)\napi.patch(`/inventory/devices/${id}?x=1`, b)")
    expect(calls.map((c) => [c.verb, c.type, c.path, c.after.startsWith('.then(follow)')])).toEqual([
      ['delete', '<WithOutcome<{ a: { b: 1 } }>>', '/inventory/devices/{x}/software/{x}', true],
      ['post', '', '/findings/questions/ignore', false],
      ['patch', '', '/inventory/devices/{x}', false],
    ])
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
