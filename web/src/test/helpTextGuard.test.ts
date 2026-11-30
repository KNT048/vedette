// No page writes its own help paragraph (docs/UI.md §9): a section, tab, dialog, form, field or empty state shows a title and at
// most one short line; how it works, why, examples and edge cases sit behind an ⓘ (InfoTip, or the `info` prop of PageHeader,
// Section, Card, Notice, DialogContent, Field, EmptyState). This guard reads every non-test .tsx under features/, components/ and
// app/ and resolves each t('key') (the namespace from the file's `const { t } = useTranslation(…)` above it, or 'ns:key') that is
// shown as page text:
//  - inside a muted paragraph, <p className="…text-muted…">…</p> (also a cn(…) class), conditional keys included;
//  - the visible line of an <InfoLine> (its children);
//  - in a `description=` or `meta=` prop (PageHeader, Section, DialogContent and the like draw it under the title).
// It fails when the English string is longer than LIMIT words. Text inside an InfoTip or an `info=` prop is never read: that is
// where the long text goes. A place that must show the whole text (a confirm that states what is lost, terms the user accepts)
// is a named exception: a `help-text: <reason>` comment on its line or one of the two lines above, and an ALLOWED entry with the
// same file, key and the number of places it covers; any other number fails, so a copy elsewhere needs its own review.
// Known limits: a key built at run time (t(`a.${x}`)), text passed through another prop or a child component are not read.
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = resolve(process.cwd(), 'src') // vitest runs from web/
const ROOTS = ['features', 'components', 'app']
/** The visible line is about 12 words (UI.md §9); a line over this is a paragraph of help. */
const LIMIT = 25

/** The named exceptions: file, the key as written, how many places it covers, and why the whole text stays on screen. */
const ALLOWED: { file: string; key: string; count: number; why: string }[] = [
  { file: 'features/reports/PdplDocument.tsx', key: 'doc.pdpl.obligationsIntro', count: 1, why: 'a printed report: paper has no info icon, the text is the document' },
  { file: 'features/reports/PdplDocument.tsx', key: 'doc.pdpl.regimeNote', count: 1, why: 'a printed report: paper has no info icon, the text is the document' },
]

const LOCALES = join(SRC, 'locales/en')
const words: Record<string, unknown> = Object.fromEntries(readdirSync(LOCALES).filter((f) => f.endsWith('.json'))
  .map((f) => [f.replace(/\.json$/, ''), JSON.parse(readFileSync(join(LOCALES, f), 'utf8'))]))

/** The English text of a key ('ns:a.b', or 'a.b' looked up in the namespaces of the file's t in order); a plural reads its _other form. */
function english(key: string, own: string[]): string | null {
  const [list, path] = key.includes(':') ? [[key.slice(0, key.indexOf(':'))], key.slice(key.indexOf(':') + 1)] : [own, key]
  for (const ns of list) {
    const at = (p: string) => p.split('.').reduce<unknown>((o, k) => (o && typeof o === 'object' ? (o as Record<string, unknown>)[k] : undefined), words[ns])
    const v = at(path) ?? at(`${path}_other`)
    if (typeof v === 'string') return v
  }
  return null
}

/** Words as read: markup tags (<1>, <strong>) dropped, a {{value}} counts as one word. */
export const wordCount = (s: string) => s.replace(/<\/?\w+\s*\/?>/g, ' ').replace(/\{\{[^}]*\}\}/g, 'x').split(/\s+/).filter(Boolean).length

function sources() {
  return ROOTS.flatMap((root) => readdirSync(join(SRC, root), { recursive: true, encoding: 'utf8' })
    .filter((f) => /\.tsx$/.test(f) && !/\.test\.tsx$/.test(f))
    .map((f) => ({ file: relative(SRC, join(SRC, root, f)).split('\\').join('/'), text: readFileSync(join(SRC, root, f), 'utf8') })))
}

/** The index of the `>` that ends the opening tag starting at `at` (braces and strings inside it skipped). */
function openEnd(text: string, at: number): number {
  let depth = 0
  let quote = ''
  for (let i = at + 1; i < text.length; i++) {
    const c = text[i]
    if (quote) { if (c === quote && text[i - 1] !== '\\') quote = ''; continue }
    if (c === '{') depth++
    else if (c === '}') depth--
    else if (c === '"' || c === "'" || (depth > 0 && c === '`')) quote = c
    else if (c === '>' && depth === 0) return i
  }
  return text.length
}

/** The index just past the `}` that closes the `{` at `at`. */
function braceEnd(text: string, at: number): number {
  let depth = 0
  let quote = ''
  for (let i = at; i < text.length; i++) {
    const c = text[i]
    if (quote) { if (c === quote && text[i - 1] !== '\\') quote = ''; continue }
    if (c === '/' && text[i + 1] === '/') { i = text.indexOf('\n', i); if (i < 0) break; continue } // a comment's "device's" is no string
    if (c === '/' && text[i + 1] === '*') { i = text.indexOf('*/', i); if (i < 0) break; continue }
    if (c === '{') depth++
    else if (c === '}') { if (--depth === 0) return i + 1 }
    else if (c === '"' || c === "'" || c === '`') quote = c
  }
  return text.length
}

/** Text between `from` and `to` with every <InfoTip>…</InfoTip> and `info={…}` blanked (same length, so offsets keep). */
function withoutInfo(text: string): string {
  let out = text.replace(/<InfoTip\b[\s\S]*?<\/InfoTip>/g, (m) => m.replace(/[^\n]/g, ' '))
  for (const m of out.matchAll(/\binfo=\{/g)) {
    const end = braceEnd(out, m.index + 5)
    out = out.slice(0, m.index) + out.slice(m.index, end).replace(/[^\n]/g, ' ') + out.slice(end)
  }
  return out
}

/** The namespaces of the `t` in scope at `at`: the nearest `const { t } = useTranslation(…)` above it. */
function namespaces(text: string, at: number): string[] {
  let found: string[] = ['common']
  for (const m of text.matchAll(/\{\s*t\s*[,}][^=]*=\s*useTranslation\(([^)]*)\)/g)) {
    if (m.index > at && found.length) break
    found = [...m[1]!.matchAll(/'([\w-]+)'/g)].map((n) => n[1]!)
    if (!found.length) found = ['common']
  }
  return found
}

type Hit = { file: string; line: number; key: string; where: string; words: number; marked: boolean }

const KEY = /(?<![\w.])t\(\s*'([\w.:-]+)'|\bi18nKey=["']([\w.:-]+)["']/g

function scan(files: { file: string; text: string }[]): Hit[] {
  const hits: Hit[] = []
  for (const { file, text: raw } of files) {
    const text = withoutInfo(raw)
    const lines = raw.split('\n')
    const regions: { from: number; to: number; where: string }[] = []
    for (const m of text.matchAll(/<p(?=[\s>])/g)) {
      const close = openEnd(text, m.index)
      const head = text.slice(m.index, close)
      if (head.endsWith('/') || !/\bclassName=[\s\S]*\btext-muted\b/.test(head)) continue
      const end = text.indexOf('</p>', close)
      if (end > 0) regions.push({ from: close, to: end, where: 'muted paragraph' })
    }
    for (const m of text.matchAll(/<InfoLine(?=[\s>])/g)) {
      const close = openEnd(text, m.index)
      const end = text.indexOf('</InfoLine>', close)
      if (end > 0) regions.push({ from: close, to: end, where: 'info line' })
    }
    for (const m of text.matchAll(/\s(description|meta)=\{/g)) {
      const open = m.index + m[0].length - 1
      regions.push({ from: open, to: braceEnd(text, open), where: `${m[1]}=` })
    }
    const seen = new Set<number>() // a paragraph inside a meta={…} is one place
    for (const r of regions) {
      for (const k of text.slice(r.from, r.to).matchAll(KEY)) {
        const at = r.from + k.index
        if (seen.has(at)) continue
        seen.add(at)
        const key = (k[1] ?? k[2])!
        const en = english(key, namespaces(text, at))
        if (en === null) continue
        const n = wordCount(en)
        if (n <= LIMIT) continue
        const line = text.slice(0, at).split('\n').length
        const marked = lines.slice(Math.max(0, line - 3), line).some((l) => l.includes('help-text:'))
        hits.push({ file, line, key, where: r.where, words: n, marked })
      }
    }
  }
  return hits
}

const covers = (a: (typeof ALLOWED)[number], h: Hit) => a.file === h.file && a.key === h.key
const allowedHit = (h: Hit) => ALLOWED.some((a) => covers(a, h))

describe('help text guard: a page shows one short line, the help sits behind ⓘ', () => {
  const files = sources()
  const hits = scan(files)

  it('reads the app sources', () => {
    expect(files.length).toBeGreaterThan(200)
  })

  it(`no muted paragraph, description or meta shows more than ${LIMIT} words`, () => {
    const bad = hits.filter((h) => !allowedHit(h)).map((h) => `${h.file}:${h.line} ${h.where} ${h.key} (${h.words} words)`)
    expect(bad, `Help paragraphs on the page: show one short line (about 12 words) and move the text behind an ⓘ (the info prop or <InfoTip>), or add a named exception (a help-text: comment and an ALLOWED entry):\n${bad.join('\n')}`).toEqual([])
  })

  it('every exception says why (a help-text: comment) and covers exactly what it names', () => {
    expect(hits.filter((h) => allowedHit(h) && !h.marked).map((h) => `${h.file}:${h.line}: add a // help-text: <reason> comment`)).toEqual([])
    const off = ALLOWED.map((a) => ({ a, n: hits.filter((h) => covers(a, h)).length })).filter(({ a, n }) => n !== a.count)
      .map(({ a, n }) => `${a.file} ${a.key}: covers ${n} places, the entry says ${a.count}`)
    expect(off, 'ALLOWED entries must cover exactly the places they name: a new copy needs its own review, an unused entry goes').toEqual([])
  })

  it('catches what it must and leaves what it may', () => {
    const long = 'inventory:pending.seenBody' // a long English string (over the limit)
    expect(english(long, [])).not.toBeNull()
    expect(wordCount(english(long, [])!)).toBeGreaterThan(LIMIT)
    const one = (src: string) => scan([{ file: 'x.tsx', text: src }]).map((h) => `${h.where} ${h.key}`)
    // caught: a muted paragraph (own namespace, a cn() class, a conditional), a description and a meta prop
    expect(one(`const { t } = useTranslation('inventory')\n<p className="text-meta text-muted">{t('pending.seenBody')}</p>`)).toEqual(['muted paragraph pending.seenBody'])
    expect(one(`const { t } = useTranslation(['scan', 'inventory'])\n<p className={cn('text-muted', x && 'mt-2')}>{x ? t('none') : t('pending.seenBody')}</p>`)).toEqual(['muted paragraph pending.seenBody'])
    expect(one(`<DialogContent title={t('x')} description={t('${long}')}>`)).toEqual([`description= ${long}`])
    expect(one(`<PageHeader title={t('x')} meta={<span>{t('${long}')}</span>} />`)).toEqual([`meta= ${long}`])
    expect(one(`<p className="text-muted"><Trans i18nKey="${long}" /></p>`)).toEqual([`muted paragraph ${long}`])
    expect(one(`<InfoLine topic="x" info={t('y')}>{t('${long}')}</InfoLine>`)).toEqual([`info line ${long}`])
    // left: behind an ⓘ, a short line, a paragraph that is not muted, a key of another t
    expect(one(`<Section title={t('x')} info={<p className="text-muted">{t('${long}')}</p>}>`)).toEqual([])
    expect(one(`<InfoLine className="text-muted" topic="x" info={t('${long}')}>{t('x')}</InfoLine>`)).toEqual([])
    expect(one(`<p className="text-muted">{t('x')}<InfoTip topic="x"><p className="text-muted">{t('${long}')}</p></InfoTip></p>`)).toEqual([])
    expect(one(`const { t } = useTranslation('inventory')\n<p className="text-muted">{t('pending.seen')}</p>`)).toEqual([])
    expect(one(`<p className="text-ink">{t('${long}')}</p>`)).toEqual([])
    expect(one(`<p className="text-muted">{tc('${long}')}</p>`)).toEqual([])
    // a marked exception is still reported (the ALLOWED list decides), with its mark seen
    expect(scan([{ file: 'x.tsx', text: `// help-text: terms shown in full\n<p className="text-muted">{t('${long}')}</p>` }]).map((h) => h.marked)).toEqual([true])
  })
})
