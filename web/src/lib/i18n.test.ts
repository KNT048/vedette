import { describe, expect, it } from 'vitest'

// The product is English only. There is no vi folder any more; no string in en has Vietnamese diacritics.
const en = import.meta.glob<{ default: Record<string, unknown> }>('../locales/en/*.json', { eager: true })
const vi = import.meta.glob('../locales/vi/*.json')
const VI = /[ăâđêôơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ]/i
function strings(o: unknown, p = ''): [string, string][] {
  if (typeof o === 'string') return [[p, o]]
  if (o && typeof o === 'object') return Object.entries(o).flatMap(([k, v]) => strings(v, p ? `${p}.${k}` : k))
  return []
}

describe('i18n (English only)', () => {
  it('no Vietnamese locale files remain', () => {
    expect(Object.keys(vi)).toEqual([])
  })
  for (const [file, mod] of Object.entries(en)) {
    it(`${file.split('/').pop()} has no Vietnamese text`, () => {
      expect(strings(mod.default).filter(([, s]) => VI.test(s)).map(([k, s]) => `${k}: ${s}`)).toEqual([])
    })
  }
})

describe('numbers in sentences', () => {
  it('a count is written with thousands separators whether or not its placeholder asks; other numbers only when asked', async () => {
    const { default: i18n, loadNamespaces } = await import('./i18n')
    await loadNamespaces(['feeds', 'findings'])
    // the plural's count, with no ", number" in the string
    expect(i18n.t('feeds:home.clears', { count: 1337 })).toBe('It clears 1,337 CVEs')
    expect(i18n.t('feeds:home.clearsOf', { cleared: 1337, count: 1338 })).toBe('It clears 1,337 of its 1,338 CVEs')
    // another placeholder that asks for it, given a number or a numeric string; a string that is not a number is kept as it is
    expect(i18n.t('findings:byFix.rest.leadOf', { cleared: 1200, total: '1338', parts: 'x' })).toBe('This update clears 1,200 of 1,338. Not known to be fixed by it: x.')
    expect(i18n.t('findings:open.fixesShown', { shown: '1,000', total: 'many' })).toBe('1,000 of many fixes')
    // a number that is not a count and not asked for stays as it is (a port, a year)
    expect(i18n.t('findings:mitigate.watch', { ports: 3389 })).toBe('Vedette will tell you if port 3389 answers again.')
  })
})

describe('placeholder formats', () => {
  // numberFormatter replaces i18next's built-in formatter: it knows `number` only, so a `{{d, datetime}}`, `, list`, `, currency` or
  // `, number(…)` would print the raw value. Format such a value in code (lib/format) and pass the text instead.
  it('every format a string names is `number`', () => {
    const other = Object.entries(en).flatMap(([file, mod]) => strings(mod.default)
      .flatMap(([k, s]) => [...s.matchAll(/\{\{-?\s*[\w.]+\s*,\s*([^}]*)\}\}/g)].map((m) => [file.split('/').pop(), k, m[1]!.trim()] as const)))
      .filter(([, , f]) => f !== 'number')
    expect(other.map(([f, k, fmt]) => `${f} ${k}: ${fmt}`)).toEqual([])
  })
})
