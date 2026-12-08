// An empty list keeps its toolbar (docs/UI.md §5, §6): the search, the filters and the list's actions stay where they are, and only
// the table's place shows the empty state (DataTable `empty={<EmptyState …/>}`). A page that draws an EmptyState INSTEAD of its
// DataTable hides all of them the moment the last row goes (the search box and the kind filter of a list vanished when it had no
// rows). This guard reads every non-test .tsx under features/, components/ and app/ and fails on an <EmptyState> that is
//   1. the other branch of a condition whose branch is a DataTable (`rows.length ? <DataTable …/> : <EmptyState …/>`, or the
//      reverse, the DataTable possibly inside a fragment), or
//   2. returned early by a component that goes on to return a DataTable (`if (!rows.length) return <EmptyState …/>`), or
//   3. a DataTable drawn only when it has rows: `rows.length > 0 && <DataTable …/>`, or either branch of a condition on a count
//      (`rows.length ? <DataTable …/> : <Card><EmptyState …/></Card>`), whatever the other branch holds.
// A DataTable the server pages (`server=`) is skipped: its search and filters are the page's own ListToolbar, drawn above the
// query, so they stay. A named exception is listed in ALLOWED with its reason and the number of hits it covers.
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = resolve(process.cwd(), 'src') // vitest runs from web/
const ROOTS = ['features', 'components', 'app']

/** Named exceptions: file, the number of hits it covers, and why the list is not drawn when it has no row. */
const ALLOWED: { file: string; count: number; why: string }[] = [
  { file: 'features/core/UpdatesSection.tsx', count: 1, why: 'the managed packages come from the running release\'s signed manifest; a build without a release has no such list at all' },
  { file: 'features/core/ConnectionsSection.tsx', count: 1, why: 'no connection at all: one empty state with its one action (Add connection); the list and its search come with the first connection' },
  { file: 'features/notify/IncidentsPage.tsx', count: 1, why: 'the Open view with no filter on and nothing open: one calm empty state with the ways out (resolved incidents, kinds left out); any filter or the Resolved view keeps the list and its toolbar' },
  { file: 'features/feeds/ParserEditor.tsx', count: 1, why: 'the preview of one parse: no record is the answer to the test, not an empty list to search' },
]

/** The index after the `>` that ends the opening tag starting at `at` (a type argument, braces and strings inside it skipped). */
function openEnd(text: string, at: number): number {
  let i = at + 1
  while (i < text.length && /[\w.]/.test(text[i]!)) i++
  if (text[i] === '<') { // <DataTable<Feed> …>
    let d = 0
    for (; i < text.length; i++) { if (text[i] === '<') d++; else if (text[i] === '>' && --d === 0) { i++; break } }
  }
  let depth = 0
  let quote = ''
  for (; i < text.length; i++) {
    const c = text[i]
    if (quote) { if (c === quote && text[i - 1] !== '\\') quote = ''; continue }
    if (c === '{') depth++
    else if (c === '}') depth--
    else if (c === '"' || c === "'" || (depth > 0 && c === '`')) quote = c
    else if (c === '>' && depth === 0) return i + 1
  }
  return text.length
}

/** The index after the element starting at `at`: its self-closing tag, or its closing tag (the same name nested is counted). */
function elementEnd(text: string, at: number): number {
  const name = /^<([\w.]+)/.exec(text.slice(at))![1]!
  const open = openEnd(text, at)
  if (text[open - 2] === '/') return open
  let depth = 1
  const re = new RegExp(`<${name}(?=[\\s>/])|</${name}>`, 'g')
  re.lastIndex = open
  for (let m = re.exec(text); m; m = re.exec(text)) {
    if (m[0].startsWith('</')) { if (--depth === 0) return m.index + m[0].length } else if (text[openEnd(text, m.index) - 2] !== '/') depth++
  }
  return text.length
}

/** The index after the bracket that closes the one at `at` (strings skipped). */
function closing(text: string, at: number): number {
  const pair: Record<string, string> = { '(': ')', '{': '}' }
  const stack = [pair[text[at]!]!]
  let quote = ''
  for (let i = at + 1; i < text.length; i++) {
    const c = text[i]!
    if (quote) { if (c === quote && text[i - 1] !== '\\') quote = ''; continue }
    if (c === '"' || c === "'" || c === '`') quote = c
    else if (c in pair) stack.push(pair[c]!)
    else if (c === stack.at(-1)) { stack.pop(); if (!stack.length) return i + 1 }
  }
  return text.length
}

/** The client-paged DataTables of a piece of source (a server-paged one keeps the page's own toolbar above the query). */
const clientTables = (text: string) => [...text.matchAll(/<DataTable(?=[\s<>])/g)].filter((m) => !/\bserver=/.test(text.slice(m.index, openEnd(text, m.index))))

/** The condition a JSX expression at `at` is drawn under (`cond && …`, `cond ? … : …`, either branch), or '' when it has none. */
function conditionOf(text: string, at: number): string {
  let i = at - 1
  const skipBack = () => { while (i >= 0 && /[\s(]/.test(text[i]!)) i-- }
  skipBack()
  if (text.slice(i - 1, i + 1) === '&&') { i -= 2 } else if (text[i] === '?') { i-- } else if (text[i] === ':') {
    // the else branch: walk back over the then branch to its `?`
    let depth = 0
    for (i--; i >= 0; i--) {
      const c = text[i]!
      if (c === ')' || c === '}' || c === ']') depth++
      else if (c === '(' || c === '{' || c === '[') { if (depth === 0) return ''; depth-- } else if (c === '?' && depth === 0 && text[i + 1] !== '.' && text[i - 1] !== '?') break
    }
    if (i < 0) return ''
    i--
  } else return ''
  // the condition: back to the bracket that opens the expression
  const end = i + 1
  let depth = 0
  for (; i >= 0; i--) {
    const c = text[i]!
    if (c === ')' || c === '}' || c === ']') depth++
    else if (c === '(' || c === '{' || c === '[') { if (depth === 0) break; depth-- }
  }
  return text.slice(i + 1, end)
}

/** The lines of each client-paged DataTable drawn only when it has rows (rule 3). */
export function listUnderCount(text: string): number[] {
  return clientTables(text).filter((m) => /\.length\b|\btotal\b|\bcount\b/.test(conditionOf(text, m.index))).map((m) => text.slice(0, m.index).split('\n').length)
}

/** The lines of each EmptyState drawn instead of a DataTable (the rule at the top of this file). */
export function emptyInsteadOfList(text: string): number[] {
  const out: number[] = []
  for (const m of text.matchAll(/<EmptyState(?=[\s>/])/g)) {
    const start = m.index
    const end = elementEnd(text, start)
    const before = text.slice(0, start)
    const after = text.slice(end)
    let hit = false
    // the branch after it: `) : (` … `)` or `: <DataTable`
    const next = /^\s*\)?\s*:\s*/.exec(after)
    if (next) {
      const at = end + next[0].length
      const branch = text[at] === '(' ? text.slice(at, closing(text, at)) : text.slice(at, text[at] === '<' ? elementEnd(text, at) : at)
      hit = clientTables(branch).length > 0
    }
    // the branch before it: `<DataTable …/> : <EmptyState` (the table may be wrapped in `( … )`)
    const prev = /\/>\s*\)?\s*:\s*\(?\s*$/.exec(before)
    if (!hit && prev) {
      const tag = before.lastIndexOf('<DataTable')
      hit = tag >= 0 && openEnd(text, tag) === prev.index + 2 && clientTables(text.slice(tag, prev.index + 2)).length > 0
    }
    // an early return: `return <EmptyState`, `return (<EmptyState`, `return <>{x}<EmptyState`, and the same component returns a table later
    if (!hit && /\breturn\s*\(?\s*(?:<>\s*(?:\{[^{}]*\}\s*)*)?$/.test(before)) {
      const rest = after.slice(0, after.search(/\n(?:export |function |const \w+ = (?:memo\()?(?:function|\())|$/))
      hit = clientTables(rest).length > 0
    }
    if (hit) out.push(before.split('\n').length)
  }
  return out
}

function sources() {
  return ROOTS.flatMap((root) => readdirSync(join(SRC, root), { recursive: true, encoding: 'utf8' })
    .filter((f) => /\.tsx$/.test(f) && !/\.test\.tsx$/.test(f))
    .map((f) => ({ file: relative(SRC, join(SRC, root, f)).split('\\').join('/'), text: readFileSync(join(SRC, root, f), 'utf8') })))
}

describe('empty list guard', () => {
  it('finds an empty state drawn instead of a list, in each shape', () => {
    const t = (s: string) => emptyInsteadOfList(s).length
    expect(t(`{rows.length ? <DataTable data={rows} columns={c} /> : <EmptyState title="None" />}`)).toBe(1)
    expect(t(`{rows.length ? (\n  <DataTable<Row> data={rows} columns={c}\n    mobileRow={(r) => <b>{r.x}</b>} />\n) : <EmptyState title="None">x</EmptyState>}`)).toBe(1)
    expect(t(`{rows.length === 0 ? (\n  <EmptyState title="None" action={<Button>Add</Button>}>x</EmptyState>\n) : (\n  <>\n    <p>n</p>\n    <DataTable data={rows} columns={c} />\n  </>\n)}`)).toBe(1)
    expect(t(`function Hits() {\n  if (items.length === 0) return (\n    <EmptyState title="None" />\n  )\n  return <DataTable data={items} columns={c} />\n}`)).toBe(1)
    expect(t(`function Sw() {\n  if (!list.length) return <>{osBox}<EmptyState title="None">x</EmptyState></>\n  return <DataTable data={list} columns={c} />\n}`)).toBe(1)
    const u = (s: string) => listUnderCount(s).length
    expect(u(`{rows.length > 0 && <DataTable data={rows} columns={c} />}`)).toBe(1)
    expect(u(`{rows.length ? <DataTable data={rows} columns={c} /> : <Card><EmptyState title="None" /></Card>}`)).toBe(1)
    expect(u(`{rows.length === 0 ? (\n  <Card><EmptyState title="None" /></Card>\n) : (\n  <DataTable data={rows} columns={c} />\n)}`)).toBe(1)
    expect(u(`{open ? <DataTable data={rows} columns={c} /> : null}`)).toBe(0)
    expect(u(`<DataTable data={rows} columns={c} empty={<EmptyState title="None" />} />`)).toBe(0)
    // the right way, a server-paged list under the page's toolbar, and an empty state that is not a list's
    expect(t(`<DataTable data={rows} columns={c} empty={<EmptyState title="None" />} />`)).toBe(0)
    expect(t(`{d.total === 0 && !q ? <EmptyState title="None" /> : (\n  <DataTable data={d.items} columns={c} server={{ total: d.total, list }} />\n)}`)).toBe(0)
    expect(t(`function Page() {\n  if (error) return <EmptyState title="Not found" />\n  return <Card>x</Card>\n}\nfunction List() {\n  return <DataTable data={rows} columns={c} />\n}`)).toBe(0)
  })

  it('no list trades its toolbar for an empty state (named exceptions in ALLOWED)', () => {
    const found = new Map<string, number[]>()
    for (const { file, text } of sources()) {
      const lines = [...emptyInsteadOfList(text), ...listUnderCount(text)]
      if (lines.length) found.set(file, lines)
    }
    const allowed = new Map(ALLOWED.map((a) => [a.file, a.count]))
    const bad = [...found].filter(([file, lines]) => allowed.get(file) !== lines.length).map(([file, lines]) => `${file}:${lines.join(',')}`)
    const stale = ALLOWED.filter((a) => !found.has(a.file)).map((a) => a.file)
    expect(bad, 'pass the EmptyState as the DataTable\'s `empty` so the search, filters and actions stay').toEqual([])
    expect(stale, 'ALLOWED entries that no longer match: remove them').toEqual([])
  })
})
