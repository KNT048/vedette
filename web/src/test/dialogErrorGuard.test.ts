// A dialog's action that fails says so in the dialog (DialogFooter error=, components/ui/dialog.tsx), not only in a toast: the toast
// leaves the screen in seconds, often while the dialog that caused it closes, and the person no longer sees what they chose.
// docs/UI.md §8. This guard reads every non-test .tsx under features/, components/ and app/ and fails on a `toast.error(` that runs
// from a dialog:
//   - inside a <DialogContent> element, or in the opening tag of a dialog component (a name that ends in Dialog or starts with
//     Confirm, such as <DeleteDialog onConfirm={…}>, which runs its action from inside);
//   - or in a local function (`const go = (…) => {…}`, `function go(…) {…}`) or a hook value (`const m = useX({ onError: … })`)
//     that such a place names (`go`, `flow.go`; `m.go.isPending` and `error={m.go}` read a mutation, not a local `go`).
// A named exception carries `dialog-toast: <reason>` on the toast's line or one of the two lines above it, and is listed in ALLOWED
// with the same file and the number of toasts it covers.
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = resolve(process.cwd(), 'src') // vitest runs from web/

/** The named exceptions: a toast that is not the failure of the dialog's own action. */
const ALLOWED: { file: string; count: number; why: string }[] = [
  { file: 'features/core/CommunitySection.tsx', count: 1, why: 'the two switches toast; the relay address dialog says its failure under the field' },
  { file: 'features/core/DataSection.tsx', count: 1, why: 'the page download buttons; the backup dialog has its own mutation of the same name' },
  { file: 'features/exposure/IssuesPanel.tsx', count: 1, why: 'Reopen from a row or the selection bar; from the issue dialog it shows in the footer' },
  { file: 'features/exposure/ScanBar.tsx', count: 1, why: 'Scan now without a confirmation dialog; the confirmation shows a refusal in its footer' },
  { file: 'features/findings/AskDialog.tsx', count: 1, why: 'Undo, in the success toast, runs after the dialog has closed' },
  { file: 'features/inventory/SnmpCard.tsx', count: 1, why: 'the result of Check now (the device did not answer), not a failed request' },
  { file: 'features/notify/ChannelsSettings.tsx', count: 3, why: 'a test send reports its result as a toast and in the row, after the dialog has closed; a row switch saves with no dialog open (after the email warning, its failure stays in that dialog)' },
  { file: 'features/notify/NewChannel.tsx', count: 2, why: 'Save and test: the test result after the dialog has closed' },
  { file: 'features/scanning/EnginesTab.tsx', count: 1, why: 'the engine switch without a dialog, or its retry after the scope dialog has saved and closed' },
]

function sources() {
  return ['features', 'components', 'app'].flatMap((root) => readdirSync(join(SRC, root), { recursive: true, encoding: 'utf8' })
    .filter((f) => /\.tsx$/.test(f) && !/\.test\.tsx$/.test(f) && !/mocks/.test(f))
    .map((f) => ({ file: relative(SRC, join(SRC, root, f)).split('\\').join('/'), text: readFileSync(join(SRC, root, f), 'utf8') })))
}

/** The index after the `>` that ends the opening tag at `at` (braces and strings inside it skipped). */
function openEnd(text: string, at: number): number {
  let depth = 0
  let quote = ''
  for (let i = at + 1; i < text.length; i++) {
    const c = text[i]
    if (quote) { if (c === quote && text[i - 1] !== '\\') quote = ''; continue }
    if (c === '{') depth++
    else if (c === '}') depth--
    else if (c === '"' || c === "'" || (depth > 0 && c === '`')) quote = c
    else if (c === '>' && depth === 0) return i + 1
  }
  return text.length
}

/** The end of a statement that starts at `at`: its closing bracket at depth 0, or the end of its line. */
function statementEnd(text: string, at: number): number {
  let depth = 0
  for (let i = at; i < text.length; i++) {
    const c = text[i]
    if (c === '{' || c === '(' || c === '[') depth++
    else if (c === '}' || c === ')' || c === ']') { depth--; if (depth < 0) return i }
    else if (c === '\n' && depth === 0 && i > at) return i
  }
  return text.length
}

/** The spans of a file from which a dialog runs its action. */
function dialogSpans(text: string): [number, number][] {
  const spans: [number, number][] = []
  for (const m of text.matchAll(/<DialogContent(?=[\s>])/g)) {
    const end = text.indexOf('</DialogContent>', m.index)
    spans.push([m.index, end < 0 ? openEnd(text, m.index) : end])
  }
  for (const m of text.matchAll(/<(\w*Dialog|Confirm\w*)(?=[\s>])/g)) {
    if (/^(Dialog|DialogContent|DialogFooter|DialogClose|DialogTrigger)$/.test(m[1]!)) continue
    spans.push([m.index, openEnd(text, m.index)])
  }
  return spans
}

/** The line numbers of the toast.error calls a dialog runs. */
export function dialogToasts(text: string): number[] {
  // local functions and hook values whose own text calls toast.error
  const named = new Map<string, number[]>()
  for (const m of text.matchAll(/(?:^|\n)\s*(?:export )?(?:const|let) (\w+) = |(?:^|\n)\s*(?:export )?(?:async )?function (\w+)\(/g)) {
    const name = (m[1] ?? m[2])!
    const body = text.slice(m.index, statementEnd(text, m.index + 1))
    const at = [...body.matchAll(/toast\.error\(/g)].map((t) => m.index + t.index)
    if (at.length) named.set(name, at)
  }
  const hits = new Set<number>()
  for (const [from, to] of dialogSpans(text)) {
    // what a footer's or a confirm's error= names is the mutation it reads, not a function the dialog runs
    const span = text.slice(from, to).replace(/\berror=\{[\w$.]*\}/g, (m) => ' '.repeat(m.length)) // same length: offsets stay
    for (const t of span.matchAll(/toast\.error\(/g)) hits.add(from + t.index)
    // the name, or a property of that name passed on (`flow.run`); not an object read through (`m.install.isPending` is a mutation)
    for (const [name, at] of named) if (new RegExp(`(?<![\\w$.])${name}\\b|(?<![\\w$])${name}\\b(?!\\.)`).test(span)) at.forEach((a) => hits.add(a))
  }
  return [...hits].map((i) => text.slice(0, i).split('\n').length).sort((a, b) => a - b)
}

const marked = (text: string, line: number) => text.split('\n').slice(Math.max(0, line - 3), line).some((l) => l.includes('dialog-toast:'))

describe('dialog error guard', () => {
  const files = sources()
  const hits = files.flatMap(({ file, text }) => dialogToasts(text).map((line) => ({ file, line, ok: marked(text, line) })))

  it('reads the app sources', () => {
    expect(files.length).toBeGreaterThan(200)
  })

  it('a dialog\'s failed action shows in the dialog (DialogFooter error=), not only in a toast', () => {
    const bad = hits.filter((h) => !h.ok || !ALLOWED.some((a) => a.file === h.file)).map((h) => `${h.file}:${h.line}`)
    expect(bad, 'pass the mutation to <DialogFooter error={m}> and keep the dialog open on failure, or add a named exception').toEqual([])
  })

  it('every exception says why and is still used', () => {
    const off = ALLOWED.filter((a) => hits.filter((h) => h.file === a.file && h.ok).length !== a.count).map((a) => a.file)
    expect(off).toEqual([])
  })

  it('catches what it must and leaves what it may', () => {
    expect(dialogToasts(`<DialogContent title="x">\n<Button onClick={() => m.mutate(1, { onError: (e) => toast.error(errMsg(e)) })} />\n</DialogContent>`)).toEqual([2])
    expect(dialogToasts(`const go = () => m.mutate(1, {\n  onError: (e) => toast.error(errMsg(e)),\n})\nreturn <DialogContent title="x"><Button onClick={go} /></DialogContent>`)).toEqual([2])
    expect(dialogToasts(`const del = useDelete({ onError: (e) => toast.error(errMsg(e)) })\nreturn <Dialog><DialogContent title="x"><Button onClick={() => del.mutate(id)} /></DialogContent></Dialog>`)).toEqual([1])
    expect(dialogToasts(`<DeleteDialog open name={n} onConfirm={() => act.remove.mutate(undefined, {\n  onError: (e) => toast.error(errMsg(e)) })} />`)).toEqual([2])
    // a local function a dialog does not name is not read, even when the dialog reads a property of the same name
    expect(dialogToasts(`const install = (s) => m.install.mutate(s, { onError: (e) => toast.error(errMsg(e)) })\n<Button onClick={() => install('x')} />\n<DialogContent title="x"><Button busy={m.install.isPending} onClick={() => m.install.mutate('all')} /><DialogFooter error={m.install} /></DialogContent>`)).toEqual([])
    expect(dialogToasts(`function run() {\n  m.mutate(1, { onError: (e) => toast.error(errMsg(e)) })\n}\nreturn <DialogContent title="x"><Button onClick={flow.run} /></DialogContent>`)).toEqual([2])
    // a toast outside any dialog (a row button, a switch) is not read
    expect(dialogToasts(`<Button onClick={() => m.mutate(1, { onError: (e) => toast.error(errMsg(e)) })} />\n<DialogContent title="x"><DialogFooter error={m} /></DialogContent>`)).toEqual([])
  })
})
