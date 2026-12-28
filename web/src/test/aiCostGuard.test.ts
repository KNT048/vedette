// Every action that spends the customer's AI tokens carries the one shared mark (components/common/AiCost.tsx: a sparkle and "Uses AI
// tokens"), so a person knows before pressing it. Two checks, both static:
//   1. the hooks: every hook of an api file that posts to an endpoint calling the customer's AI (AI_ENDPOINT) is listed in AI_HOOKS,
//      and every name in AI_HOOKS is still such a hook;
//   2. the buttons: in every non-test .tsx under features/ and components/, a <Button> whose props read a value taken from one of
//      those hooks (`const ask = useAsk()`, then `ask.mutate`, `ask.isPending`), or a local name built from one (`const busy =
//      explain.isPending || …`, `const run = async () => { await explain.mutateAsync() }`), has the `ai` prop;
//   3. the mark stays one: a <Button ai> draws no sparkle of its own, and is never the direct child of an `asChild` parent (it renders
//      its description element beside the button, and a Slot takes one element).
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = resolve(process.cwd(), 'src') // vitest runs from web/

/** The endpoints that call the customer's AI model on a person's press (the box's AI jobs; usage is counted in tokens). */
const AI_ENDPOINT = /api\.post(?:<[^>]*>)?\(\s*['`]\/(?:ai\/(?:ask|cve\/\$\{[^}]+\}\/(?:explain|news)|logs\/(?:watch|learn\/\$\{[^}]+\}|checks\/\$\{[^}]+\}|test\/\$\{[^}]+\})|profiles\/test)|findings\/\$\{[^}]+\}\/ai|findings\/possible\/(?:check|\$\{[^}]+\}\/research)|reports\/pdpl\/ai-summary)['`]/

/** The hooks that post to them. */
const AI_HOOKS = ['useAsk', 'useExplain', 'useNews', 'useLookNow', 'useCheckNow', 'useLearnNow', 'useTestLogModel', 'useTestProfile', 'useAskAi', 'useStartPossibleCheck', 'usePdplAi']

function files(roots: string[], re: RegExp) {
  return roots.flatMap((root) => readdirSync(join(SRC, root), { recursive: true, encoding: 'utf8' })
    .filter((f) => re.test(f) && !/\.test\.tsx?$/.test(f) && !/mocks/.test(f))
    .map((f) => ({ file: relative(SRC, join(SRC, root, f)).split('\\').join('/'), text: readFileSync(join(SRC, root, f), 'utf8') })))
}

/** The hooks of a source that post to an AI endpoint: `export const useX = …` / `export function useX(` up to the next export. */
export function aiHooksOf(text: string): string[] {
  const parts = text.split(/\n(?=export )/)
  return parts.flatMap((p) => {
    const name = /^export (?:const|function) (use\w+)/.exec(p)?.[1]
    return name && AI_ENDPOINT.test(p) ? [name] : []
  })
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

/** The lines of each <Button> that starts or waits on an AI call without the `ai` prop. */
export function unmarkedAiButtons(text: string, hooks = AI_HOOKS): number[] {
  const names = new Set([...text.matchAll(new RegExp(`const (\\w+) = (?:${hooks.join('|')})\\(`, 'g'))].map((m) => m[1]!))
  if (!names.size) return []
  const reads = (s: string) => [...names].some((n) => new RegExp(`\\b${n}\\b`).test(s))
  // a local name built from one of them (one level): `const busy = explain.isPending || news.isPending`, an async function calling it
  // (the statement's line, or a function's body up to its closing brace at the same indent)
  for (const m of text.matchAll(/\n(\s*)(?:const|let) (\w+) = (.*)/g)) {
    const body = m[3]!.trimEnd().endsWith('{') ? text.slice(m.index, text.indexOf(`\n${m[1]}}`, m.index + 1)) : m[3]!
    if (!names.has(m[2]!) && reads(body)) names.add(m[2]!)
  }
  const out: number[] = []
  for (const m of text.matchAll(/<Button(?=[\s>])/g)) {
    const open = text.slice(m.index, openEnd(text, m.index))
    if (reads(open) && !/\sai(?=[\s=>/])/.test(open)) out.push(text.slice(0, m.index).split('\n').length)
  }
  return out
}

/** The lines of each <Button ai> that draws its own sparkle or sits directly in an `asChild` parent. */
export function misusedAiButtons(text: string): number[] {
  const out: number[] = []
  for (const m of text.matchAll(/<Button(?=[\s>])/g)) {
    const end = openEnd(text, m.index)
    if (!/\sai(?=[\s=>/])/.test(text.slice(m.index, end))) continue
    const close = text.indexOf('</Button>', end)
    const inner = close < 0 ? '' : text.slice(end, close)
    const before = text.slice(0, m.index)
    if (/<Sparkles\b/.test(inner) || /\sasChild(?:=\{true\})?\s*>\s*$/.test(before)) out.push(before.split('\n').length)
  }
  return out
}

describe('AI cost guard', () => {
  it('reads the hooks and the buttons in each shape', () => {
    expect(aiHooksOf("export const useAsk = () => useMutation({ mutationFn: (b) => api.post('/ai/ask', b) })\nexport const useRuns = () => useQuery({ queryFn: () => api.get('/ai/runs') })")).toEqual(['useAsk'])
    expect(aiHooksOf('export const useAskAi = (id: string) =>\n  useWrite(id, (skill) => api.post(`/findings/${encodeURIComponent(id)}/ai`, { skill }))')).toEqual(['useAskAi'])
    expect(unmarkedAiButtons('const ask = useAsk()\nreturn <Button busy={ask.isPending} onClick={() => ask.mutate(q)}>Ask</Button>')).toEqual([2])
    expect(unmarkedAiButtons('const ask = useAsk()\nreturn <Button ai busy={ask.isPending} onClick={() => ask.mutate(q)}>Ask</Button>')).toEqual([])
    expect(unmarkedAiButtons('  const explain = useExplain(id)\n  const busy = explain.isPending\n  return <Button busy={busy}>Ask</Button>')).toEqual([3])
    expect(misusedAiButtons('<Button ai onClick={go}><Sparkles aria-hidden />Summary</Button>')).toEqual([1])
    expect(misusedAiButtons('<TooltipTrigger asChild>\n  <Button ai onClick={go}>Ask</Button>')).toEqual([2])
    expect(misusedAiButtons('<Button ai onClick={go}>Ask</Button><Button><Sparkles />Other</Button>')).toEqual([])
    // the same name from a hook that is not an AI call
    expect(unmarkedAiButtons('const ask = useAskReport(id)\nreturn <Button busy={ask.isPending}>Ask the agent</Button>')).toEqual([])
  })

  it('every hook that calls the customer\'s AI is listed, and every listed one still does', () => {
    const found = files(['features'], /api\.ts$/).flatMap(({ text }) => aiHooksOf(text))
    expect([...found].sort()).toEqual([...AI_HOOKS].sort())
  })

  it('every button that spends AI tokens carries the AI mark (Button ai)', () => {
    const bad = files(['features', 'components', 'app'], /\.tsx$/).flatMap(({ file, text }) => unmarkedAiButtons(text).map((l) => `${file}:${l}`))
    expect(bad, 'add the `ai` prop to these buttons').toEqual([])
  })

  it('the mark stays one: no own sparkle in a Button ai, and no Button ai as the direct child of an asChild parent', () => {
    const bad = files(['features', 'components', 'app'], /\.tsx$/).flatMap(({ file, text }) => misusedAiButtons(text).map((l) => `${file}:${l}`))
    expect(bad, 'drop the extra sparkle, or wrap the Button ai in an element').toEqual([])
  })
})
