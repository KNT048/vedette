// Mock API of the ai module (S-AI-1, S-AI-3..6). The shared configuration, profiles, assignments and the shared usage gauge live in mocks/stores.ts.
// An API key is NEVER stored or returned: only the last 4 characters are kept (SYS-4). All displayed text is English.
import { delay, http, HttpResponse } from 'msw'
import kev from '@/mocks/fixtures/kev.json'
import { API, audit, body, currentUser, fail, guard } from '@/mocks/http'
import { collection, dataMode, newId, nowIso } from '@/mocks/db'
import { AI_JOBS, aiAssignStore, aiAvailable, aiCandidates, aiConfigStore, aiProfilesStore, aiProfileUsable, aiRunsStore, assetsStore, findingsStore, isOn, recordAiRun } from '@/mocks/stores'
import type { AiAssign, AiJob, AiProfile as StoredProfile } from '@/mocks/stores'
import { answerQuestion, boxApart } from './ask'
import { activeDefs, memorySettings, memoryStore, rejectedTexts, runHooks, skillsView, suggestionsStore } from './harness'
import { harnessHandlers } from './harness-mocks'
import { activityHandlers, recordActivity } from './activity'
import { askConnectionHandlers } from './askConnectionsMock'
import type { ActivityInput } from './activity'
import type { AiConfigView, AiProfile, AskHookHit, HookHit, AiRun, AiTier, AskResult, Assignments, Conversation, ConfigInput, DigestItem, ExplainResult, FetchedSource, LogDigest, NewsResult, ProfileInput, ToolCall, Usage, AskProgress, AskSuggestion } from './types'
import { fmtDate } from '@/lib/format'

interface Kev { cve: string; vendor: string; product: string; name: string; description: string; required_action: string; links: string[]; date_added: string; ransomware: boolean; has_template: boolean }
const vulns = (kev as { vulns: Kev[] }).vulns
const CVE_RE = /^CVE-\d{4}-\d{4,}$/i
const DAY = 864e5
const fmtDay = (iso: string) => fmtDate(iso) // one date format
const num = (n: number) => n.toLocaleString('en-US')
const plural = (n: number, one: string, many = `${one}s`) => `${num(n)} ${n === 1 ? one : many}`

const ESTIMATES: AiConfigView['tier_estimates'] = { min: 10_000, med: 60_000, max: null }
const startOfToday = () => { const d = new Date(); d.setHours(0, 0, 0, 0); return d.getTime() }
/** The budgets count the calendar month (the box's time zone; the browser's in the mock) and renew on the 1st. */
const startOfMonth = () => { const d = new Date(); return new Date(d.getFullYear(), d.getMonth(), 1).getTime() }
const renewsOn = () => { const d = new Date(); return new Date(d.getFullYear(), d.getMonth() + 1, 1) }
const isoDate = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
const renewDay = () => renewsOn().toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
const budgetStop = () => `this month's AI budget of ${num(aiConfigStore.get().monthly_budget ?? 0)} tokens is used up, so AI jobs are stopped until it renews on ${renewDay()}. An administrator can raise the budget in Settings, AI assistant.`

/** The backend's pause of scheduled AI jobs (response plans, Actor "system"): from 80 % of the month's shared budget spent, and when it is
 *  used up, the job gets 429 budget_reached before anything is done (no run, no activity row). Null while it may go on. */
export function scheduledPause(): Response | null {
  const budget = aiConfigStore.get().monthly_budget
  const used = monthTokens()
  if (budget == null || used < budget * 0.8) return null // unlimited: no pause
  const text = used >= budget ? budgetStop().replace(/^t/, 'T')
    : `Scheduled AI jobs such as response plans pause at 80 % of this month's AI budget, so questions and explanations keep the rest. They start again when the budget renews on ${renewDay()} or an administrator raises it in Settings, AI assistant.`
  return fail(429, 'budget_reached', text, { retry_after: Math.max(Math.ceil((renewsOn().getTime() - Date.now()) / 1000), 1) })
}

/** A scheduled job whose every profile has used its own monthly budget is stopped like the shared pause (backend run.go,
 *  Actor "system": no call, no activity row, 429 budget_reached naming the profile). The text, or null while a profile can take it. */
export function scheduledProfileStop(job: AiJob): string | null {
  const cands = aiCandidates(job)
  if (cands.length === 0 || cands.some((p) => !ownLimitUsedUp(p))) return null
  return profileStopText(cands[cands.length - 1]!, job)
}

/** A profile whose own monthly limit is used up (a profile without one is limited by the box's budget alone). */
const ownLimitUsedUp = (p: StoredProfile) => p.monthly_budget != null && profileUsed(p) >= p.monthly_budget
/** The backend's text (run.go profileBudgetStop): names the profile's own limit, which raising the box's budget does not lift. */
const profileStopText = (p: StoredProfile, job: AiJob) => `The AI profile ${p.name} has used its own monthly limit of ${num(p.monthly_budget ?? 0)} tokens and no other profile could take ${JOB_NAME[job]}, so nothing was sent. This is the profile's own limit, not the box's monthly AI budget: an administrator can raise or remove it in Settings, AI assistant, AI profiles (Edit), or add a fallback profile. It renews on ${renewDay()}.`

// Sample history so the gauge and the log have figures at once (sample data, not real calls). A clean install: empty.
const sampleRuns = collection<AiRun[]>('ai_sample_runs', () => {
  const at = (back: number, min: number) => new Date(Math.min(Date.now() - 60_000 * (back + 1), startOfToday() - back * DAY + min * 6e4)).toISOString()
  const r = (back: number, min: number, skill: string, i: number, o: number, target?: string, profile = 'Claude Haiku', model = 'claude-haiku-5-5'): AiRun => ({ id: newId('ai'), ts: at(back, min), skill, model, tokens_in: i, tokens_out: o, status: 'ok', target, profile })
  const S = (back: number, min: number, skill: string, i: number, o: number, target?: string) => r(back, min, skill, i, o, target, 'Claude Sonnet', 'claude-sonnet-5-5')
  const L = (back: number, min: number, skill: string, i: number, o: number, target?: string) => r(back, min, skill, i, o, target, 'Company Ollama server', 'qwen3:8b')
  return [
    L(0, 420, 'log-digest', 4800, 900), L(0, 360, 'log-digest', 4600, 880), L(0, 300, 'log-digest', 4900, 910),
    S(0, 250, 'explain-finding', 2300, 1100, 'CVE-2022-27593'),
    { ...r(1, 900, 'explain-finding', 0, 0, 'CVE-2026-96951', ''), model: 'claude-sonnet-5-5', profile: undefined, status: 'failed' as const }, // the provider did not answer
    r(1, 800, 'weekly-report', 3900, 1500), S(1, 600, 'ask-my-data', 1100, 320, 'Which machines still expose RDP?'),
    r(2, 700, 'cve-news', 3400, 700, 'CVE-2026-119977'), S(3, 900, 'explain-finding', 2500, 1200, 'CVE-2026-96951'),
    L(5, 500, 'log-digest', 21000, 3900), S(9, 480, 'ask-my-data', 1300, 450, 'Which devices are not approved yet?'), S(14, 300, 'pdpl-assessment', 11000, 4200),
    S(20, 700, 'explain-finding', 2400, 1000, 'CVE-2026-94418'), L(26, 600, 'log-digest', 18500, 3300),
    // the research of CVEs Vedette cannot decide: the quick profile, and the strong one when the quick answer was unsure
    r(0, 200, 'research-cves', 15200, 2600, 'CVE-2026-94418'), S(0, 205, 'research-cves', 52000, 7400, 'CVE-2026-94418'), r(1, 300, 'research-cves', 14100, 2300, 'CVE-2026-96951'),
    r(1, 330, 'research-cves', 16800, 2900, 'CVE-2026-119977'), r(3, 400, 'research-cves', 13900, 2100, 'CVE-2022-27593'), S(4, 500, 'research-cves', 61000, 8800, 'CVE-2026-96951'),
    r(6, 300, 'research-cves', 15500, 2500, 'CVE-2026-94418'),
  ]
}, () => [])
const downgrades = collection<Usage['downgrades']>('ai_downgrades', () => [{ id: 'dg-1', ts: new Date(Date.now() - 3 * DAY).toISOString(), from: 'med', to: 'min', reason: 'Over the 60,000 tokens/day cap' }], () => [])

const allRuns = () => [...aiRunsStore.get(), ...sampleRuns.get()].sort((a, b) => b.ts.localeCompare(a.ts))
const monthRuns = () => allRuns().filter((r) => new Date(r.ts).getTime() >= startOfMonth())
const monthTokens = () => monthRuns().reduce((n, r) => n + r.tokens_in + r.tokens_out, 0)
const profileUsed = (p: StoredProfile) => monthRuns().filter((r) => r.profile === p.name && r.status === 'ok').reduce((n, r) => n + r.tokens_in + r.tokens_out, 0)

function usage(): Usage {
  const cfg = aiConfigStore.get()
  const s = startOfToday()
  const month = monthRuns()
  const sum = (rs: AiRun[]) => { const input = rs.reduce((n, r) => n + r.tokens_in, 0); const output = rs.reduce((n, r) => n + r.tokens_out, 0); return { input, output, total: input + output } }
  const by = new Map<string, { runs: number; tokens: number }>()
  for (const r of month) { const e = by.get(r.skill) ?? { runs: 0, tokens: 0 }; by.set(r.skill, { runs: e.runs + 1, tokens: e.tokens + r.tokens_in + r.tokens_out }) }
  return { tier: cfg.tier, monthly_budget: cfg.monthly_budget, today: sum(month.filter((r) => new Date(r.ts).getTime() >= s)), month: sum(month), by_skill: [...by.entries()].map(([skill, v]) => ({ skill, ...v })).sort((a, b) => b.tokens - a.tokens), downgrades: downgrades.get() }
}

// The latest connection test of a profile as saved (S-AI-1), by id; a profile whose address/model/key changes loses it. Sample: two cloud profiles have been tested.
type LastTest = NonNullable<AiProfile['last_test']>
const lastTests = collection<Record<string, LastTest>>('ai_last_tests', () => ({
  'p-haiku': { at: new Date(Date.now() - 2 * DAY).toISOString(), ok: true, detail: '' }, 'p-sonnet': { at: new Date(Date.now() - 2 * DAY).toISOString(), ok: true, detail: '' },
}), () => ({}))
const setLastTest = (id: string, t: LastTest | null) => lastTests.update((m) => { const n = { ...m }; if (t) n[id] = t; else delete n[id]; return n })
const sameConnection = (a: StoredProfile, b: StoredProfile) => a.kind === b.kind && a.api_style === b.api_style && a.base_url === b.base_url && a.model === b.model && a.location === b.location && a.key_last4 === b.key_last4
// Per admin, the box keeps the test of settings not saved yet for the profile then saved with exactly them (15 minutes); every
// save by that admin ends it. The mock knows a key by its last 4 (as sameConnection), so the same key typed again matches the kept one.
const draftTests = collection<Record<string, { p: StoredProfile; test: LastTest; at: number }>>('ai_draft_tests', () => ({}))
const me = () => currentUser()?.id ?? ''
const draftTestOf = (p: StoredProfile) => { const d = draftTests.get()[me()]; return d && Date.now() - d.at <= 15 * 60_000 && sameConnection(d.p, p) ? d.test : null }
const endDraftTest = () => draftTests.update((m) => { const n = { ...m }; delete n[me()]; return n })
const profileView = (p: StoredProfile): AiProfile => ({ ...p, key_lost: false, usable: aiProfileUsable(p), used_month: profileUsed(p), last_test: lastTests.get()[p.id] ?? null, health: null })
const jobsReady = () => Object.fromEntries(AI_JOBS.map((j) => [j.id, aiCandidates(j.id).length > 0])) as Record<AiJob, boolean>
/** The automatic reading of vendor advisories (sample data: on, 300 calls a day, 42 made today). */
const autoReads = collection<{ on: boolean; daily: number; today: number }>('ai_auto_read', () => ({ on: true, daily: 300, today: 42 }), () => ({ on: true, daily: 300, today: 0 }))
/** The research of CVEs Vedette cannot decide (sample data: balanced, half of the monthly budget, some tokens spent). */
const research = collection<{ mode: 'economy' | 'balanced' | 'thorough'; share: number; used: number; oldBoxOnly?: boolean }>('ai_research', () => ({ mode: 'balanced', share: 50, used: 412_000, oldBoxOnly: true }), () => ({ mode: 'balanced', share: 50, used: 0, oldBoxOnly: true }))
const RESEARCH_ESTIMATES = { economy: { tokens: 20_000, measured: false }, balanced: { tokens: 70_000, measured: false }, thorough: { tokens: 200_000, measured: false } }
/** Today's automatic reads are used up (the possible findings' cause ai_budget). */
export const autoReadReached = () => { const a = autoReads.get(); return a.on && a.today >= a.daily }
/** The safety limits (modules/ai guards.go): null = off; the pause of background jobs by the hourly limit, null while they run. */
export const aiLimitsStore = collection<{ run_limit: number | null; conversation_limit: number | null; repeat_limit: number | null; hourly_limit: number | null; paused: { at: string; tokens: number; limit: number } | null }>('ai_limits_v2',
  () => ({ run_limit: 2_000_000, conversation_limit: 3_000_000, repeat_limit: 5, hourly_limit: 5_000_000, paused: null }))
const lastHourTokens = () => { const since = Date.now() - 3600_000; return allRuns().filter((r) => new Date(r.ts).getTime() >= since).reduce((n, r) => n + r.tokens_in + r.tokens_out, 0) }

/** The automatic reading runs by itself (Settings, AI assistant). */
export const autoReadOn = () => autoReads.get().on
const view = (): AiConfigView => { const c = aiConfigStore.get(); const autoRead = autoReads.get(); return { configured: c.configured, tier: c.tier, monthly_budget: c.monthly_budget, month_used: monthTokens(), renews_on: isoDate(renewsOn()), redact_pii: c.redact_pii, tier_estimates: ESTIMATES, jobs_ready: jobsReady(),
  auto_read: autoRead.on, daily_reads: autoRead.daily, reads_today: Math.min(autoRead.today, autoRead.daily),
  research_mode: research.get().mode, research_share: research.get().share, research_old_box_only: research.get().oldBoxOnly !== false, research_used_month: research.get().used, research_estimates: RESEARCH_ESTIMATES,
  run_limit: aiLimitsStore.get().run_limit, repeat_limit: aiLimitsStore.get().repeat_limit, hourly_limit: aiLimitsStore.get().hourly_limit, conversation_limit: aiLimitsStore.get().conversation_limit, last_hour_tokens: lastHourTokens(), paused: aiLimitsStore.get().paused,
  logs_ai: true, logs_ai_notice: false } }

/** `configured` (shared with other modules) = at least one usable profile; provider/model/key mirror the first usable profile. */
function syncConfig() {
  const first = aiProfilesStore.get().find(aiProfileUsable)
  aiConfigStore.update((c) => ({ ...c, configured: !!first, provider: first ? (first.kind === 'custom' ? 'openai-compatible' : first.kind) : c.provider, base_url: first?.base_url ?? c.base_url, model: first?.model ?? '', key_last4: first?.key_last4 ?? null }))
}

const JOB_NAME: Record<AiJob, string> = { 'explain-finding': 'explaining findings', 'mitigation-config': 'writing mitigation configs', 'cve-news': 'CVE news', 'log-digest': 'log summaries', 'log-investigate': 'log investigation', 'ask-my-data': 'asking your data', 'weekly-report': 'the weekly report', 'pdpl-assessment': 'the data protection assessment', 'translate-advisory': 'translating advisories', 'response-plan': 'response plans', 'research-cves': 'researching CVEs' }
function notReady(job: AiJob) {
  if (!isOn('ai')) return fail(409, 'ai_unavailable', 'The AI assistant module is off. Turn it on in Settings, Modules.')
  if (!aiConfigStore.get().configured) return fail(409, 'ai_unavailable', 'No AI profile is set up. An administrator adds one in Settings, AI assistant.')
  const a = aiAssignStore.get()
  const internalData = AI_JOBS.find((j) => j.id === job)?.data === 'internal'
  const slots = [a.jobs[job]?.primary, a.jobs[job]?.fallback].filter(Boolean)
  if (a.internal_only && internalData && slots.length > 0) return fail(409, 'ai_unavailable', `This job sends internal data, but the privacy rule only allows internal AI profiles for it. Assign an internal profile for ${JOB_NAME[job]} or switch the rule off in Settings, AI assistant.`)
  return fail(409, 'ai_unavailable', `No AI profile is assigned to ${JOB_NAME[job]}. Assign one in Settings, AI assistant.`)
}

/** Pick the profile that answers a job: the primary, then the fallback when the primary fails, runs out of its own monthly budget or is excluded by the privacy rule. Records the run; when the shared monthly budget is used up, every job stops without lowering the level. */
/** What the activity log needs to know about one call (S-AI-8). Missing parts get a plain default. */
type Act = Partial<Pick<ActivityInput, 'hooks' | 'tools' | 'links' | 'input' | 'output' | 'summary' | 'result' | 'trigger'>>
function runJob(job: AiJob, tin: number, tout: number, target?: string, act: Act = {}) {
  if (!aiAvailable(job)) return { error: notReady(job) }
  const cfg = aiConfigStore.get()
  const used = monthTokens()
  // status capped = a cap stopped the call before anything was sent; failed = a profile was asked and did not answer (POST-5)
  // the monthly budget answers 429 budget_reached; a call no profile could take or answered is 409 ai_unavailable, as on the box
  const capped = (reason: string, status: 'capped' | 'failed' = 'capped', refusal: Response | null = null) => {
    aiRunsStore.update((l) => [{ id: newId('ai'), ts: nowIso(), skill: job, model: cfg.model, tokens_in: 0, tokens_out: 0, status, target }, ...l])
    recordActivity({ job, profile: '', model: cfg.model, hooks: act.hooks ?? [], tools: act.tools ?? [], input: act.input ?? `${job}:${target ?? ''}`, output: '', summary: `${status === 'capped' ? 'Not sent' : 'No profile answered'}: ${reason}`, tokens_in: 0, tokens_out: 0, result: 'error', trigger: act.trigger })
    return { error: refusal ?? fail(429, 'budget_reached', reason) }
  }
  if (cfg.monthly_budget != null && used >= cfg.monthly_budget) return capped(budgetStop().replace(/^t/, 'T'))
  const cands = aiCandidates(job)
  let pick: StoredProfile | undefined
  let idx = -1
  const why: string[] = []
  for (const [i, p] of cands.entries()) {
    if (/unreachable|timeout/.test(p.base_url)) { why.push(`${p.name}: no answer`); continue }
    if (ownLimitUsedUp(p)) { why.push(`${p.name}: monthly budget reached`); continue }
    pick = p; idx = i; break
  }
  if (!pick) {
    const reason = `No AI profile could answer ${JOB_NAME[job]} (${why.join('; ')}). Check the profiles in Settings, AI assistant, or add a fallback.`
    // Every profile out of its own monthly budget is the budget's stop (429 budget_reached), as on the box
    const out = cands.find(ownLimitUsedUp)
    if (out && why.every((w) => w.endsWith('monthly budget reached'))) return capped(reason, 'capped', fail(429, 'budget_reached', profileStopText(out, job)))
    return capped(reason, 'failed', fail(409, 'ai_unavailable', reason))
  }
  recordAiRun(job, tin, tout, target, pick, idx > 0)
  recordActivity({ job, profile: pick.name, model: pick.model, hooks: act.hooks ?? [], tools: act.tools ?? [], links: act.links, input: act.input ?? `${job}:${target ?? ''}`, output: act.output ?? `${job}:${target ?? ''}:${tin}:${tout}`, summary: act.summary ?? `${JOB_NAME[job]}${target ? ` for ${target}` : ''}`, tokens_in: tin, tokens_out: tout, result: act.result ?? (idx > 0 ? 'fallback_used' : 'ok'), trigger: act.trigger })
  return { error: null, profile: pick, fallback: idx > 0 }
}

// ---- Profiles
const KIND_STYLE: Record<string, ProfileInput['api_style']> = { anthropic: 'anthropic', openai: 'openai', gemini: 'gemini', 'openai-compatible': 'openai' }
/** The box's sentence for Vedette itself (provider.OwnText): the same in feeds, notify, logs and ai. */
const AI_OWN_TEXT = "That address is Vedette itself: loopback, Vedette's own container, or one of its ports (8443, 8444, 8765, 514, 6514) on the machine that runs it. For another program on that machine, enter the machine's LAN address and that program's port."

function checkProfile(b: Partial<ProfileInput>, existing?: StoredProfile): Response | { name: string; url: URL; key: string | null; keepOld: boolean; style: ProfileInput['api_style'] } {
  const name = String(b.name ?? '').trim()
  if (!b.kind || !['anthropic', 'openai', 'gemini', 'openai-compatible', 'custom'].includes(b.kind)) return fail(400, 'invalid_kind', 'Pick a provider type: Anthropic, OpenAI, Gemini, OpenAI-compatible or Custom.')
  if (name.length < 1 || name.length > 40) return fail(400, 'invalid_name', 'Give the profile a name of 1 to 40 characters, for example "Claude Sonnet".')
  if (aiProfilesStore.get().some((p) => p.id !== existing?.id && p.name.toLowerCase() === name.toLowerCase())) return fail(400, 'duplicate_name', 'Another profile already has this name. Pick a different one.')
  const style = b.kind === 'custom' ? b.api_style : KIND_STYLE[b.kind]
  if (!style || !['openai', 'anthropic', 'gemini'].includes(style)) return fail(400, 'invalid_style', 'Pick the API style the server speaks: OpenAI Chat Completions, Anthropic Messages or Gemini.')
  const location = b.location
  if (location !== 'internal' && location !== 'cloud') return fail(400, 'invalid_location', 'Say where the model runs: inside the company network or in the cloud.')
  if (['anthropic', 'openai', 'gemini'].includes(b.kind) && location === 'internal') return fail(400, 'invalid_location', 'Anthropic, OpenAI and Gemini run in the cloud. Use OpenAI-compatible or Custom for a server on your own network.')
  let url: URL
  try { url = new URL(String(b.base_url ?? '').trim()) } catch { return fail(400, 'invalid_base_url', 'The server address is not valid. Enter it in full, for example https://api.anthropic.com or http://192.168.1.20:11434/v1.') }
  if (url.username || url.password) return fail(400, 'invalid_base_url', 'The address must not contain a user name or password. Enter the API key in its own field.')
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && location === 'internal')) return fail(400, 'invalid_base_url', 'The address must start with https://. Only a server inside your own network may use http://.')
  // Vedette itself (loopback, localhost: in the container that is core) is never an AI server; the box also refuses Vedette's own ports
  // on the machine's address, which the mock does not know
  const host = url.hostname.toLowerCase().replace(/\.$/, '')
  if (host === 'localhost' || host.endsWith('.localhost') || /^127\./.test(host) || host === '[::1]' || /^\[::ffff:7f[0-9a-f]{2}:/.test(host)) return fail(400, 'invalid_base_url', AI_OWN_TEXT)
  if (!/^[\w.:/-]{1,80}$/.test(String(b.model ?? ''))) return fail(400, 'invalid_model', 'The model name may only contain letters, digits, dots, dashes, colons and slashes (80 characters at most), for example claude-haiku-5-5.')
  const key = b.api_key === undefined || b.api_key === '' ? null : String(b.api_key)
  if (key !== null && (key.length < 8 || /\s/.test(key))) return fail(400, 'invalid_key', 'The API key is too short or contains spaces. Copy the whole key again from the provider\'s console.')
  // The stored key goes only where it was saved for: the same kind and the same origin (scheme, host, port). Another address gets no key.
  const moved = !!existing && existing.key_last4 !== null && new URL(existing.base_url).origin !== url.origin
  const keepOld = !!existing && existing.key_last4 !== null && existing.kind === b.kind && !moved
  if (key === null && location === 'cloud' && !keepOld) return fail(400, 'key_required', moved ? 'Changing the address needs the API key entered again.' : existing && existing.kind !== b.kind ? 'Changing the provider type needs the API key entered again.' : 'Enter the API key. It stays on this box and is encrypted.')
  return { name, url, key, keepOld, style }
}
function toStored(b: ProfileInput, ok: { name: string; url: URL; key: string | null; keepOld: boolean; style: ProfileInput['api_style'] }, id: string, existing?: StoredProfile): StoredProfile {
  const cap = b.monthly_budget == null ? null : Number(b.monthly_budget)
  return { id, name: ok.name, kind: b.kind, api_style: ok.style, base_url: ok.url.toString().replace(/\/$/, ''), model: b.model, key_last4: ok.key ? ok.key.slice(-4) : ok.keepOld ? existing!.key_last4 : null, location: b.location, monthly_budget: cap }
}
const capError = (b: Partial<ProfileInput>) => { if (b.monthly_budget == null) return null; const c = Number(b.monthly_budget); return !Number.isSafeInteger(c) || c < 1 ? fail(400, 'invalid_cap', 'The profile\'s own monthly limit must be a whole number of tokens of at least 1, or none.') : null }

// ---- Job assignments
const allowed = (p: StoredProfile, job: AiJob, internalOnly: boolean) => aiProfileUsable(p) && !(internalOnly && AI_JOBS.find((j) => j.id === job)?.data === 'internal' && p.location !== 'internal')
function checkAssign(b: Partial<Assignments>): Response | Assignments {
  const profiles = aiProfilesStore.get()
  const internalOnly = b.internal_only === true
  const jobs = {} as AiAssign
  for (const j of AI_JOBS) {
    const s = b.jobs?.[j.id] ?? { primary: null, fallback: null }
    const primary = s.primary || null, fallback = s.fallback || null
    for (const [slot, id] of [['primary', primary], ['fallback', fallback]] as const) {
      if (id === null) continue
      const p = profiles.find((x) => x.id === id)
      if (!p) return fail(400, 'unknown_profile', `The ${slot} profile for ${JOB_NAME[j.id]} no longer exists. Pick another.`)
      if (!aiProfileUsable(p)) return fail(400, 'profile_unusable', `"${p.name}" has no API key yet, so it cannot be assigned to ${JOB_NAME[j.id]}. Edit the profile and add the key.`)
      if (!allowed(p, j.id, internalOnly)) return fail(400, 'privacy_rule', `"${p.name}" runs in the cloud, but ${JOB_NAME[j.id]} sends internal data and the privacy rule only allows internal profiles. Pick an internal profile or switch the rule off.`)
    }
    if (fallback && !primary) return fail(400, 'fallback_without_primary', `Set a primary profile for ${JOB_NAME[j.id]} before adding a fallback.`)
    if (primary && primary === fallback) return fail(400, 'same_profile', `The fallback for ${JOB_NAME[j.id]} must be a different profile from the primary.`)
    jobs[j.id] = { primary, fallback }
  }
  return { internal_only: internalOnly, jobs }
}
const FAST = /haiku|mini|luna|flash|lite|nano|\b[1-9]b\b|:[1-9]b\b/i
const BATCH: AiJob[] = ['log-digest', 'translate-advisory', 'cve-news', 'weekly-report']
/** Suggestion: a fast model for bulk jobs, a strong model for jobs that need reasoning; internal-data jobs prefer an internal profile, public-data jobs prefer the cloud. */
function suggest(internalOnly: boolean): Assignments {
  const profiles = aiProfilesStore.get()
  const jobs = {} as AiAssign
  for (const j of AI_JOBS) {
    const ok = profiles.filter((p) => allowed(p, j.id, internalOnly))
    const wantFast = BATCH.includes(j.id)
    const rank = (p: StoredProfile) => (FAST.test(p.model) === wantFast ? 0 : 1) * 2 + ((j.data === 'internal') === (p.location === 'internal') ? 0 : 1)
    const sorted = [...ok].sort((a, b) => rank(a) - rank(b))
    jobs[j.id] = { primary: sorted[0]?.id ?? null, fallback: sorted[1]?.id ?? null }
  }
  return { internal_only: internalOnly, jobs }
}

// ---- Saved results (key: CVE or level)
const explains = collection<Record<string, ExplainResult>>('ai_explains', () => ({}))
const news = collection<Record<string, NewsResult>>('ai_news', () => ({}))
/** Each turn of "Ask your data" with who asked it, newest first; a conversation is the turns with its id (modules/ai ask.go: ai_result.key). */
type StoredAsk = AskResult & { asked_by: string }
const asks = collection<StoredAsk[]>('ai_asks_v2', () => [])
const ASK_CONVERSATIONS = 50, ASK_TURNS = 30
const turnsOf = (id: string) => asks.get().filter((a) => a.conversation_id === id && a.asked_by === me()).sort((a, b) => a.asked_at.localeCompare(b.asked_at))
const strip = ({ asked_by: _by, ...a }: StoredAsk): AskResult => ({ ...a, memories_suggested: 0 })
const titleOf = (q: string) => (q.length > 80 ? `${q.slice(0, 79).trim()}…` : q)
function conversationsOf(user: string): Conversation[] {
  const by = new Map<string, StoredAsk[]>()
  for (const a of asks.get()) if (a.asked_by === user) by.set(a.conversation_id, [...(by.get(a.conversation_id) ?? []), a])
  return [...by.entries()].map(([id, l]) => {
    const s = [...l].sort((a, b) => a.asked_at.localeCompare(b.asked_at))
    return { id, title: titleOf(s[0]!.question), started_at: s[0]!.asked_at, updated_at: s[s.length - 1]!.asked_at, turns: s.length }
  }).sort((a, b) => b.updated_at.localeCompare(a.updated_at)).slice(0, ASK_CONVERSATIONS)
}
/** Keeps a turn and the person's 50 most recently used conversations, as the box does. */
function keepAsk(a: AskResult) {
  asks.update((l) => [{ ...a, asked_by: me() }, ...l])
  const keep = new Set(conversationsOf(me()).map((c) => c.id))
  asks.update((l) => l.filter((x) => x.asked_by !== me() || keep.has(x.conversation_id)))
}
/** The steps of the questions running now, by the progress id the page made. */
const running = new Map<string, AskProgress>()
/** Up to three questions worth asking, from the sample data (modules/ai: no AI call). */
function suggestions(): AskSuggestion[] {
  const assets = assetsStore.get()
  const nameOf = (a: (typeof assets)[number]) => a.name ?? a.hostname ?? a.ip
  const out: AskSuggestion[] = []
  if (findingsStore.get().some((f) => f.status === 'confirmed' || f.status === 'suspected')) out.push({ key: 'fix_first', device: '' })
  for (const [port, key] of [[3389, 'limit_rdp'], [23, 'close_telnet'], [445, 'limit_smb']] as const) {
    const a = assets.find((x) => x.services.some((s) => s.port === port))
    if (a) out.push({ key, device: nameOf(a) })
  }
  if (assets.some((a) => !a.approved)) out.push({ key: 'review_devices', device: '' })
  return out.slice(0, 3)
}
const digests = collection<Record<string, LogDigest>>('ai_log_digests', () => ({}))

const vulnOf = (id: string) => vulns.find((v) => v.cve === id.toUpperCase())
const kevKey = (v: Kev) => `${v.vendor.toLowerCase()}|${v.product.toLowerCase()}`

function buildExplain(v: Kev): Omit<ExplainResult, 'cached' | 'generated_at' | 'model' | 'profile' | 'tokens'> {
  const matched = assetsStore.get().filter((a) => a.software.some((s) => s.kev.includes(kevKey(v))))
  const names = matched.map((a) => a.hostname ?? a.ip)
  const confirmed = findingsStore.get().some((f) => f.cve === v.cve && f.status === 'confirmed')
  const kinds = new Set(matched.map((a) => a.kind))
  const temp: string[] = []
  if (kinds.has('nas')) temp.push('Cut NAS access from the Internet: remove the port forward on the firewall and use the VPN only.')
  if (kinds.has('server') && v.vendor === 'WordPress') temp.push('Block /wp-content/upgrade and /wp-admin/ from the Internet until the update is done.')
  if (kinds.has('server') && v.vendor === 'Microsoft') temp.push('Only allow RDP and SMB to this server from the admin network or VPN.')
  if (!temp.length) temp.push('Limit access to the affected service to the IPs that need it until it is patched.')
  const none = matched.length === 0
  const links = v.links.slice(0, 2).map((url) => ({ title: new URL(url).hostname.replace(/^www\./, ''), url }))
  const answers: ExplainResult['answers'] = [
    { key: 'affected', links: [], text: none
      ? `Your inventory has no ${v.vendor} ${v.product}, so this vulnerability affects no device the box knows about.`
      : `You have ${v.vendor} ${v.product} on ${names.join(', ')}. ${confirmed ? 'A safe scan sample confirmed the vulnerability exists.' : 'It is not confirmed whether the version is in the affected range, so treat it as suspected until checked.'}` },
    { key: 'fix', links, text: `Open the vendor advisory (${v.links[0] ?? 'vendor page'}) and update to the patched build for the version you run.` },
    { key: 'workaround', links: [], text: none ? 'No workaround is needed while no device matches.' : temp[0]! },
    { key: 'urgency', links: [], text: `This vulnerability is being exploited in the wild (CISA KEV, added ${fmtDay(v.date_added)}).${v.ransomware ? ' It has been used for ransomware.' : ''}` },
  ]
  return {
    cve: v.cve,
    affected: none ? 'no' : confirmed ? 'yes' : 'unknown',
    answers,
    citations: [...links, { title: `Inventory: ${boxApart(matched)} matching` }],
  }
}

function buildNews(v: Kev): Omit<NewsResult, 'generated_at' | 'model' | 'profile' | 'tokens'> {
  const advisory = v.links[0] ?? `https://nvd.nist.gov/vuln/detail/${v.cve}`
  const host = new URL(advisory).hostname.replace(/^www\./, '')
  const sources: FetchedSource[] = [
    { kind: 'advisory', title: `Vendor advisory (${host})`, url: advisory, status: 'ok', note: 'Fetched, 14 KB' },
    { kind: 'github', title: `GitHub: search ${v.cve}`, url: `https://github.com/search?q=${v.cve}&type=repositories`, status: 'ok', note: v.has_template ? 'A check template exists in nuclei-templates and public repositories' : 'No public exploit repository found' },
    { kind: 'rss', title: 'watchTowr Labs (RSS)', url: 'https://labs.watchtowr.com/rss/', status: 'ok', note: 'No post mentions this CVE' },
    { kind: 'rss', title: 'GreyNoise (RSS)', url: 'https://www.greynoise.io/blog/rss.xml', status: 'failed', note: 'Timed out after 15 seconds, source skipped' },
  ]
  const lines = [
    `Exploited: yes. CISA added ${v.cve} to the exploited list on ${fmtDay(v.date_added)}${v.ransomware ? ' and recorded it in ransomware campaigns' : ''}.`,
    v.has_template ? 'Public exploit code or check template: yes. Attackers do not need to write their own tools, so act early.' : 'Public exploit code: not seen in the sources fetched. That does not mean safe: exploitation may be circulating privately.',
    `Vendor mitigation: see the advisory at ${host}. While waiting to patch, limit Internet access to the affected service.`,
    'The GreyNoise source could not be fetched, so the summary has no real Internet scanning data.',
  ]
  return { cve: v.cve, sources, lines, citations: sources.filter((s) => s.status === 'ok').map((s) => ({ title: s.title, url: s.url })) }
}

function buildDigest(tier: AiTier): Omit<LogDigest, 'generated_at' | 'model' | 'profile' | 'tokens'> {
  // the same words as the box (modules/ai/logdigest.go digestCadence): every digest is made when someone asks
  const cadence = tier === 'min' ? 'A short summary of the most serious points, made when you ask' : tier === 'med' ? 'A full summary of new kinds of line, spikes and bad connections, made when you ask' : 'A full summary made when you ask, with the AI checking points through read-only tools (what the logs counted for an address, devices, threat feeds, the exploited list)'
  // Clean install: no log source has sent anything yet, so there is nothing to summarise; no AI call, no tokens spent.
  if (dataMode() === 'clean') return { tier, cadence, empty: true, summary: 'There are no log events to summarise yet. Add a log source on the Logs page; once events arrive, the summary appears here.', items: [], tool_calls: [], memories_suggested: 0 }
  const as = assetsStore.get()
  const nm = (id: string, fb: string) => as.find((a) => a.id === id)?.hostname ?? fb
  const ipOf = (id: string, fb: string) => as.find((a) => a.id === id)?.ip ?? fb
  const unapproved = as.filter((a) => !a.approved)
  const rdp: DigestItem = { severity: 'high', title: `${nm('a-srvad', 'SRV-AD')} is under RDP password guessing from 103.75.190.12`, asset_id: 'a-srvad', evidence: [`EventID 4625 ${nm('a-srvad', 'SRV-AD')} user=administrator src=103.75.190.12 (1,240 times in the last hour)`], recommendation: 'Close port 3389 to the Internet, allow RDP only through the VPN and lock accounts after 5 failures.' }
  const tor: DigestItem = { severity: 'high', title: `${nm('a-pc03', 'PC-ACCOUNTS-03')} connects to an IP on the bad list`, asset_id: 'a-pc03', evidence: [`FW-HQ allow ${ipOf('a-pc03', '192.168.10.103')} -> 185.220.101.47:443 (Tor exit node), 14 times`], recommendation: 'Isolate the device from the network, scan for malware and change the passwords used on it.' }
  const cam: DigestItem = { severity: 'medium', title: `${nm('a-cam01', 'CAM-GATE')} outbound traffic spiked`, asset_id: 'a-cam01', evidence: [`${ipOf('a-cam01', '192.168.20.11')} -> 45.148.10.95:80, 4.2 GB in 6 hours (normally about 120 MB)`], recommendation: 'Change the camera default password and block it from the Internet; the destination 45.148.10.95 is on the bad IP list.' }
  // the blocked hit of the logs mock (b-3): the box tells the AI it was a blocked attempt, so the AI does not call it a connection
  const tried: DigestItem = { severity: 'medium', title: '192.168.10.157 tried to reach 45.148.10.95; FW-HQ blocked it', evidence: ['FW-HQ deny 192.168.10.157 -> 45.148.10.95 (ET Open compromised, IPsum), a blocked attempt'], recommendation: 'Nothing got through, but a device that tries to reach a listed address may be infected: find out what on 192.168.10.157 made the request.' }
  const fresh: DigestItem = { severity: 'info', title: `${plural(unapproved.length, 'new unapproved device')} in 7 days`, evidence: unapproved.map((a) => `DHCP ${a.ip} mac=${a.mac ?? 'unknown'} (${a.hostname ?? 'no name'})`), recommendation: 'Open Devices to approve or mark as unknown.' }
  const items = tier === 'min' ? [rdp, tor] : tier === 'med' ? [rdp, tor, cam, tried, ...(unapproved.length ? [fresh] : [])] : [{ ...rdp, recommendation: `${rdp.recommendation} Checked: no successful logon (4624) from this IP within ±1 hour.` }, tor, cam, tried, ...(unapproved.length ? [fresh] : [])]
  const tool_calls: ToolCall[] = tier === 'max' ? [
    { tool: 'events_around', args: '{"ip": "103.75.190.12", "window": "±1h"}', result: '1,240 events 4625, 0 events 4624' },
    { tool: 'lookup_ioc', args: '{"value": "185.220.101.47"}', result: 'Tor exit node, score 0.92, should be blocked' },
    { tool: 'search_assets', args: '{"ip": "192.168.20.11"}', result: '1 device: CAM-GATE (Hikvision)' },
  ] : []
  const high = items.filter((i) => i.severity === 'high').length
  return { tier, cadence, empty: false, summary: `${plural(items.length, 'point')} worth a look, ${high} high. Handle the first two today.`, items, tool_calls, memories_suggested: 0 }
}
const DIGEST_TOKENS: Record<AiTier, [number, number]> = { min: [2100, 420], med: [4800, 900], max: [9600, 2300] }
const nameOfJob = (job: AiJob) => aiCandidates(job)[0]

export const handlers = [
  ...harnessHandlers,
  ...activityHandlers,
  ...askConnectionHandlers,
  http.get(`${API}/ai/config`, () => guard('viewer') ?? HttpResponse.json(view())),
  http.post(`${API}/ai/pause/resume`, () => {
    const denied = guard('admin'); if (denied) return denied
    if (!aiLimitsStore.get().paused) return fail(409, 'not_paused', 'Background AI jobs are not paused.')
    aiLimitsStore.update((l) => ({ ...l, paused: null }))
    audit('ai.resume', 'background', 'Background AI jobs resumed.')
    return HttpResponse.json({ resumed: true })
  }),
  http.put(`${API}/ai/config`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<ConfigInput>(request)
    if (!['min', 'med', 'max'].includes(String(b.tier))) return fail(400, 'invalid_tier', 'Pick a tier: minimum, medium or maximum.')
    const cap = b.monthly_budget == null ? null : Number(b.monthly_budget) // null: unlimited
    if (cap !== null && (!Number.isSafeInteger(cap) || cap < 1)) return fail(400, 'invalid_cap', 'The monthly AI budget must be a whole number of tokens of at least 1, or unlimited.')
    if (b.daily_reads !== undefined && (!Number.isInteger(b.daily_reads) || b.daily_reads < 1 || b.daily_reads > 5000)) return fail(400, 'invalid_daily_reads', 'The automatic reads a day must be a whole number from 1 to 5000.')
    if (b.research_mode !== undefined && !['economy', 'balanced', 'thorough'].includes(b.research_mode)) return fail(400, 'invalid_research_mode', 'Pick a research mode: economy, balanced or thorough.')
    if (b.research_share !== undefined && (!Number.isInteger(b.research_share) || b.research_share < 1 || b.research_share > 100)) return fail(400, 'invalid_research_share', 'The research share must be a whole percent from 1 to 100.')
    aiConfigStore.update((c) => ({ ...c, tier: b.tier as AiTier, monthly_budget: cap, redact_pii: b.redact_pii !== false }))
    research.update((r) => ({ ...r, mode: b.research_mode ?? r.mode, share: b.research_share ?? r.share, oldBoxOnly: b.research_old_box_only ?? r.oldBoxOnly }))
    for (const k of ['run_limit', 'conversation_limit', 'repeat_limit', 'hourly_limit'] as const) {
      const v = b[k]
      if (v === undefined) continue
      if (v !== null && (!Number.isSafeInteger(v) || v < 1 || (k === 'repeat_limit' && v > 1000))) return fail(400, 'invalid_limit', 'A safety limit must be a whole number of at least 1, or off.')
      aiLimitsStore.update((l) => ({ ...l, [k]: v }))
    }
    autoReads.update((a) => ({ ...a, on: b.auto_read ?? a.on, daily: b.daily_reads ?? a.daily }))
    const autoRead = autoReads.get()
    audit('ai.config', 'tier', `tier=${b.tier}, monthly_budget=${cap ?? 'unlimited'}, redact_pii=${b.redact_pii !== false}, auto_read=${autoRead.on}, daily_reads=${autoRead.daily}`)
    return HttpResponse.json(view())
  }),

  http.get(`${API}/ai/profiles`, () => guard('viewer') ?? HttpResponse.json({ items: aiProfilesStore.get().map(profileView) })),
  http.post(`${API}/ai/profiles`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<ProfileInput>(request)
    const ok = checkProfile(b); if (ok instanceof Response) return ok
    const bad = capError(b); if (bad) return bad
    if (aiProfilesStore.get().length >= 12) return fail(400, 'too_many', 'A box holds up to 12 AI profiles. Remove one you no longer use.')
    const p = toStored(b as ProfileInput, ok, newId('p'))
    aiProfilesStore.update((l) => [...l, p])
    setLastTest(p.id, draftTestOf(p)); endDraftTest() // the Add dialog's test of these settings
    // A job with no primary profile takes the new profile (if allowed) so it is usable right after adding.
    aiAssignStore.update((a) => ({ ...a, jobs: Object.fromEntries(AI_JOBS.map((j) => [j.id, !a.jobs[j.id].primary && allowed(p, j.id, a.internal_only) ? { ...a.jobs[j.id], primary: p.id } : a.jobs[j.id]])) as AiAssign }))
    syncConfig()
    audit('ai.profile.add', p.name, `${p.kind}, ${p.location}, model=${p.model}${ok.key ? ', key set' : ''}`)
    return HttpResponse.json(profileView(p))
  }),
  http.put(`${API}/ai/profiles/:id`, async ({ request, params }) => {
    const denied = guard('admin'); if (denied) return denied
    const cur = aiProfilesStore.get().find((p) => p.id === params.id)
    if (!cur) return fail(404, 'not_found', 'This AI profile no longer exists.')
    const b = await body<ProfileInput>(request)
    const ok = checkProfile(b, cur); if (ok instanceof Response) return ok
    const bad = capError(b); if (bad) return bad
    const p = toStored(b as ProfileInput, ok, cur.id, cur)
    // Switching to cloud while the privacy rule is on: remove it from internal-data jobs so nothing is sent by mistake.
    const a = aiAssignStore.get()
    const dropped = AI_JOBS.filter((j) => (a.jobs[j.id].primary === p.id || a.jobs[j.id].fallback === p.id) && !allowed(p, j.id, a.internal_only))
    if (dropped.length) return fail(400, 'privacy_rule', `This profile is assigned to ${dropped.map((j) => JOB_NAME[j.id]).join(', ')}, which send internal data, and the privacy rule only allows internal profiles. Unassign it there first or switch the rule off.`)
    aiProfilesStore.update((l) => l.map((x) => (x.id === p.id ? p : x)))
    if (!sameConnection(cur, p)) setLastTest(p.id, draftTestOf(p)) // another address, model, key (the mock keeps only its last 4) or place: the old test does not hold, the dialog's test of the new one does
    endDraftTest()
    syncConfig()
    audit('ai.profile.edit', p.name, `${p.kind}, ${p.location}, model=${p.model}${ok.key ? ', key changed' : ''}`)
    return HttpResponse.json(profileView(p))
  }),
  http.delete(`${API}/ai/profiles/:id`, ({ params }) => {
    const denied = guard('admin'); if (denied) return denied
    const cur = aiProfilesStore.get().find((p) => p.id === params.id)
    if (!cur) return fail(404, 'not_found', 'This AI profile no longer exists.')
    const cleared: AiJob[] = []
    aiAssignStore.update((a) => ({ ...a, jobs: Object.fromEntries(AI_JOBS.map((j) => {
      const s = a.jobs[j.id]
      if (s.primary !== cur.id && s.fallback !== cur.id) return [j.id, s]
      cleared.push(j.id)
      // when the primary profile is deleted, the fallback becomes the primary
      return [j.id, s.primary === cur.id ? { primary: s.fallback, fallback: null } : { primary: s.primary, fallback: null }]
    })) as AiAssign }))
    aiProfilesStore.update((l) => l.filter((p) => p.id !== cur.id))
    setLastTest(cur.id, null)
    syncConfig()
    audit('ai.profile.remove', cur.name)
    return HttpResponse.json({ cleared_jobs: cleared })
  }),
  http.post(`${API}/ai/profiles/test`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<ProfileInput>(request)
    const cur = b.id ? aiProfilesStore.get().find((p) => p.id === b.id) : undefined
    const ok = checkProfile({ ...b, name: b.name || cur?.name || 'Test', monthly_budget: 1000 }, cur); if (ok instanceof Response) return ok
    // a test of the profile exactly as saved is its last test (the saved key typed again counts, like the box); a test of other settings waits for the profile saved with them
    const asSaved = cur && sameConnection(cur, toStored({ ...(b as ProfileInput), monthly_budget: cur.monthly_budget }, ok, cur.id, cur)) ? cur : undefined
    const tried = toStored({ ...(b as ProfileInput), monthly_budget: 1000 }, ok, cur?.id ?? 'draft', cur)
    const record = (t: LastTest) => { if (asSaved) setLastTest(asSaved.id, t); else draftTests.update((m) => ({ ...m, [me()]: { p: tried, test: t, at: Date.now() } })) }
    const failed = (code: string, msg: string) => { record({ at: nowIso(), ok: false, detail: msg }); return fail(502, code, msg) }
    if (ok.url.hostname.includes('unreachable')) return failed('unreachable', `Could not connect to ${ok.url.hostname}. Check the address, the box's network and the firewall.`)
    if (ok.key?.startsWith('bad')) return failed('key_rejected', 'The provider rejected the key (HTTP 401). Check the key has not expired and belongs to this provider.')
    record({ at: nowIso(), ok: true, detail: '' })
    recordAiRun('connection-test', 42, 9, b.model, { id: cur?.id ?? 'draft', name: ok.name, kind: b.kind!, api_style: ok.style, base_url: ok.url.toString(), model: b.model!, key_last4: null, location: b.location!, monthly_budget: 1000 })
    recordActivity({ job: 'connection-test', profile: ok.name, model: b.model!, hooks: [], tools: [], input: 'ping', output: 'pong', summary: `Connection test of ${ok.name}`, tokens_in: 42, tokens_out: 9, result: 'ok' }) // three requests: plain, tools, JSON format
    audit('ai.test', ok.name, `model=${b.model}`)
    return HttpResponse.json({ ok: true, latency_ms: b.location === 'internal' ? 180 : 420, tokens_in: 42, tokens_out: 9, capabilities: { tools: true, structured: true } })
  }),

  http.post(`${API}/ai/profiles/models`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<ProfileInput>(request)
    const cur = b.id ? aiProfilesStore.get().find((p) => p.id === b.id) : undefined
    const ok = checkProfile({ ...b, name: 'Models', model: 'list', monthly_budget: 1000 }, cur); if (ok instanceof Response) return ok
    if (ok.url.hostname.includes('unreachable')) return fail(502, 'unreachable', `Could not connect to ${ok.url.hostname}. Check the address, the box's network and the firewall.`)
    if (ok.key?.startsWith('bad')) return fail(502, 'key_rejected', 'The provider rejected the key (HTTP 401). Check the key has not expired and belongs to this provider.')
    const models = ok.url.hostname === 'opencode.ai' ? ['claude-haiku-5-5', 'glm-5.3-flash', 'gpt-6-luna', 'kimi-k3', 'qwen3.8-flash'] : b.kind === 'anthropic' ? ['claude-haiku-5-5', 'claude-sonnet-5-5'] : ['qwen3:8b', 'llama4:latest']
    return HttpResponse.json({ models })
  }),

  http.get(`${API}/ai/assignments`, () => guard('viewer') ?? HttpResponse.json(aiAssignStore.get())),
  http.put(`${API}/ai/assignments`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const ok = checkAssign(await body<Assignments>(request)); if (ok instanceof Response) return ok
    aiAssignStore.set(ok)
    audit('ai.assign', 'jobs', `privacy rule ${ok.internal_only ? 'on' : 'off'}`)
    return HttpResponse.json(ok)
  }),
  http.get(`${API}/ai/assignments/suggestion`, ({ request }) => {
    const denied = guard('viewer'); if (denied) return denied
    return HttpResponse.json(suggest(new URL(request.url).searchParams.get('internal_only') === 'true'))
  }),

  http.get(`${API}/ai/usage`, () => guard('viewer') ?? HttpResponse.json(usage())),
  http.get(`${API}/ai/runs`, () => guard('viewer') ?? HttpResponse.json({ items: allRuns().slice(0, 200) })),
  http.get(`${API}/ai/ask/suggestions`, () => guard('operator') ?? HttpResponse.json({ items: suggestions() })),
  http.get(`${API}/ai/ask/progress/:id`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    const p = running.get(String(params.id))
    return p ? HttpResponse.json(p) : fail(404, 'not_found', 'No question is running under this id.')
  }),
  http.get(`${API}/ai/conversations`, () => guard('viewer') ?? HttpResponse.json({ items: conversationsOf(me()) })),
  http.get(`${API}/ai/conversations/:id`, ({ params }) => {
    const denied = guard('viewer'); if (denied) return denied
    const turns = turnsOf(String(params.id))
    if (!turns.length) return fail(404, 'conversation_not_found', 'This conversation does not exist, or it was removed. Start a new one.')
    return HttpResponse.json({ id: String(params.id), title: titleOf(turns[0]!.question), turns: turns.map(strip) })
  }),
  http.delete(`${API}/ai/conversations/:id`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    const n = turnsOf(String(params.id)).length
    if (!n) return fail(404, 'conversation_not_found', 'This conversation does not exist, or it was removed. Start a new one.')
    asks.update((l) => l.filter((a) => !(a.conversation_id === String(params.id) && a.asked_by === me())))
    return HttpResponse.json({ deleted: n })
  }),

  http.post(`${API}/ai/ask`, async ({ request }) => {
    const denied = guard('operator'); if (denied) return denied
    const b = await body<{ question: string; conversation_id?: string; progress_id?: string; about?: { kind: string; id: string } }>(request)
    const q = String(b.question ?? '').trim()
    if (!aiAvailable('ask-my-data')) return notReady('ask-my-data')
    if (q.length < 3 || q.length > 2000) return fail(400, 'invalid_question', 'The question must be 3 to 2000 characters. For example: "Which machines still expose RDP?"')
    const conversation_id = b.conversation_id ?? newId('chat')
    if (b.conversation_id) {
      const n = turnsOf(b.conversation_id).length
      if (!n) return fail(404, 'conversation_not_found', 'This conversation does not exist, or it was removed. Start a new one.')
      if (n >= ASK_TURNS) return fail(409, 'conversation_full', `This conversation has reached ${ASK_TURNS} questions. Start a new conversation; the earlier ones stay in the list.`)
    }
    if (skillsView().find((k) => k.id === 'ask-my-data')?.enabled === false) return fail(409, 'skill_off', 'The "Ask your data" skill is turned off. Turn it on in Settings, AI assistant, Skills.')
    // A hook before sending to the AI (S-AI-7): block/hold means no AI call and no tokens spent; mask means the masked question goes on and is the one stored.
    const defs = activeDefs()
    const pre = runHooks(q, 'before_ai', defs)
    const at = (step: AskHookHit['step'], hits: HookHit[], tool?: string): AskHookHit[] => hits.map((h) => ({ ...h, step, ...(tool ? { tool } : {}) }))
    const hooks: AskHookHit[] = at('question', pre.hits)
    if (pre.outcome === 'blocked' || pre.outcome === 'held') {
      const refused: AskResult = { id: newId('ask'), conversation_id, question: pre.hits.some((h) => h.id === 'block-pii') ? '[question hidden: contains personal data]' : q, asked_at: nowIso(), answer: [pre.text], table: null, commands: [], actions: [], tool_calls: [], citations: [], model: '', profile: '', tokens: { input: 0, output: 0 }, hooks, memories_suggested: 0 }
      keepAsk(refused)
      recordActivity({ job: 'ask-my-data', profile: '', model: '', hooks: pre.hits.map((h) => h.name), tools: [], input: q, output: pre.text, summary: `Question not sent: ${pre.text}`, tokens_in: 0, tokens_out: 0, result: 'blocked_by_hook' })
      return HttpResponse.json(refused)
    }
    const sent = pre.text
    // what the person came from (about): the sample answers name the device, the box adds its facts
    const aboutDevice = b.about?.kind === 'device' ? assetsStore.get().find((a) => a.id === b.about!.id) : undefined
    const ans = answerQuestion(aboutDevice ? `${sent} ${aboutDevice.name ?? aboutDevice.hostname ?? aboutDevice.ip}` : sent)
    if (b.progress_id) {
      running.set(b.progress_id, { steps: ans.tool_calls.map((tc) => ({ tool: tc.tool, area: '', result: tc.result })), writing: true })
      // in the browser the sample answer takes a moment, so the steps can be seen
      await delay(import.meta.env.MODE === 'test' ? 0 : 2000)
      running.delete(b.progress_id)
    }
    // A hook before calling a tool and after the AI answers
    ans.tool_calls = ans.tool_calls.map((tc) => {
      const r = runHooks(tc.args, 'before_tool', defs)
      hooks.push(...at('tool_call', r.hits, tc.tool))
      return r.outcome === 'blocked' ? { ...tc, result: `Blocked: ${r.text}` } : r.outcome === 'held' ? { ...tc, result: `Waiting for approval: ${r.text}` } : { ...tc, args: r.text }
    })
    const lines = ans.answer.map((line) => runHooks(line, 'after_ai', defs))
    for (const l of lines) hooks.push(...at('answer', l.hits))
    const stop = lines.find((l) => l.outcome === 'blocked' || l.outcome === 'held')
    ans.answer = stop ? [stop.text] : lines.map((l) => l.text)
    if (stop) { ans.table = null; ans.commands = []; ans.actions = [] }
    const rows = ans.table?.rows.length ?? 0
    const tin = 820 + rows * 35, tout = 140 + rows * 22
    const uniqNames = [...new Set(hooks.map((h) => h.name))]
    const tools = ans.tool_calls.map((tc) => ({ name: tc.tool, access: 'read' as const, args: tc.args.slice(0, 120) }))
    const c = runJob('ask-my-data', tin, tout, sent.slice(0, 80), { hooks: uniqNames, tools, input: sent, output: ans.answer.join('\n'), summary: `Answered: ${sent.slice(0, 80)}`, result: stop || ans.tool_calls.some((tc) => /^(Blocked|Waiting for approval)/.test(tc.result)) ? 'blocked_by_hook' : undefined }); if (c.error) return c.error
    // When a memory is used, record its last use
    const words = new Set(sent.toLowerCase().split(/[^a-z0-9-]+/).filter((w) => w.length >= 5))
    memoryStore.update((l) => l.map((m) => (m.enabled && m.text.toLowerCase().split(/[^a-z0-9-]+/).some((w) => words.has(w)) ? { ...m, last_used_at: nowIso() } : m)))
    const uniq = hooks.filter((h, i) => hooks.findIndex((x) => x.id === h.id && x.action === h.action && x.when === h.when && x.message === h.message && x.step === h.step && x.tool === h.tool) === i)
    const res: AskResult = { id: newId('ask'), conversation_id, question: sent, asked_at: nowIso(), ...ans, commands: ans.commands ?? [], actions: ans.actions ?? [], model: c.profile!.model, profile: c.profile!.name, tokens: { input: tin, output: tout }, hooks: uniq, memories_suggested: 0 }
    keepAsk(res)
    // memory suggestions (S-AI-7): at most one per answer that used a tool, only while allowed, never the same text twice; history reads back 0
    const fact = 'FW-HQ is the only firewall and the gateway of the office network.'
    const fresh = !stop && ans.tool_calls.length > 0 && memorySettings.get().suggest_enabled && !suggestionsStore.get().some((x) => x.text === fact) && !memoryStore.get().some((x) => x.text === fact) && !rejectedTexts.get().includes(fact)
    if (fresh) suggestionsStore.update((l) => [...l, { id: newId('sg'), text: fact, created_at: nowIso(), evidence: `From the question "${sent.slice(0, 150)}"; tools read: ${[...new Set(ans.tool_calls.map((tc) => tc.tool))].join(', ')}` }])
    return HttpResponse.json({ ...res, memories_suggested: fresh ? 1 : 0 })
  }),

  http.get(`${API}/ai/cve/:id/cached`, ({ params }) => {
    const denied = guard('viewer'); if (denied) return denied
    const id = String(params.id).toUpperCase()
    const ex = explains.get()[id]
    return HttpResponse.json({ explain: ex ? { ...ex, cached: true } : null, news: news.get()[id] ?? null })
  }),

  http.post(`${API}/ai/cve/:id/explain`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    if (!aiAvailable('explain-finding')) return notReady('explain-finding')
    const id = String(params.id)
    if (!CVE_RE.test(id)) return fail(400, 'invalid_cve', 'A CVE ID looks like CVE-2022-27593.')
    const v = vulnOf(id)
    if (!v) return fail(404, 'unknown_cve', "The box's catalogue has no record of this CVE. The AI only answers about CVEs the box has data for.")
    const hit = explains.get()[v.cve]
    if (hit) return HttpResponse.json({ ...hit, cached: true })
    const base = buildExplain(v)
    const tin = 1800 + (base.affected === 'no' ? 0 : 450), tout = base.affected === 'no' ? 180 : 780
    const c = runJob('explain-finding', tin, tout, v.cve, { input: `explain ${v.cve}`, output: JSON.stringify(base), summary: `Explained ${v.cve} for the devices on this network` }); if (c.error) return c.error
    const res: ExplainResult = { ...base, cached: false, generated_at: nowIso(), model: c.profile!.model, profile: c.profile!.name, tokens: { input: tin, output: tout } }
    explains.update((m) => ({ ...m, [v.cve]: res }))
    return HttpResponse.json(res)
  }),

  http.post(`${API}/ai/cve/:id/news`, ({ params }) => {
    const denied = guard('operator'); if (denied) return denied
    if (!aiAvailable('cve-news')) return notReady('cve-news')
    const id = String(params.id)
    if (!CVE_RE.test(id)) return fail(400, 'invalid_cve', 'A CVE ID looks like CVE-2022-27593.')
    const v = vulnOf(id)
    if (!v) return fail(404, 'unknown_cve', 'This CVE is not on the exploited list the box holds, so the box has no source to fetch.')
    const tin = 3400, tout = 700
    const news0 = buildNews(v)
    const c = runJob('cve-news', tin, tout, v.cve, { input: `news ${v.cve}`, output: JSON.stringify(news0), summary: `Summarised advisories for ${v.cve}` }); if (c.error) return c.error // the box fetches the sources itself: the job has no tool (INV-3, FORBID-6)
    const res: NewsResult = { ...news0, generated_at: nowIso(), model: c.profile!.model, profile: c.profile!.name, tokens: { input: tin, output: tout } }
    news.update((m) => ({ ...m, [v.cve]: res }))
    return HttpResponse.json(res)
  }),

  http.get(`${API}/ai/logs/digest`, () => {
    const denied = guard('viewer'); if (denied) return denied
    if (!aiAvailable('log-digest')) return notReady('log-digest')
    const tier = aiConfigStore.get().tier
    const stored = digests.get()[tier]
    if (stored) return HttpResponse.json({ digest: stored })
    const [i, o] = DIGEST_TOKENS[tier]
    const d = buildDigest(tier)
    const p = nameOfJob('log-digest')!
    return HttpResponse.json({ digest: { ...d, generated_at: new Date(Date.now() - (d.empty ? 0 : 36e5)).toISOString(), model: p.model, profile: p.name, tokens: d.empty ? { input: 0, output: 0 } : { input: i, output: o } } })
  }),

  http.post(`${API}/ai/logs/digest`, () => {
    const denied = guard('operator'); if (denied) return denied
    if (!aiAvailable('log-digest')) return notReady('log-digest')
    const tier0 = aiConfigStore.get().tier
    if (buildDigest(tier0).empty) {
      const p = nameOfJob('log-digest')!
      return HttpResponse.json({ digest: { ...buildDigest(tier0), generated_at: nowIso(), model: p.model, profile: p.name, tokens: { input: 0, output: 0 } } satisfies LogDigest })
    }
    const [i, o] = DIGEST_TOKENS[tier0]
    const c = runJob('log-digest', i, o, `tier ${tier0}`, { input: `digest tier ${tier0}`, output: JSON.stringify(buildDigest(tier0)), summary: 'Log digest regenerated', tools: [{ name: 'query_logs', access: 'read', args: `tier=${tier0}` }] }); if (c.error) return c.error
    const t = aiConfigStore.get().tier // may have just been lowered
    const d: LogDigest = { ...buildDigest(t), generated_at: nowIso(), model: c.profile!.model, profile: c.profile!.name, tokens: { input: i, output: o } }
    digests.update((m) => ({ ...m, [t]: d }))
    // memory suggestions (S-AI-7): only while allowed, never the same text twice; the stored digest reads back 0
    const fact = 'SRV-AD receives RDP only through the VPN.'
    const fresh = memorySettings.get().suggest_enabled && !suggestionsStore.get().some((x) => x.text === fact) && !memoryStore.get().some((x) => x.text === fact) && !rejectedTexts.get().includes(fact)
    if (fresh) suggestionsStore.update((l) => [...l, { id: newId('sg'), text: fact, created_at: nowIso(), evidence: `From the log summary of ${new Date().toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })}` }])
    return HttpResponse.json({ digest: { ...d, memories_suggested: fresh ? 1 : 0 } })
  }),
]
