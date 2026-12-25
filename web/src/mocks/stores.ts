// Tables shared between modules in the mock: session, users, modules, assets, audit.
// Each module's own tables are in features/<m>/mocks.ts.
import { collection, dataMode, newId, nowIso, peek } from './db'
import { canonHash, GENESIS } from '@/lib/chain'
import type { Role } from '@/lib/session'
import type { InstallKind, ModuleId, ModuleState } from '@/lib/modules'
import type { Asset, Finding } from '@/lib/types'
import { realSessionOn, realUser } from './realSession'
import { seedAssets } from './seed/assets'
import { seedFindings } from './seed/findings'

export interface User { id: string; name: string; email: string; role: Role; password: string; twofa: boolean; /** The two-step type; missing = 'app' when twofa is on */ twofa_method?: 'app' | 'email' | null; created_at: string; last_login: string | null; disabled?: boolean; /** The password was set by an administrator; set until the user changes it. A time in the past = expired. */ temp_password_expires_at?: string | null; /** Made by an SSO sign-in; (issuer, subject) of the IdP identity. No Vedette password. */ sso?: { iss: string; sub: string } | null }

/** How long an administrator-set password works. */
export const TEMP_PASSWORD_HOURS = 72
export const tempExpiry = () => new Date(Date.now() + TEMP_PASSWORD_HOURS * 3_600_000).toISOString()

export const DEMO_PASSWORD = 'vedette-demo'

export const usersStore = collection<User[]>('core_users', () => [
  { id: 'u-admin', name: 'Admin', email: 'admin@acme.example', role: 'admin', password: DEMO_PASSWORD, twofa: false, created_at: '2026-10-01T02:00:00Z', last_login: null },
  { id: 'u-op', name: 'IT Operator', email: 'it@acme.example', role: 'operator', password: DEMO_PASSWORD, twofa: false, created_at: '2026-10-01T02:00:00Z', last_login: null },
  { id: 'u-view', name: 'Director', email: 'director@acme.example', role: 'viewer', password: DEMO_PASSWORD, twofa: false, created_at: '2026-10-02T02:00:00Z', last_login: null },
], () => [])

export const sessionStore = collection<{ userId: string | null }>('core_session', () => ({ userId: null }))
export const orgStore = collection<{ name: string; setup_complete: boolean; timezone: string }>('core_org', () => ({ name: 'Sample Company', setup_complete: false, timezone: 'Asia/Ho_Chi_Minh' }), () => ({ name: '', setup_complete: false, timezone: 'Asia/Ho_Chi_Minh' }))

const MODULES: Array<Omit<ModuleState, 'enabled_at' | 'available'>> = [
  { id: 'core', enabled: true, tier: 'core', depends: [] },
  { id: 'feeds', enabled: true, tier: 'standard', depends: ['core'] },
  { id: 'inventory', enabled: true, tier: 'standard', depends: ['core', 'feeds'] },
  { id: 'notify', enabled: true, tier: 'standard', depends: ['core'] },
  { id: 'sensor-passive', enabled: true, tier: 'standard', depends: ['inventory'] },
  { id: 'sensor-active', enabled: true, tier: 'standard', depends: ['inventory'] },
  // findings is its own module (fnd_*, on by default); mitigation only adds the "What to do" packs and needs findings.
  { id: 'findings', enabled: true, tier: 'standard', depends: ['feeds', 'inventory'] },
  { id: 'mitigation', enabled: true, tier: 'standard', depends: ['findings'] },
  { id: 'exposure', enabled: true, tier: 'optional', depends: ['inventory'] },
  { id: 'scan', enabled: true, tier: 'optional', depends: ['inventory', 'feeds'] },
  { id: 'scan-credentialed', enabled: false, tier: 'optional', depends: ['inventory', 'scan'] },
  { id: 'honeypot', enabled: true, tier: 'optional', depends: ['inventory'] },
  { id: 'logs', enabled: true, tier: 'optional', depends: ['feeds', 'inventory'] },
  { id: 'ids', enabled: true, tier: 'optional', depends: ['inventory', 'logs'] },
  { id: 'agent-intake', enabled: false, tier: 'optional', depends: ['inventory'] },
  { id: 'ai', enabled: true, tier: 'optional', depends: ['core'] },
  { id: 'reports', enabled: true, tier: 'optional', depends: ['inventory', 'feeds', 'notify'] },
  { id: 'mcp-server', enabled: false, tier: 'optional', depends: ['core'] },
  { id: 'auth-oidc', enabled: false, tier: 'optional', depends: ['core'] },
  // The AI proposes responses (on). Executing approved actions is a separate switch inside the module, OFF by default.
  { id: 'response', enabled: true, tier: 'optional', depends: ['ai', 'notify', 'inventory'] },
]
export const modulesStore = collection<Array<Omit<ModuleState, 'available'>>>('core_modules', () => MODULES.map((m) => ({ ...m, enabled_at: m.enabled ? '2026-10-01T02:00:00Z' : null })))
/** The install kind the mock box answers: appliance by default; a test sets container. */
export const installStore = collection<{ kind: InstallKind }>('core_install', () => ({ kind: 'appliance' }))
/** needs_host in the manifests: what a container-only install cannot run. */
export const NEEDS_HOST: readonly ModuleId[] = ['honeypot', 'scan-credentialed']
export const moduleAvailable = (id: ModuleId) => installStore.get().kind === 'appliance' || !NEEDS_HOST.includes(id)
/** GET /modules as the box answers it. */
export const modulesView = () => ({ modules: modulesStore.get().map((m) => ({ ...m, available: moduleAvailable(m.id) })), install: installStore.get().kind })
export const isOn = (id: ModuleId) => modulesStore.get().find((m) => m.id === id)?.enabled ?? false

export const assetsStore = collection<Asset[]>('inv_assets', seedAssets, () => [])
export const findingsStore = collection<Finding[]>('fnd_finding', seedFindings, () => [])

// core_audit is a hash chain (DATA_MODEL §5.3). Newest first here; each entry's prev_hash is the hash of the one before it in time.
export interface AuditEntry { id: string; ts: string; user: string; action: string; target: string; detail: string | null; prev_hash: string; hash: string; ip?: string; via?: string; via_gateway?: boolean; new_address?: boolean }
export const auditStore = collection<AuditEntry[]>('core_audit', () => [])

/** SYS-3: every mutation writes an audit entry. The preview keeps the latest 1000 lines only because they live in browser storage; the box keeps
 * 365 days, at most 200,000 lines (core INV-37). */
export function audit(action: string, target: string, detail?: string) {
  const u = realSessionOn() ? realUser() : usersStore.get().find((x) => x.id === sessionStore.get().userId)
  auditStore.update((l) => {
    const core = { id: newId('au'), ts: nowIso(), user: u?.email ?? 'system', action, target, detail: detail ?? null, ...(u ? { ip: '192.168.10.50', via: 'web' } : { via: 'system' }), prev_hash: l[0]?.hash ?? GENESIS }
    return [{ ...core, hash: canonHash(core) }, ...l].slice(0, 1000)
  })
}

// BYOK AI (S-AI-1/4): the shared configuration and token gauge; the ai module owns the UI/endpoints; other modules read it to know whether "Ask AI" is usable.
export interface AiConfig { configured: boolean; provider: 'anthropic' | 'openai' | 'gemini' | 'openai-compatible'; base_url: string; model: string; key_last4: string | null; tier: 'min' | 'med' | 'max'; /** null = unlimited */ monthly_budget: number | null; redact_pii: boolean }
export const aiConfigStore = collection<AiConfig>('ai_config', () => ({ configured: true, provider: 'anthropic', base_url: 'https://api.anthropic.com', model: 'claude-haiku-5-5', key_last4: '7Qk2', tier: 'med', monthly_budget: 1_800_000, redact_pii: true }),
  () => ({ configured: false, provider: 'anthropic', base_url: 'https://api.anthropic.com', model: '', key_last4: null, tier: 'min', monthly_budget: 300_000, redact_pii: true }))
export interface AiRun { id: string; ts: string; skill: string; model: string; tokens_in: number; tokens_out: number; status: 'ok' | 'schema_error' | 'capped' | 'failed'; target?: string; /** The name of the AI profile that answered (added later, optional) */ profile?: string; /** true when the primary profile failed, was over its cap or was not allowed, so the fallback profile ran */ fallback?: boolean }
export const aiRunsStore = collection<AiRun[]>('ai_runs', () => [], () => [])
// ---- Several AI models + job assignments. Added at the end; the old fields of aiConfigStore still work:
// `configured` = at least one usable profile (the ai module updates it whenever a profile changes); provider/model/key_last4 mirror the first usable profile.
export type AiJob = 'explain-finding' | 'mitigation-config' | 'cve-news' | 'log-digest' | 'log-investigate' | 'ask-my-data' | 'weekly-report' | 'pdpl-assessment' | 'translate-advisory' | 'response-plan' | 'research-cves'
/** `data`: internal = sends the customer's logs/devices; public = public data only (CVEs, advisories). */
export const AI_JOBS: { id: AiJob; data: 'internal' | 'public' }[] = [
  { id: 'explain-finding', data: 'internal' }, { id: 'mitigation-config', data: 'internal' }, { id: 'cve-news', data: 'public' },
  { id: 'log-digest', data: 'internal' }, { id: 'log-investigate', data: 'internal' }, { id: 'ask-my-data', data: 'internal' },
  { id: 'weekly-report', data: 'internal' }, { id: 'pdpl-assessment', data: 'internal' }, { id: 'translate-advisory', data: 'public' },
  { id: 'response-plan', data: 'internal' }, { id: 'research-cves', data: 'internal' },
]
const JOB_ALIAS: Record<string, AiJob> = { explain: 'explain-finding' }
export const aiJobOf = (skill: string): AiJob | null => (AI_JOBS.some((j) => j.id === skill) ? (skill as AiJob) : JOB_ALIAS[skill] ?? null)
export interface AiProfile {
  id: string; name: string
  kind: 'anthropic' | 'openai' | 'gemini' | 'openai-compatible' | 'custom'
  /** The API type: Chat Completions (OpenAI), Messages (Anthropic) or Gemini. A built-in profile derives it from `kind`. */
  api_style: 'openai' | 'anthropic' | 'gemini'
  base_url: string; model: string; key_last4: string | null
  /** internal = runs inside the company network, data does not leave the network; cloud = a cloud provider */
  location: 'internal' | 'cloud'
  /** The profile's own monthly limit; null = none (the box's budget alone limits it) */
  monthly_budget: number | null
}
export const aiProfileUsable = (p: AiProfile) => p.key_last4 !== null || p.location === 'internal'
const P = (id: string, name: string, kind: AiProfile['kind'], api_style: AiProfile['api_style'], base_url: string, model: string, key_last4: string | null, location: AiProfile['location'], monthly_budget: number | null): AiProfile => ({ id, name, kind, api_style, base_url, model, key_last4, location, monthly_budget })
export const aiProfilesStore = collection<AiProfile[]>('ai_profiles', () => [
  P('p-haiku', 'Claude Haiku', 'anthropic', 'anthropic', 'https://api.anthropic.com', 'claude-haiku-5-5', '7Qk2', 'cloud', 1_800_000),
  P('p-sonnet', 'Claude Sonnet', 'anthropic', 'anthropic', 'https://api.anthropic.com', 'claude-sonnet-5-5', '7Qk2', 'cloud', 900_000),
  P('p-ollama', 'Company Ollama server', 'openai-compatible', 'openai', 'http://192.168.10.40:11434/v1', 'qwen3:8b', null, 'internal', null),
], () => [])
export type AiAssign = Record<AiJob, { primary: string | null; fallback: string | null }>
const noAssign = (): AiAssign => Object.fromEntries(AI_JOBS.map((j) => [j.id, { primary: null, fallback: null }])) as AiAssign
export const aiAssignStore = collection<{ internal_only: boolean; jobs: AiAssign }>('ai_assign', () => ({
  internal_only: false,
  jobs: { ...noAssign(),
    'explain-finding': { primary: 'p-sonnet', fallback: 'p-haiku' }, 'mitigation-config': { primary: 'p-sonnet', fallback: 'p-haiku' },
    'cve-news': { primary: 'p-haiku', fallback: 'p-ollama' }, 'log-digest': { primary: 'p-ollama', fallback: 'p-haiku' },
    'log-investigate': { primary: 'p-ollama', fallback: 'p-sonnet' }, 'ask-my-data': { primary: 'p-sonnet', fallback: 'p-ollama' },
    'weekly-report': { primary: 'p-haiku', fallback: null }, 'pdpl-assessment': { primary: 'p-sonnet', fallback: null }, 'translate-advisory': { primary: 'p-haiku', fallback: null },
    'response-plan': { primary: 'p-sonnet', fallback: 'p-ollama' }, 'research-cves': { primary: 'p-haiku', fallback: 'p-sonnet' },
  },
}), () => ({ internal_only: false, jobs: noAssign() }))
/** The profiles usable for a job, in order primary then fallback; drops profiles that are not usable and cloud profiles when the privacy rule requires internal. */
export function aiCandidates(job: AiJob): AiProfile[] {
  const a = aiAssignStore.get()
  const profiles = aiProfilesStore.get()
  const internalData = AI_JOBS.find((j) => j.id === job)?.data === 'internal'
  return [a.jobs[job]?.primary, a.jobs[job]?.fallback]
    .map((id) => profiles.find((p) => p.id === id))
    .filter((p): p is AiProfile => !!p && aiProfileUsable(p) && !(a.internal_only && internalData && p.location !== 'internal'))
}
/** Record one AI call (the token gauge, S-AI-4). The answering profile = the job's primary profile (the ai module records it itself when it switches to the fallback). */
export function recordAiRun(skill: string, tokens_in: number, tokens_out: number, target?: string, profile?: AiProfile, fallback?: boolean): AiRun {
  const job = aiJobOf(skill)
  const p = profile ?? (job ? aiCandidates(job)[0] : undefined)
  const run: AiRun = { id: newId('ai'), ts: nowIso(), skill, model: p?.model ?? aiConfigStore.get().model, tokens_in, tokens_out, status: 'ok', target, profile: p?.name, fallback }
  aiRunsStore.update((l) => [run, ...l].slice(0, 500))
  return run
}
/** "Ask AI" shows only when the ai module is on, there is a usable profile, and (if a job is named) that job has an allowed profile. */
export const aiAvailable = (job?: AiJob) => {
  if (!isOn('ai') || !aiConfigStore.get().configured) return false
  return job ? aiCandidates(job).length > 0 : AI_JOBS.some((j) => aiCandidates(j.id).length > 0)
}

/**
 * The Vedette box's own network (the mock stands in for real network card information).
 * Sample data: 192.168.10.250 in 192.168.10.0/24. A clean install: derived from the first LAN range the user declares
 * (Scans › Scan policy), taking the .250 address of a /24 (or the address near the end of a smaller range); null when none is declared yet.
 */
export interface BoxInfo { hostname: string; ip: string | null; lan: string | null; iface: string }
export function boxInfo(): BoxInfo {
  if (dataMode() === 'sample') return { hostname: 'vedette-hq', ip: '192.168.10.250', lan: '192.168.10.0/24', iface: 'eth0' }
  const lan = peek<{ lan_ranges?: string[] }>('inv_settings')?.lan_ranges?.[0] ?? null
  if (!lan) return { hostname: 'vedette', ip: null, lan: null, iface: 'eth0' }
  const [base = '0.0.0.0', bits = '24'] = lan.split('/')
  const n = base.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0
  const size = 2 ** (32 - Number(bits))
  const host = size >= 256 ? 250 : Math.max(1, size - 2)
  const ip = (n + host) >>> 0
  return { hostname: 'vedette', ip: [24, 16, 8, 0].map((s) => (ip >>> s) & 255).join('.'), lan, iface: 'eth0' }
}

// ---- Two-step sign-in with an email code. The core module owns it; the notify module reads the user count to warn when the channel is turned off. ----
export type TwofaMethod = 'app' | 'email'
export const twofaMethodOf = (u: Pick<User, 'twofa' | 'twofa_method'>): TwofaMethod | null => (u.twofa ? (u.twofa_method ?? 'app') : null)

/** Is the notify module's email channel configured, on, and the module on? A cross-module read through peek (without importing notify's mock). */
export function emailChannelReady(): boolean {
  if (!isOn('notify')) return false
  const list = peek<{ type: string; configured: boolean; enabled: boolean }[]>('notify_channels')
  // Nobody has opened the notify module yet so its table has not been seeded: sample data has an email channel, a clean install does not.
  if (!list) return dataMode() === 'sample'
  return list.some((c) => c.type === 'email' && c.configured && c.enabled)
}

/** Has the email channel shown that it sends (ready, and its last test since the last save succeeded)? Only then may a person choose email codes (core EmailCodes.Choosable); sign-in codes need only emailChannelReady. */
export function emailChannelProven(): boolean {
  if (!emailChannelReady()) return false
  const list = peek<{ type: string; last_test?: { ok: boolean } | null }[]>('notify_channels')
  if (!list) return dataMode() === 'sample'
  return list.some((c) => c.type === 'email' && c.last_test?.ok === true)
}

/** The number of users (not disabled) who sign in with an email code: they cannot get in when the email channel cannot send. */
export const emailCodeUserCount = () => usersStore.get().filter((u) => !u.disabled && twofaMethodOf(u) === 'email').length
