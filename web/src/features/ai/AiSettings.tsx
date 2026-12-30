import { useState } from 'react'
import { loadedPart } from '@/components/common/loadedPart'
import { Navigate, useLocation, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { CreatableSelect, type CreateDialogProps, type SelectOption } from '@/components/common/CreatableSelect'
import { Notice, PageHeader, Section } from '@/components/common/PageHeader'
import { PageTabs } from '@/components/common/PageFrame'
import { Drawer, DrawerFacts, DrawerSection } from '@/components/common/Drawer'
import { ExpandToggle } from '@/components/common/ListParts'
import { ResourceList, ResourceRow, RowMenu } from '@/components/common/ResourceList'
import { SaveBar, SettingsGroup, SettingsGroups } from '@/components/common/SettingsLayout'
import { StateDot } from '@/components/common/StateDot'
import { Tag } from '@/components/common/Tag'
import { EmptyState, QueryState } from '@/components/common/States'
import { InfoTip } from '@/components/common/InfoTip'
import { Chip } from '@/components/common/StatusChip'
import { BusyNote } from '@/components/common/BusyNote'
import { Button } from '@/components/ui/button'
import { Checkbox, RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input, Label, Select } from '@/components/ui/input'
import { SecretInput } from '@/components/ui/secret-input'
import { Collapse } from '@/components/ui/collapse'
import { Combobox } from '@/components/ui/combobox'
import { Switch } from '@/components/ui/switch'
import { ApiError } from '@/lib/api'
import { fmtAgo, fmtDateTime } from '@/lib/format'
import { useInstallKind } from '@/lib/modules'
import { notOffered } from '@/lib/v1'
import { useCan } from '@/lib/session'
import { fetchSuggestion, useAiConfig, useAssignments, useProfiles, useRemoveProfile, useRuns, useSaveAssignments, useSaveConfig, useListModels, useSaveProfile, useTestProfile } from './api'
import { ActionError } from './parts'
import { AskConnectionsSection } from './AskConnections'
import { AiBudgetPrompt, BudgetUse, budgetPct } from './Budget'
import { ResearchForm } from './ResearchSettings'
import { LogsNotice } from './LogsNotice'
import { LogsSettings } from './LogsSettings'
import { BudgetsAndLimits, fmtTokens } from './SafetyLimits'
import type { AiConfigView, AiJob, AiProfile, ApiStyle, Assignments, ProfileInput, ProfileKind, TestResult } from './types'
import { errorText } from '@/lib/errorText'

const AdvancedTab = loadedPart(() => import('./harness/AdvancedTab'))
const ConnectionsMoved = loadedPart(() => import('./harness/ConnectionsMoved'), null)
// Four tabs: the AIs and where data goes, what they may spend, the CVE research, and the steering (rules, memory, skills, knowledge,
// hooks, the log's retention). The ids of the old tabs still open the right place (OldLinks).
const TABS = ['profiles', 'budgets', 'research', 'advanced'] as const
type Tab = (typeof TABS)[number]
const OLD_TABS: Record<string, string> = { rules: 'ai-rules', memory: 'ai-memory', skills: 'ai-skills', knowledge: 'ai-knowledge', hooks: 'ai-hooks' }

// Suggested addresses and models, checked against the official documentation on 2026-11-06. Model names change over time, so the user can edit them.
//  Anthropic: platform.claude.com/docs/en/about-claude/models/overview (claude-haiku-5-5, API https://api.anthropic.com)
//  OpenAI:    developers.openai.com/api/docs/models (gpt-6-luna is the small model), API https://api.openai.com/v1
//  Gemini:    aistudio.google.com/docs/models (gemini-3.6-flash), REST https://generativelanguage.googleapis.com (the client adds /v1beta)
//  OpenCode:  opencode.ai/docs/zen: Chat Completions at https://opencode.ai/inference/openai/v1, model glm-5.3-flash (cheap, tools); a preset on kind custom
//  Ollama:    docs.ollama.com/api/openai-compatibility (port 11434, example model qwen3:8b); vLLM port 8000. Core always runs in a container (also the install.sh install,
//             rootful Podman): Ollama on the same machine is host.containers.internal, not localhost. A container-only install
//             (the customer's Docker or Podman) cannot be sure to have that name: it is not pre-filled, and the hint says to use the machine's LAN IP
// The provider choice of the dialog: the five kinds and the OpenCode preset, which is a Custom profile (no new kind).
type Preset = ProfileKind | 'opencode'
const PRESETS: Preset[] = ['anthropic', 'openai', 'gemini', 'opencode', 'openai-compatible', 'custom']
const OPENCODE_URL = 'https://opencode.ai/inference/openai/v1'
const kindOf = (p: Preset): ProfileKind => (p === 'opencode' ? 'custom' : p)
const presetOf = (p: AiProfile | null): Preset => (!p ? 'anthropic' : p.kind === 'custom' && p.base_url === OPENCODE_URL ? 'opencode' : p.kind)
const DEFAULTS: Record<Preset, { base_url: string; model: string; api_style: ApiStyle; location: 'internal' | 'cloud'; name: string }> = {
  anthropic: { base_url: 'https://api.anthropic.com', model: 'claude-haiku-5-5', api_style: 'anthropic', location: 'cloud', name: 'Claude' },
  openai: { base_url: 'https://api.openai.com/v1', model: 'gpt-6-luna', api_style: 'openai', location: 'cloud', name: 'OpenAI' },
  gemini: { base_url: 'https://generativelanguage.googleapis.com', model: 'gemini-3.6-flash', api_style: 'gemini', location: 'cloud', name: 'Gemini' },
  opencode: { base_url: OPENCODE_URL, model: 'glm-5.3-flash', api_style: 'openai', location: 'cloud', name: 'OpenCode' },
  'openai-compatible': { base_url: 'http://host.containers.internal:11434/v1', model: 'qwen3:8b', api_style: 'openai', location: 'internal', name: 'Local model' },
  custom: { base_url: '', model: '', api_style: 'openai', location: 'cloud', name: '' },
}
const JOBS: { id: AiJob; data: 'internal' | 'public' }[] = [
  { id: 'explain-finding', data: 'internal' }, { id: 'mitigation-config', data: 'internal' }, { id: 'ask-my-data', data: 'internal' }, { id: 'log-digest', data: 'internal' }, { id: 'log-investigate', data: 'internal' },
  { id: 'weekly-report', data: 'internal' }, { id: 'pdpl-assessment', data: 'internal' }, { id: 'cve-news', data: 'public' }, { id: 'translate-advisory', data: 'public' }, { id: 'response-plan', data: 'internal' },
  { id: 'research-cves', data: 'internal' },
]
// The response plan is set on the response module's own page; no row for it while this build does not offer that module
const shownJobs = () => (notOffered('response') ? JOBS.filter((j) => j.id !== 'response-plan') : JOBS)
const hostOf = (u: string) => { try { return new URL(u).host } catch { return u || '…' } }
const usable = (p: AiProfile) => p.usable

/** Where an anchor of this page lives, so an old link (/settings/ai#ai-cap, #ai-job-ask-my-data) opens the tab that holds it. */
function tabOfAnchor(id: string): Tab | null {
  if (['ai-profiles', 'ai-routing', 'ai-privacy', 'ai-internal-only', 'ai-redact', 'ai-logs'].includes(id) || id.startsWith('ai-job-')) return 'profiles'
  if (['ai-cap', 'ai-cap-on', 'ai-budget', 'ai-limits', 'ai-safety'].includes(id) || /^ai-\w+_limit/.test(id)) return 'budgets'
  if (id.startsWith('ai-research') || id === 'ai-auto-read' || id === 'ai-daily-reads') return 'research'
  if (['ai-retention', ...Object.values(OLD_TABS)].includes(id)) return 'advanced'
  return null
}

/** Old links keep working: `?tab=rules|memory|skills|knowledge|hooks` opens Advanced at that group, and an anchor of another tab
 *  (`#ai-cap`, `#ai-retention`) opens the tab that holds it, so the field is still found and focused. */
function OldLinks() {
  const { search, hash } = useLocation()
  const p = new URLSearchParams(search)
  const raw = p.get('tab') ?? ''
  if (Object.hasOwn(OLD_TABS, raw)) {
    p.set('tab', 'advanced')
    return <Navigate replace to={{ search: `?${p}`, hash: hash || `#${OLD_TABS[raw]}` }} />
  }
  const want = tabOfAnchor(decodeURIComponent(hash.slice(1)))
  const shown: Tab = (TABS as readonly string[]).includes(raw) ? (raw as Tab) : 'profiles'
  if (!want || want === shown) return null
  p.set('tab', want)
  return <Navigate replace to={{ search: `?${p}`, hash }} />
}

/** Settings, AI (S-AI-1, S-AI-4, S-AI-5, S-AI-6, S-AI-7, S-AI-8): tabs Profiles (where data goes, the AI profiles, which task uses
 *  which), Budgets and limits, Research and Advanced. The key is entered one way only: after saving, only its last 4 characters remain (SYS-4). */
export default function AiSettings() {
  const { t } = useTranslation('ai')
  const cfg = useAiConfig()
  const [params] = useSearchParams()
  const moved = params.get('tab') === 'connections'
  const profiles = useProfiles()
  // "set up" is not the whole truth when no saved profile passed its last test (S-AI-1)
  const allFailed = (c: AiConfigView) => c.configured && !!profiles.data?.items.length && profiles.data.items.every((p) => p.last_test && !p.last_test.ok)
  return (
    <div className="grid max-w-5xl grid-cols-[minmax(0,1fr)]">
      <OldLinks />
      <QueryState query={cfg}>
        {(c) => (
          <>
            <PageHeader title={t('common:shell.aiSettings')} meta={allFailed(c) ? t('settings.statusAllFailed') : c.configured ? undefined : t('settings.statusOff')} info={allFailed(c) ? t('settings.statusAllFailedInfo') : undefined} stories={['S-AI-1', 'S-AI-4', 'S-AI-7']} />
            {moved ? <div className="mb-4"><ConnectionsMoved /></div> : null}
            <LogsNotice />
            <PageTabs label={t('tabs.label')} tabs={[
              { id: 'profiles', label: t('tabs.profiles'), panel: <div className="pt-5"><ProfilesTab cfg={c} /></div> },
              { id: 'budgets', label: t('tabs.budgets'), panel: <div className="pt-5"><BudgetsAndLimits key={JSON.stringify([c.monthly_budget, c.run_limit, c.conversation_limit, c.repeat_limit, c.hourly_limit])} cfg={c} /></div> },
              { id: 'research', label: t('tabs.research'), panel: <div className="pt-5"><ResearchForm key={JSON.stringify([c.auto_read, c.daily_reads, c.research_mode, c.research_share, c.research_old_box_only])} cfg={c} /></div> },
              { id: 'advanced', label: t('tabs.advanced'), panel: <div className="pt-5"><AdvancedTab /></div> },
            ]} />
          </>
        )}
      </QueryState>
    </div>
  )
}

function ProfilesTab({ cfg }: { cfg: AiConfigView }) {
  const profiles = useProfiles()
  const assign = useAssignments()
  return <QueryState query={profiles}>{(p) => <QueryState query={assign}>{(a) => <ProfilesBody cfg={cfg} profiles={p.items} assign={a} />}</QueryState>}</QueryState>
}

/** A refetch of the assignments (a profile added from "+ New AI profile" takes every job without a primary; a save) keeps what the
 *  customer changed: a row they edited stays theirs, an untouched row takes the server's value. With the privacy rule changed in the
 *  draft, the draft stays whole (the server's rows follow the saved rule, not the draft's). Never a remount: focus and the "added
 *  and selected" status stay on the select (#875 r1). */
function mergeAssignments(draft: Assignments, was: Assignments, now: Assignments): Assignments {
  const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)
  if (same(draft, was)) return now
  if (draft.internal_only !== was.internal_only) return draft
  const jobs = { ...draft.jobs }
  for (const j of Object.keys(now.jobs) as AiJob[]) if (same(draft.jobs[j], was.jobs[j])) jobs[j] = now.jobs[j]
  return { ...draft, jobs }
}

/** Profiles tab: where your data goes (the privacy rule, masking, connections outside the network in Ask), the AI profiles, and which
 *  task uses which. The privacy rule and the routing are one draft with one save bar: turning the rule on clears the cloud profiles
 *  of tasks that send your data, and both are saved together (PUT /ai/assignments). */
function ProfilesBody({ cfg, profiles, assign }: { cfg: AiConfigView; profiles: AiProfile[]; assign: Assignments }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const save = useSaveAssignments()
  const [draft, setDraft] = useState<Assignments>(assign)
  const [base, setBase] = useState<Assignments>(assign)
  if (JSON.stringify(assign) !== JSON.stringify(base)) { // adjust state to a new prop during render (react.dev, "You might not need an effect")
    setBase(assign)
    setDraft((d) => mergeAssignments(d, base, assign))
  }
  const [note, setNote] = useState('')
  const reason = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  const dirty = JSON.stringify(draft) !== JSON.stringify(assign)
  const byId = new Map(profiles.map((p) => [p.id, p]))
  const blocked = (p: AiProfile, data: 'internal' | 'public', internalOnly = draft.internal_only) => internalOnly && data === 'internal' && p.location !== 'internal'

  function setSlot(job: AiJob, slot: 'primary' | 'fallback', id: string) {
    setNote('')
    setDraft((d) => {
      const cur = d.jobs[job]
      const next = { ...cur, [slot]: id || null }
      if (!next.primary) next.fallback = null
      if (next.primary && next.primary === next.fallback) next.fallback = null
      return { ...d, jobs: { ...d.jobs, [job]: next } }
    })
  }
  function toggleRule(on: boolean) {
    setNote('')
    setDraft((d) => {
      if (!on) return { ...d, internal_only: false }
      let cleared = 0
      const jobs = { ...d.jobs }
      for (const j of JOBS) {
        const s = { ...jobs[j.id] }
        for (const slot of ['primary', 'fallback'] as const) { const p = s[slot] ? byId.get(s[slot]!) : undefined; if (p && blocked(p, j.data, true)) { s[slot] = null; cleared += 1 } }
        if (!s.primary && s.fallback) { s.primary = s.fallback; s.fallback = null }
        jobs[j.id] = s
      }
      if (cleared) setNote(t('assign.cleared', { count: cleared }))
      return { internal_only: true, jobs }
    })
  }
  async function suggest() {
    try {
      const s = await fetchSuggestion(draft.internal_only)
      setDraft(s)
      setNote(JSON.stringify(s) === JSON.stringify(assign) ? t('assign.suggestedSame') : t('assign.suggested'))
    } catch (e) { toast.error(errorText(e)) }
  }
  return (
    <div className="grid">
      <SettingsGroups label={t('settings.flow.title')} className="mb-8">
        <PrivacyGroup cfg={cfg} profiles={profiles} internalOnly={draft.internal_only} onRule={toggleRule} />
      </SettingsGroups>
      <ProfilesSection profiles={profiles} assign={assign} />
      <AssignSection profiles={profiles} draft={draft} blocked={blocked} setSlot={setSlot} note={note} setNote={setNote} onSuggest={() => void suggest()} />
      {dirty ? <SaveBar dirty error={save.error ? errorText(save.error) : null} status={t('assign.unsaved')} actions={<>
          <Button onClick={() => { setDraft(assign); setNote(''); save.reset() }}>{t('assign.discard')}</Button>
          <Button variant="primary" disabled={!admin || !dirty} busy={save.isPending} busyLabel={t('common:busy.saving')} title={reason ?? (!dirty ? t('assign.nothingToSave') : undefined)}
            onClick={() => save.mutate(draft, { onSuccess: () => { setNote(''); toast.success(t('assign.saved')) } })}>{t('assign.save')}</Button>
        </>} /> : null}
      <LogsSettings cfg={cfg} profiles={profiles} assign={assign} />
    </div>
  )
}

/** Where your data goes (S-AI-1, S-AI-5): the cloud hosts that get data, the cross-border line, the privacy rule (only a profile
 *  inside your network receives your logs, devices and findings), masking personal information, and connections outside your network
 *  in Ask. A legal and privacy guard: its words are exact and it stays first on the tab. */
function PrivacyGroup({ cfg, profiles, internalOnly, onRule }: { cfg: AiConfigView; profiles: AiProfile[]; internalOnly: boolean; onRule: (on: boolean) => void }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const saveCfg = useSaveConfig()
  const reason = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  const cloud = [...new Set(profiles.filter((p) => p.location === 'cloud').map((p) => hostOf(p.base_url)))]
  return (
    <SettingsGroup id="ai-privacy" title={t('settings.flow.title')} description={t('settings.flow.line')} info={<><p>{cloud.length ? t('settings.flow.remoteInfo') : t('settings.flow.noneRemoteInfo')}</p><p>{t('settings.flow.rules')}</p></>}>
      <div className="grid gap-1 rounded-md bg-sunken px-3 py-2.5 text-sm">
        <p>{cloud.length ? t('settings.flow.remote', { hosts: cloud.join(', ') }) : t('settings.flow.noneRemote')}</p>
        {/* Legal risk (Vietnam PDPL cross-border transfer): one visible line, the law and what to do behind the ⓘ (#824) */}
        {cloud.length ? <div className="flex items-center gap-1 text-meta text-muted"><p>{t('settings.flow.abroad')}</p><InfoTip topic={t('settings.flow.abroadTopic')}>{t('settings.flow.abroadInfo')}</InfoTip></div> : null}
      </div>
      <div className="flex items-start gap-3">
        <Switch id="ai-internal-only" checked={internalOnly} onCheckedChange={onRule} disabled={!admin} title={reason} className="mt-0.5" />
        <div className="grid gap-0.5">
          <div className="flex items-center gap-1">
            <Label htmlFor="ai-internal-only">{t('assign.rule')}</Label>
            <InfoTip topic={t('assign.rule')}>{t('assign.ruleInfo')}</InfoTip>
          </div>
          <p className="text-meta text-muted">{t('assign.ruleBody')}</p>
        </div>
      </div>
      <div className="flex items-start gap-3">
        {/* saves at once, with the rest of the configuration as it is saved */}
        <Switch id="ai-redact" checked={cfg.redact_pii} disabled={!admin} title={reason} pending={saveCfg.isPending} failed={saveCfg.isError} className="mt-0.5"
          saved={() => t('settings.saved')}
          onCheckedChange={(v) => saveCfg.mutate({ tier: cfg.tier, monthly_budget: cfg.monthly_budget, redact_pii: v }, { onError: (e) => toast.error(errorText(e)) })} />
        <div className="grid gap-0.5">
          <div className="flex items-center gap-1">
            <Label htmlFor="ai-redact">{t('settings.redact')}</Label>
            <InfoTip topic={t('settings.redact')}>{t('settings.redactInfo')}</InfoTip>
          </div>
          <p className="text-meta text-muted">{t('settings.redactHint')}</p>
        </div>
      </div>
      <AskConnectionsSection />
    </SettingsGroup>
  )
}

// ---------- AI profiles
/** A profile's state as a dot and its word: its key lost or missing, its last test failed or passed, or never tested. */
/** A profile's state: what is wrong with it (key lost or missing, the last test failed after its last answer), else when it last
 *  answered (the newest call of the AI's run log that it answered), else that it works (tested, or tokens used this month), else that
 *  it was never used. "Not tested" is never said of a profile that answers. */
function ProfileState({ p, lastUsed: fromRuns, reason }: { p: AiProfile; lastUsed?: string | null; reason?: boolean }) {
  const { t } = useTranslation('ai')
  const h = p.health
  // the profile's real calls of the last 24 hours (the server's count) say more than the first page of the run log
  const lastUsed = [h?.last_ok, fromRuns].filter((x): x is string => !!x).sort().at(-1) ?? null
  if (p.key_lost) return <StateDot tone="danger">{t('profiles.state.keyLost')}</StateDot>
  if (!p.usable) return <StateDot tone="warn">{t('profiles.state.noKey')}</StateDot>
  if (p.last_test && !p.last_test.ok && (!lastUsed || p.last_test.at > lastUsed)) return <StateDot tone="danger">{t('profiles.state.failed')}</StateDot>
  // a profile can pass its test and still fail real calls (a gateway that cuts a long answer): its last call failed, or some of the day's did
  if (h?.last_failure) {
    const failing = !lastUsed || h.last_failure.at > lastUsed
    const words = failing ? t('profiles.state.failing', { failed: h.failed, calls: h.calls }) : t('profiles.state.someFailed', { when: fmtAgo(lastUsed!), failed: h.failed, calls: h.calls })
    return (
      <span className="grid gap-0.5">
        <StateDot tone={failing ? 'danger' : 'warn'}><span title={`${fmtDateTime(h.last_failure.at)}: ${h.last_failure.reason}`}>{words}</span></StateDot>
        {reason ? <span className="text-meta text-muted" data-testid="profile-failure">{t('profiles.state.lastFailure', { when: fmtDateTime(h.last_failure.at), reason: h.last_failure.reason })}</span> : null}
      </span>
    )
  }
  if (lastUsed) return <StateDot tone="ok"><span title={fmtDateTime(lastUsed)}>{t('profiles.state.used', { when: fmtAgo(lastUsed) })}</span></StateDot>
  if (p.used_month > 0 || p.last_test?.ok) return <StateDot tone="ok">{t('profiles.state.ok')}</StateDot>
  return <StateDot tone="off">{t('profiles.state.unused')}</StateDot>
}
/** The newest call each profile answered, by its name (GET /ai/runs). */
function useLastUsed(): Map<string, string> {
  const runs = useRuns()
  const out = new Map<string, string>()
  for (const r of runs.data?.items ?? []) if (r.profile && r.status === 'ok' && (!out.has(r.profile) || r.ts > out.get(r.profile)!)) out.set(r.profile, r.ts)
  return out
}
const LocationTag = ({ p }: { p: AiProfile }) => {
  const { t } = useTranslation('ai')
  return <Tag tone={p.location === 'internal' ? 'ok' : 'neutral'}>{t(`profiles.location.${p.location}`)}</Tag>
}
/** The tokens a profile used this month, short ("97.4k tokens", "97.4k of 900k"), coloured at 80 % and 100 % of its own limit. */
function UsageShort({ p }: { p: AiProfile }) {
  const { t } = useTranslation('ai')
  const pct = p.monthly_budget == null ? 0 : budgetPct(p.used_month, p.monthly_budget)
  return <span title={t('profiles.usedTitle')} className={pct >= 100 ? 'text-danger' : pct >= 80 ? 'text-warn' : undefined}>{p.monthly_budget == null ? t('profiles.usedShort', { used: fmtTokens(p.used_month) }) : t('profiles.usedOfShort', { used: fmtTokens(p.used_month), cap: fmtTokens(p.monthly_budget) })}</span>
}

function ProfilesSection({ profiles, assign }: { profiles: AiProfile[]; assign: Assignments }) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const test = useTestProfile()
  const lastUsed = useLastUsed()
  const [edit, setEdit] = useState<AiProfile | 'new' | null>(null)
  const [del, setDel] = useState<AiProfile | null>(null)
  // A budget notice links to ?profile=<id> (Budget.tsx profileLimitLink): that profile's drawer opens on its own limit; closing it drops the parameter
  const [params, setParams] = useSearchParams()
  const linked = admin && !edit ? profiles.find((x) => x.id === params.get('profile')) : undefined
  const shown = edit ?? linked ?? null
  const closeEdit = () => { setEdit(null); if (params.has('profile')) setParams((q) => { q.delete('profile'); return q }, { replace: true }) }
  const [result, setResult] = useState<{ name: string; ok?: TestResult; error?: string } | null>(null)
  const reason = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })

  function runTest(p: AiProfile) {
    setResult(null)
    test.mutate({ id: p.id, name: p.name, kind: p.kind, api_style: p.api_style, base_url: p.base_url, model: p.model, location: p.location }, {
      onSuccess: (r) => setResult({ name: p.name, ok: r }),
      onError: (e) => {
        setResult({ name: p.name, error: errorText(e) })
        // #847: the saved key was not restored; the key is entered again right here, in its drawer, which opens on the key field
        if (e instanceof ApiError && e.code === 'secret_lost') setEdit(p)
      },
    })
  }
  const lost = profiles.filter((p) => p.key_lost)
  const add = <Button variant="primary" onClick={() => setEdit('new')} disabled={!admin} title={reason}>{t('profiles.add')}</Button>
  return (
    <Section id="ai-profiles" title={t('profiles.title')} description={t('profiles.description')} info={t('profiles.descriptionInfo')} actions={profiles.length ? add : undefined}>
      {/* a profile's own limit at 80 % or used up, with the button that opens that profile on its limit (Home links here too) */}
      <AiBudgetPrompt only="profiles" className="mb-4" />
            {/* #847: a key that was not restored with the backup. Nothing is sent to the profile until the key is entered again, right here. */}
      {lost.map((p) => (
        <Notice key={p.id} tone="danger" role="status" title={t('profiles.lostTitle', { name: p.name })}
          actions={<Button size="sm" onClick={() => setEdit(p)} disabled={!admin} title={reason}>{t('profiles.lostAction')}</Button>}>
          {t('profiles.lostBody')}
        </Notice>
      ))}
      {profiles.length === 0 ? <EmptyState title={t('profiles.empty')} info={t('profiles.emptyBodyInfo')} action={add}>{t('profiles.emptyBody')}</EmptyState> : (
        <ResourceList label={t('profiles.caption')}>
          {profiles.map((p) => (
            <ResourceRow key={p.id} title={p.name} badges={<LocationTag p={p} />} openLabel={t('profiles.editNamed', { name: p.name })} onOpen={admin ? () => setEdit(p) : undefined}
              sub={`${t(`profiles.kind.${p.kind}`)} · ${p.model}`} state={<ProfileState p={p} lastUsed={lastUsed.get(p.name)} />} value={<UsageShort p={p} />}
              menu={<RowMenu label={t('profiles.menuNamed', { name: p.name })} items={[
                { label: t('profiles.test'), onSelect: () => runTest(p), disabled: !admin || test.isPending, title: reason },
                { label: t('profiles.edit'), onSelect: () => setEdit(p), disabled: !admin, title: reason },
                { label: t('profiles.remove'), onSelect: () => setDel(p), disabled: !admin, title: reason, danger: true },
              ]} />}>
              {test.isPending && test.variables?.id === p.id ? <BusyNote busy>{t('profiles.testWaiting', { name: p.name })}</BusyNote>
                : p.last_test && !p.last_test.ok && !p.key_lost && !((lastUsed.get(p.name) ?? '') > p.last_test.at) ? <p className="line-clamp-2 text-danger [overflow-wrap:anywhere]">{t('profiles.lastFail', { time: fmtDateTime(p.last_test.at), reason: p.last_test.detail })}</p> : null}
            </ResourceRow>
          ))}
        </ResourceList>
      )}
      {result ? (
        result.ok ? (
          <p role="status" className="mt-3 flex flex-wrap items-center gap-2 text-sm">
            <Chip tone="ok">{t('profiles.testOk')}</Chip>{t('profiles.testDetail', { name: result.name, ms: result.ok.latency_ms, input: result.ok.tokens_in, output: result.ok.tokens_out })} {t(result.ok.capabilities.tools ? 'profiles.capTools' : 'profiles.capNoTools')}
          </p>
        ) : <Notice tone="danger" role="alert" title={`${result.name}: ${result.error}`} className="mt-3 mb-0" />
      ) : null}
      {shown ? <ProfileDialog key={typeof shown === 'string' ? 'new' : shown.id} profile={shown === 'new' ? null : shown} existing={profiles} focusLimit={!!linked} onClose={closeEdit}
        onRemove={typeof shown === 'string' ? undefined : () => { const p = shown; closeEdit(); setDel(p) }}
        onSaved={() => { if (typeof shown !== 'string') setResult((r) => (r?.error && r.name === shown.name ? null : r)) }} /> : null}
      {del ? <RemoveDialog profile={del} assign={assign} onClose={() => setDel(null)} /> : null}
    </Section>
  )
}

const FIELD_OF: Record<string, 'name' | 'base_url' | 'model' | 'key' | 'cap' | 'style' | 'location'> = { invalid_name: 'name', duplicate_name: 'name', invalid_base_url: 'base_url', invalid_model: 'model', invalid_key: 'key', key_required: 'key', secret_lost: 'key', invalid_cap: 'cap', invalid_style: 'style', invalid_location: 'location' }
type Errs = Partial<Record<'name' | 'base_url' | 'model' | 'key' | 'cap' | 'style' | 'location', string>>

const sameOrigin = (a: string, b: string) => { try { return new URL(a).origin === new URL(b.trim()).origin } catch { return false } }

/** Add or edit an AI profile, in a drawer: for a saved profile its state (last test, key, use this month) on top, then the form.
 *  Also opened where a profile is missing (docs/UI.md §0): "+ New AI profile" of the routing, the Assistant and the AI panels of other
 *  pages; `onSaved` gets the saved profile so the caller can select it; after an edit a failed Test shown for it is out of date (review
 *  r1 L5). `onRemove` adds Remove to its footer (Settings, AI). */
export function ProfileDialog({ profile, existing, focusLimit = false, onClose, onSaved, onRemove }: { profile: AiProfile | null; existing: AiProfile[]; focusLimit?: boolean; onClose: () => void; onSaved?: (p: AiProfile) => void; onRemove?: () => void }) {
  const { t } = useTranslation('ai')
  const save = useSaveProfile()
  const test = useTestProfile()
  const models = useListModels()
  const lastUsed = useLastUsed()
  const lastUsedOf = (name: string) => lastUsed.get(name)
  const first = presetOf(profile)
  const [preset, setPreset] = useState<Preset>(first)
  const kind = kindOf(preset)
  const [name, setName] = useState(profile?.name ?? (existing.some((p) => p.name === DEFAULTS[first].name) ? '' : DEFAULTS[first].name))
  const [adv, setAdv] = useState(first === 'custom' || focusLimit)
  const [style, setStyle] = useState<ApiStyle>(profile?.api_style ?? DEFAULTS[first].api_style)
  const [baseUrl, setBaseUrl] = useState(profile?.base_url ?? DEFAULTS[first].base_url)
  const [model, setModel] = useState(profile?.model ?? DEFAULTS[first].model)
  const [key, setKey] = useState('')
  const [location, setLocation] = useState<'internal' | 'cloud'>(profile?.location ?? DEFAULTS[first].location)
  // A profile's own limit is optional: without one the box's monthly budget alone limits it (one budget to raise)
  const [own, setOwn] = useState(profile?.monthly_budget != null)
  const [cap, setCap] = useState(String(profile?.monthly_budget ?? 6_000_000))
  const [ack, setAck] = useState(false)
  const [errs, setErrs] = useState<Errs>({})
  const cloudOnly = preset !== 'openai-compatible' && preset !== 'custom'
  // The consent names the host only for an address that is one; a half-typed or wrong address reads as a neutral phrase.
  const host = (() => { try { const u = new URL(baseUrl.trim()); return /^https?:$/.test(u.protocol) && u.host ? u.host : null } catch { return null } })()
  const needAck = location === 'cloud' && (!profile || key !== '' || baseUrl !== profile.base_url || profile.location !== 'cloud')
  const serverField = (e: unknown) => (e instanceof ApiError ? FIELD_OF[e.code] : undefined)
  const err = (k: keyof Errs) => errs[k] ?? (serverField(save.error) === k ? (save.error as Error).message : serverField(testErr) === k ? (testErr as Error).message : serverField(models.error) === k ? (models.error as Error).message : undefined)
  const upd = (k: keyof Errs) => setErrs((x) => ({ ...x, [k]: undefined }))
  // The stored key is offered only for the provider and address it was saved for; another provider or origin needs the key again (validate, server).
  // #847: a key that was not restored is not kept: it has to be entered again (the dialog opens on the field).
  const lostKey = !!profile?.key_lost
  const keptKey = !lostKey && profile?.key_last4 && profile.kind === kind && sameOrigin(profile.base_url, baseUrl) ? profile.key_last4 : null
  // host.containers.internal is known only on the appliance (rootful Podman); a container-only install may be Docker, which does not
  // resolve it, so the address of a local model starts empty there and the hint says to use the machine's LAN IP.
  const container = useInstallKind() === 'container'
  const defaultsOf = (k: Preset) => (container && k === 'openai-compatible' ? { ...DEFAULTS[k], base_url: '' } : DEFAULTS[k])

  function pickKind(k: Preset) {
    save.reset(); test.reset(); models.reset(); setErrs({})
    const d = defaultsOf(k)
    // changing the kind refills the defaults; the name changes only when the user has not set it themselves
    if (!profile && (name === '' || Object.values(DEFAULTS).some((x) => x.name === name))) setName(d.name && !existing.some((p) => p.name === d.name) ? d.name : '')
    // A key belongs to one provider: never carry it to another one. An address or model the person typed stays; one that is still
    // the previous type's default (or empty) takes the new type's default.
    const prev = defaultsOf(preset)
    const typed = (v: string, dflt: string) => v.trim() !== '' && v !== dflt
    setPreset(k); setAdv(k === 'custom'); setStyle(d.api_style); setLocation(d.location); setKey(''); setAck(false)
    if (!typed(baseUrl, prev.base_url)) setBaseUrl(d.base_url)
    if (!typed(model, prev.model)) setModel(d.model)
  }
  // A new profile moved off the network keeps no trace of the local defaults: not the name "Local model", not the http://localhost address.
  function clearLocalDefaults(loc: 'internal' | 'cloud') {
    if (profile || loc !== 'cloud') return
    const d = defaultsOf(preset)
    if (d.location === 'internal' && name === d.name) setName('')
    if (d.location === 'internal' && baseUrl === d.base_url) setBaseUrl('')
  }
  const input = (): ProfileInput => ({ id: profile?.id, name: name.trim(), kind, api_style: style, base_url: baseUrl.trim(), model: model.trim(), api_key: key || undefined, location, monthly_budget: own ? Number(cap) : null })

  function validate(forTest: boolean): boolean {
    const n: Errs = {}
    if (!forTest && !name.trim()) n.name = t('profiles.err.name')
    if (!forTest && existing.some((p) => p.id !== profile?.id && p.name.toLowerCase() === name.trim().toLowerCase())) n.name = t('profiles.err.duplicate')
    if (kind === 'custom' && !style) n.style = t('profiles.err.style')
    try { const u = new URL(baseUrl.trim()); if (u.protocol !== 'https:' && !(u.protocol === 'http:' && location === 'internal')) n.base_url = t('profiles.err.https') } catch { n.base_url = t('profiles.err.url') }
    if (!model.trim()) n.model = t('profiles.err.model')
    const hadKey = !!profile?.key_last4 && profile.kind === kind
    // The stored key follows only its own address: another origin needs the key again (the server enforces it too).
    const moved = hadKey && (() => { try { return new URL(profile!.base_url).origin !== new URL(baseUrl.trim()).origin } catch { return false } })()
    if (key === '' && lostKey) n.key = t('profiles.err.keyLost')
    else if (key === '' && location === 'cloud' && moved) n.key = t('profiles.err.keyMoved')
    else if (key === '' && location === 'cloud' && !hadKey) n.key = t('profiles.err.keyRequired')
    else if (key !== '' && (key.length < 8 || /\s/.test(key))) n.key = t('profiles.err.keyShape')
    if (!forTest && own) { const c = Number(cap); if (!Number.isSafeInteger(c) || c < 1) n.cap = t('profiles.err.cap') }
    setErrs(n)
    if (n.base_url || n.cap || n.style) setAdv(true)
    return Object.keys(n).length === 0
  }
  function submit(e: React.FormEvent) {
    e.preventDefault()
    test.reset()
    if (!validate(false)) return
    save.mutate(input(), { onSuccess: (saved) => { toast.success(profile ? t('profiles.saved') : t('profiles.added')); onSaved?.(saved); onClose() } })
  }
  // A test is limited by the box's budget and the saved profile's own limit, whatever the form says (the box decides)
  function runTest() { save.reset(); if (validate(true)) { const { monthly_budget: _limit, ...probe } = input(); test.mutate(probe) } }
  // The box asks the provider which models it offers. Only what the call needs is checked here; the box checks the rest.
  function listModels() {
    save.reset(); test.reset()
    const n: Errs = {}
    try { const u = new URL(baseUrl.trim()); if (u.protocol !== 'https:' && !(u.protocol === 'http:' && location === 'internal')) n.base_url = t('profiles.err.https') } catch { n.base_url = t('profiles.err.url') }
    if (key === '' && location === 'cloud' && !keptKey) n.key = t('profiles.err.keyRequired')
    setErrs(n)
    if (n.base_url) setAdv(true)
    if (Object.keys(n).length === 0) models.mutate({ id: profile?.id, kind, api_style: style, base_url: baseUrl.trim(), api_key: key || undefined, location })
  }
  const notEncrypted = location === 'internal' && /^http:/i.test(baseUrl.trim())
  const aria = (k: keyof Errs, hint?: boolean) => ({ 'aria-invalid': err(k) ? true : undefined, 'aria-describedby': err(k) ? `pf-${k}-error` : hint ? `pf-${k}-hint` : undefined })
  // "Connected" holds only for what was tested: a changed provider, address, model, key or location hides it until Test runs again.
  const conn = (i: Pick<ProfileInput, 'kind' | 'api_style' | 'base_url' | 'model' | 'api_key' | 'location'>) => JSON.stringify([i.kind, i.api_style, i.base_url, i.model, i.api_key, i.location])
  const tested = test.data && test.variables && conn(test.variables) === conn(input()) ? test.data : undefined
  // A Test failure holds for the connection it was run on, like a success (tested): change the address, location, model or key and it goes.
  const testErr = test.error && test.variables && conn(test.variables) === conn(input()) ? test.error : null

  return (
    <Drawer open onOpenChange={(o) => { if (!o) onClose() }} title={profile ? t('profiles.editTitle', { name: profile.name }) : t('profiles.addTitle')}
      initialFocus={lostKey ? 'pf-key' : focusLimit ? (own ? 'pf-cap' : 'pf-own') : undefined}
      meta={profile ? <><ProfileState p={profile} lastUsed={lastUsedOf(profile.name)} reason /><LocationTag p={profile} /></> : <span className="text-meta text-muted">{t('profiles.dialogBody')}</span>}
      footer={<>
        {needAck && !ack ? <p id="pf-ack-why" className="basis-full text-meta text-muted">{t('profiles.f.ackNeeded', { button: profile ? t('common:save') : t('profiles.addConfirm') })}</p> : null}
        {onRemove ? <Button type="button" variant="ghost" className="mr-auto text-danger hover:text-danger" onClick={onRemove}>{t('profiles.remove')}</Button> : null}
        <Button type="button" onClick={onClose}>{t('common:cancel')}</Button>
        <Button ai type="button" onClick={runTest} disabled={save.isPending} busy={test.isPending} busyLabel={t('common:busy.testing')}>{t('profiles.test')}</Button>
        <Button type="submit" form="pf-form" variant="primary" disabled={needAck && !ack} busy={save.isPending} busyLabel={t('common:busy.saving')} aria-describedby={needAck && !ack ? 'pf-ack-why' : undefined}>{profile ? t('common:save') : t('profiles.addConfirm')}</Button>
      </>}>
      {profile ? (
        <DrawerSection title={t('profiles.now')}>
          <DrawerFacts items={[
            { label: t('profiles.col.lastTest'), value: !profile.last_test ? <span className="text-muted">{t('profiles.lastNever')}</span> : profile.last_test.ok ? t('profiles.lastOk', { time: fmtDateTime(profile.last_test.at) })
              : <span className="text-danger [overflow-wrap:anywhere]">{t('profiles.lastFail', { time: fmtDateTime(profile.last_test.at), reason: profile.last_test.detail })}</span> },
            { label: t('profiles.col.key'), value: profile.key_lost ? <span className="text-danger">{t('profiles.keyLost')}</span> : profile.key_last4 ? t('profiles.keyEnds', { last4: profile.key_last4 }) : profile.location === 'internal' ? t('profiles.noKeyNeeded') : t('profiles.keyMissing') },
            { label: t('profiles.col.usage'), value: <BudgetUse used={profile.used_month} budget={profile.monthly_budget} /> },
          ]} />
        </DrawerSection>
      ) : null}
      <DrawerSection title={profile ? t('profiles.settings') : t('profiles.connection')}>
        <form id="pf-form" noValidate onSubmit={submit} className="grid gap-4" aria-label={profile ? t('profiles.editTitle', { name: profile.name }) : t('profiles.addTitle')}>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t('profiles.f.kind')} htmlFor="pf-kind" hint={preset === 'opencode' ? t('profiles.f.opencodeHint') : undefined} info={preset === 'opencode' ? t('profiles.f.opencodeInfo') : undefined} className="sm:col-span-2">
              <Select id="pf-kind" value={preset} onChange={(e) => pickKind(e.target.value as Preset)}>{PRESETS.map((k) => <option key={k} value={k}>{t(`profiles.kind.${k}`)}</option>)}</Select>
            </Field>
            <div className="grid gap-1.5 sm:col-span-2">
              <div className="flex items-center gap-1">
                <Label id="pf-location-label">{t('profiles.f.location')}</Label>
                <InfoTip topic={t('profiles.f.location')}><p>{t('profiles.f.locationInfo')}</p>{cloudOnly ? <p>{t('profiles.f.cloudOnlyInfo')}</p> : null}</InfoTip>
              </div>
              <RadioGroup value={location} onValueChange={(v) => { setLocation(v as 'internal' | 'cloud'); models.reset(); setErrs((x) => ({ ...x, base_url: undefined, key: undefined })); clearLocalDefaults(v as 'internal' | 'cloud') }} aria-labelledby="pf-location-label" disabled={cloudOnly}>
                {(['internal', 'cloud'] as const).map((l) => (
                  <div key={l} className="flex items-start gap-3 rounded-md border border-rule bg-surface p-3">
                    <RadioItem id={`pf-loc-${l}`} value={l} className="mt-0.5" disabled={cloudOnly && l === 'internal'} />
                    <div className="grid gap-0.5"><Label htmlFor={`pf-loc-${l}`}>{t(`profiles.location.${l}`)}</Label><p className="text-meta text-muted">{t(`profiles.f.location_${l}`)}</p></div>
                  </div>
                ))}
              </RadioGroup>
              {cloudOnly ? <p className="text-meta text-muted">{t('profiles.f.cloudOnly')}</p> : null}
              {notEncrypted ? <div role="note" className="flex items-center gap-1 text-meta text-warn"><p>{t('profiles.f.notEncrypted')}</p><InfoTip topic={t('profiles.f.baseUrl')}>{t('profiles.f.notEncryptedInfo')}</InfoTip></div> : null}
            </div>
            <Field label={t('profiles.f.key')} htmlFor="pf-key" error={err('key')} hint={lostKey ? t('profiles.f.keyLost') : keptKey ? t('profiles.f.keySaved', { last4: keptKey }) : location === 'internal' ? t('profiles.f.keyOptional') : t('profiles.f.keyHint')} className="sm:col-span-2">
              <SecretInput id="pf-key" value={key} onChange={(e) => { setKey(e.target.value); upd('key'); models.reset() }} autoComplete="off" autoFocus={lostKey} placeholder={keptKey ? `••••${keptKey}` : ''} {...aria('key', true)} />
            </Field>
            <Field label={t('profiles.f.model')} htmlFor="pf-model" hint={models.data ? t('profiles.f.modelsFound', { count: models.data.models.length }) : t('profiles.f.modelHint')} info={t('profiles.f.modelInfo')} error={err('model')} className="sm:col-span-2">
              <div className="flex gap-2">
                <Combobox id="pf-model" allowCustom options={(models.data?.models ?? []).map((m) => ({ value: m }))} listLabel={t('common:combobox.models')} value={model} onChange={(m) => { setModel(m); upd('model') }} className="flex-1" {...aria('model', true)} />
                <Button type="button" onClick={listModels} busy={models.isPending} busyLabel={t('profiles.f.listing')}>{t('profiles.f.listModels')}</Button>
              </div>
              <BusyNote busy={models.isPending}>{t('profiles.f.listingWaiting')}</BusyNote>
            </Field>
            {models.error && !serverField(models.error) ? <div className="sm:col-span-2"><ActionError error={models.error} /></div> : null}
            <Field label={t('profiles.f.name')} htmlFor="pf-name" hint={t('profiles.f.nameHint')} info={t('profiles.f.nameInfo')} error={err('name')} className="sm:col-span-2">
              <Input id="pf-name" value={name} maxLength={40} onChange={(e) => { setName(e.target.value); upd('name') }} autoComplete="off" {...aria('name', true)} />
            </Field>
            <details className="grid gap-4 sm:col-span-2" open={adv} onToggle={(e) => setAdv((e.currentTarget as HTMLDetailsElement).open)}>
              <summary className="cursor-pointer text-sm font-medium">{t('profiles.f.advanced')}</summary>
              <div className="mt-3 grid gap-4">
                <p className="text-meta text-muted">{t(preset === 'custom' ? 'profiles.f.advancedCustom' : 'profiles.f.advancedHint')}</p>
                {preset === 'custom' ? (
                  <Field label={t('profiles.f.style')} htmlFor="pf-style" hint={t('profiles.f.styleHint')} error={err('style')}>
                    <Select id="pf-style" value={style} onChange={(e) => setStyle(e.target.value as ApiStyle)}>{(['openai', 'anthropic', 'gemini'] as const).map((st) => <option key={st} value={st}>{t(`profiles.style.${st}`)}</option>)}</Select>
                  </Field>
                ) : null}
                <Field label={t('profiles.f.baseUrl')} htmlFor="pf-base_url" hint={location === 'internal' ? t(container ? 'profiles.f.baseUrlInternalContainer' : 'profiles.f.baseUrlInternal') : t('profiles.f.baseUrlCloud')} info={location === 'internal' ? t(container ? 'profiles.f.baseUrlInternalContainerInfo' : 'profiles.f.baseUrlInternalInfo') : undefined} error={err('base_url')}>
                  <Input id="pf-base_url" value={baseUrl} onChange={(e) => { setBaseUrl(e.target.value); upd('base_url'); models.reset() }} autoComplete="off" inputMode="url" placeholder={container && preset === 'openai-compatible' && location === 'internal' ? t('profiles.f.baseUrlLanPlaceholder') : undefined} {...aria('base_url', true)} />
                </Field>
                <div className="flex items-start gap-3">
                  <Switch id="pf-own" checked={own} onCheckedChange={(v) => { setOwn(v); upd('cap') }} className="mt-0.5" autoFocus={focusLimit && !own} />
                  <div className="grid gap-0.5">
                    <div className="flex items-center gap-1"><Label htmlFor="pf-own">{t('profiles.f.own')}</Label><InfoTip topic={t('profiles.f.own')}>{t('profiles.f.ownInfo')}</InfoTip></div>
                    <p className="text-meta text-muted">{t('profiles.f.ownHint')}</p>
                  </div>
                </div>
                {own ? (
                  <Field label={t('profiles.f.cap')} htmlFor="pf-cap" hint={t('profiles.f.capHint')} info={t('profiles.f.capInfo')} error={err('cap')}>
                    <Input id="pf-cap" type="number" min={1} step={1000} value={cap} onChange={(e) => { setCap(e.target.value); upd('cap') }} autoFocus={focusLimit} {...aria('cap', true)} />
                  </Field>
                ) : null}
              </div>
            </details>
          </div>
          {needAck ? (
            <div className="flex items-start gap-3">
              <Checkbox id="pf-ack" checked={ack} onCheckedChange={(v) => setAck(v === true)} className="mt-0.5" />
              <Label htmlFor="pf-ack" className="font-normal">{host ? t('profiles.f.ack', { host }) : t('profiles.f.ackNoHost')}</Label>
            </div>
          ) : null}
          {/* The test asks the provider (up to 60 s, modules/ai probeTimeout); say so while it runs */}
          <BusyNote busy={test.isPending}>{t('profiles.testWaitingDraft')}</BusyNote>
          {tested ? <p role="status" className="flex flex-wrap items-center gap-2 text-sm"><Chip tone="ok">{t('profiles.testOk')}</Chip>{t('profiles.testDetail', { name: name.trim() || t('profiles.thisProfile'), ms: tested.latency_ms, input: tested.tokens_in, output: tested.tokens_out })} {t(tested.capabilities.tools ? 'profiles.capTools' : 'profiles.capNoTools')}</p> : null}
          {testErr && !serverField(testErr) ? <ActionError error={testErr} /> : null}
          {save.error && !serverField(save.error) ? <ActionError error={save.error} /> : null}
        </form>
      </DrawerSection>
    </Drawer>
  )
}

function RemoveDialog({ profile, assign, onClose }: { profile: AiProfile; assign: Assignments | undefined; onClose: () => void }) {
  const { t } = useTranslation('ai')
  const remove = useRemoveProfile()
  const used = JOBS.filter((j) => assign?.jobs[j.id]?.primary === profile.id || assign?.jobs[j.id]?.fallback === profile.id)
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent title={t('profiles.removeTitle', { name: profile.name })} description={used.length ? t('profiles.removeBodyUsed', { jobs: used.map((j) => t(`jobs.${j.id}.name`)).join(', ') }) : t('profiles.removeBody')} info={used.length ? t('profiles.removeBodyUsedInfo') : undefined}>
        <ActionError error={remove.error} />
        <DialogFooter>
          <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
          <Button variant="danger" busy={remove.isPending} busyLabel={t('common:busy.removing')} onClick={() => remove.mutate(profile.id, { onSuccess: () => { onClose(); toast.success(t('profiles.removed', { name: profile.name })) } })}>{t('profiles.removeConfirm')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ---------- Task routing
/** Which profile each task uses, and its fallback (S-AI-4). The draft lives with the privacy rule (ProfilesBody); a profile a task
 *  needs is created right here with "+ New AI profile" (§0). */
function AssignSection({ profiles, draft, blocked, setSlot, note, setNote, onSuggest }: {
  profiles: AiProfile[]; draft: Assignments; blocked: (p: AiProfile, data: 'internal' | 'public') => boolean
  setSlot: (job: AiJob, slot: 'primary' | 'fallback', id: string) => void; note: string; setNote: (s: string) => void; onSuggest: () => void
}) {
  const { t } = useTranslation('ai')
  const admin = useCan('admin')
  const reason = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  // #847: every profile's key was not restored. The table stays (its jobs keep their profiles) with its own line, not "add a profile".
  const allLost = profiles.filter(usable).length === 0 && profiles.some((p) => p.key_lost)
  const noProfiles = profiles.filter(usable).length === 0 && !allLost
  const [adding, setAdding] = useState(false)
  // §0: the new profile is selected in the row it was made from only when that row may use it; otherwise the row keeps its value
  // and says why, so Save never fails on a profile the privacy rule or a missing key forbids (#875 r1).
  const newProfile = (data: 'internal' | 'public') => ({ open, onOpenChange, onCreated }: CreateDialogProps) => (open ? <ProfileDialog profile={null} existing={profiles} onClose={() => onOpenChange(false)} onSaved={(p) => {
    if (p.usable && !blocked(p, data)) { onCreated({ value: p.id, label: p.name }); return }
    setNote(t('assign.addedNotSelected', { name: p.name, why: blocked(p, data) ? t('assign.notSelectedCloud') : t('assign.notSelectedUnusable') }))
  }} /> : null)
  const cell = 'px-3 py-2 align-top @max-xl/page:block @max-xl/page:px-0 @max-xl/page:py-1'
  // One usable profile: every task can only use it, so the table is folded behind one line that says what it does
  const only = profiles.length === 1 && profiles[0]!.usable ? profiles[0]! : null
  const [routing, setRouting] = useState(false)
  const folded = !!only && !routing
  const jobs = shownJobs()
  const using = only ? jobs.filter((j) => draft.jobs[j.id]?.primary === only.id).length : 0
  return (
    <Section id="ai-routing" title={t('assign.title')} description={only ? undefined : t('assign.description')} info={<><p>{t('assign.descriptionInfo')}</p><p>{t('assign.fallbackNote')}</p></>}
      actions={only ? undefined : <Button onClick={onSuggest} disabled={!admin || noProfiles || allLost} title={reason ?? (noProfiles || allLost ? t('assign.needProfile') : undefined)}>{t('assign.suggest')}</Button>}>
      <div className="grid gap-3">
        {allLost ? <p role="status" className="text-sm text-danger">{t('assign.allLost')}</p> : null}
        <div>
        {only ? (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <p className="text-sm">{using === jobs.length ? t('assign.allUse', { name: only.name }) : t('assign.someUse', { name: only.name, n: using, total: jobs.length })}</p>
            <ExpandToggle open={routing} onToggle={() => setRouting((o) => !o)} controls="ai-routing-table">{t('assign.route')}</ExpandToggle>
          </div>
        ) : null}
        {noProfiles ? <EmptyState title={t('assign.noProfiles')} info={t('assign.noProfilesInfo')} action={<Button variant="primary" onClick={() => setAdding(true)} disabled={!admin} title={reason}>{t('profiles.add')}</Button>}>{t('assign.noProfilesBody')}</EmptyState> : (
          <Collapse id="ai-routing-table" open={!folded} className={only ? 'pt-3' : undefined}><div className="rounded-lg border border-rule bg-surface">
            <table className="w-full border-collapse text-sm @max-xl/page:block">
              <caption className="sr-only">{t('assign.caption')}</caption>
              <thead className="@max-xl/page:hidden"><tr className="border-b border-rule bg-subtle text-left text-caption text-faint">
                <th scope="col" className="px-3 py-2 font-medium">{t('assign.col.job')}</th>
                <th scope="col" className="w-52 px-3 py-2 font-medium">{t('assign.col.primary')}</th>
                <th scope="col" className="w-52 px-3 py-2 font-medium">{t('assign.col.fallback')}</th>
              </tr></thead>
              <tbody className="@max-xl/page:block">
                {jobs.map((j) => {
                  const s = draft.jobs[j.id]
                  const opts = (slot: 'primary' | 'fallback'): SelectOption[] => [{ value: '', label: t('assign.none') }, ...profiles.map((p) => {
                    const off = !p.usable || blocked(p, j.data) || (slot === 'fallback' && s.primary === p.id)
                    const why = p.key_lost ? t('assign.optKeyLost') : !p.usable ? t('assign.optNoKey') : blocked(p, j.data) ? t('assign.optCloud') : ''
                    return { value: p.id, label: `${p.name}${why ? ` (${why})` : ''}`, disabled: off }
                  })]
                  return (
                    <tr key={j.id} className="border-b border-rule last:border-b-0 @max-xl/page:grid @max-xl/page:grid-cols-2 @max-xl/page:gap-x-2 @max-xl/page:gap-y-1 @max-xl/page:px-3 @max-xl/page:py-2.5">
                      <th scope="row" className={`${cell} text-left font-normal @max-xl/page:col-span-2`}>
                        <span className="flex flex-wrap items-center gap-x-2 gap-y-1"><span className="font-medium">{t(`jobs.${j.id}.name`)}</span>{j.data === 'public' ? <Tag>{t('assign.data.public')}</Tag> : null}</span>
                        <span className="block text-caption text-faint">{t(`jobs.${j.id}.what`)}</span>
                      </th>
                      <td className={cell}>
                        <span aria-hidden className="mb-1 block text-caption text-faint @xl/page:hidden">{t('assign.col.primary')}</span>
                        {/* §0: the profile a task needs is created right here and selected */}
                        <CreatableSelect id={`ai-job-${j.id}`} className="w-full" aria-label={t('assign.primaryFor', { job: t(`jobs.${j.id}.name`) })} value={s.primary ?? ''} onChange={(v) => setSlot(j.id, 'primary', v)} disabled={!admin} title={reason}
                          options={opts('primary')} newLabel={t('assign.newProfile')} canCreate={admin} renderCreate={newProfile(j.data)} />
                      </td>
                      <td className={cell}>
                        <span aria-hidden className="mb-1 block text-caption text-faint @xl/page:hidden">{t('assign.col.fallback')}</span>
                        <Select className="w-full" aria-label={t('assign.fallbackFor', { job: t(`jobs.${j.id}.name`) })} value={s.fallback ?? ''} onChange={(e) => setSlot(j.id, 'fallback', e.target.value)} disabled={!admin || !s.primary} title={reason ?? (!s.primary ? t('assign.fallbackNeedsPrimary') : undefined)}>
                          {opts('fallback').map((o) => <option key={o.value} value={o.value} disabled={o.disabled}>{o.label}</option>)}
                        </Select>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div></Collapse>
        )}
        </div>
        {note ? <p role="status" className="text-sm">{note}</p> : null}
        {adding ? <ProfileDialog profile={null} existing={profiles} onClose={() => setAdding(false)} /> : null}
      </div>
    </Section>
  )
}
