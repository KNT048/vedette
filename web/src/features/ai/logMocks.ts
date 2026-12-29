// Mock of the AI on the logs (GET/POST /ai/logs/*): the watch and its notes, the check of an incident, the test of a model and the
// notice after an update. The notes and checks tell the stories of the sample incidents (notify/mocks.ts), which the diary of the
// Logs page shows too, so their lines open (logs/activityMocks.ts). Made-up names and documentation addresses.
//
// Why the box would not look now follows the sample's own settings (the switch, the profiles, the privacy rule, the test, the
// budget); `logStopStore` forces any other reason, so every state of the pages can be seen.
import { http, HttpResponse } from 'msw'
import { API, audit, body, currentUser, fail, guard } from '@/mocks/http'
import { collection, nowIso } from '@/mocks/db'
import { aiCandidates, aiConfigStore, aiProfilesStore, isOn } from '@/mocks/stores'
import type { AiJob } from '@/mocks/stores'
import { accessStories } from '@/features/notify/mocks'
import { citedLines } from '@/features/logs/activityMocks'
import { learnedOf, learnedStore, sampleRules } from '@/features/logs/learnedMocks'
import { sources as logSources } from '@/features/logs/mocks'
import type { LogCheck, LogCheckResult, LogLearn, LogModelTest, LogNote, LogRef, LogStop, LogStopped, LogWatch } from './types'

const MIN = 60_000
/** How long a look, a check or a test takes in the sample. */
export const SAMPLE_RUN_MS = 4000
const iso = (ms: number) => new Date(ms).toISOString()

export const aiLogsStore = collection<{ on: boolean; notice: boolean }>('ai_logs', () => ({ on: true, notice: import.meta.env.MODE !== 'test' }), () => ({ on: true, notice: false }))
export const logStopStore = collection<LogStop | null>('ai_log_stop', () => null)
type Retry = NonNullable<LogWatch['retry']>
/** A look or check (by story) that got no answer and waits for another try; pressing the button ends the wait. */
export const logRetryStore = collection<{ watch?: Retry; checks?: Record<string, Retry> }>('ai_log_retry', () => ({}))
/** Serious things the AI noticed today that opened no incident. */
export const logHeldStore = collection<number>('ai_log_held', () => 0)
/** Stories of incidents that ask a question and that the AI noticed itself. */
export const logNoticedStore = collection<string[]>('ai_log_noticed', () => [])

const PASSED: LogModelTest = { state: 'passed', at: iso(Date.now() - 2 * 864e5), caught: 5, attacks: 5, false_calls: 0, ordinary: 4, text: 'It called 5 of 5 break-ins and none of 4 ordinary days.' }
const NOT_RUN: LogModelTest = { state: 'not_run', at: null, caught: 0, attacks: 0, false_calls: 0, ordinary: 0, text: 'It is tested before its first look.' }
/** The test of each profile; one without a row was never tested. `until`: when a test that runs is done. */
export const logTestStore = collection<Record<string, LogModelTest & { until?: number }>>('ai_log_tests', () => ({ 'p-ollama': PASSED, 'p-sonnet': PASSED }), () => ({}))

const testOf = (profile: string): LogModelTest => {
  const x = logTestStore.get()[profile]
  if (!x) return NOT_RUN
  if (x.until && Date.now() >= x.until) {
    logTestStore.update((m) => ({ ...m, [profile]: { ...PASSED, at: nowIso() } }))
    return logTestStore.get()[profile]!
  }
  const { until: _, ...test } = x
  return test
}

const firstOfNextMonth = () => { const d = new Date(); return new Date(d.getFullYear(), d.getMonth() + 1, 1).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }) }
const STOP_TEXT: Record<LogStop, () => string> = {
  off: () => 'Reading log lines is switched off.',
  no_model: () => 'No AI model is set up, so nothing reads the log lines.',
  internal_only: () => 'The privacy rule keeps logs inside your network, and the model for this runs in the cloud. Choose a model inside your network.',
  skill_off: () => 'This skill of the AI is switched off. Switch it on in the skills of Settings, AI.',
  logs_off: () => 'The Logs module is off.',
  no_source: () => 'No device sends its logs to this box yet.',
  untested: () => 'The model is not tested yet. The test runs before the first look.',
  not_good_enough: () => 'The model did not pass the test: it missed 2 of 5 break-ins. Choose a stronger model.',
  too_slow: () => 'The model is too slow for this: a full look takes more than 8 minutes. Choose a faster model or a faster machine.',
  reads_too_little: () => 'The model reads too little at once (at least 32,000 tokens are needed). Choose another model, or raise its context size.',
  paused: () => 'Background AI jobs are paused: the box used more tokens in an hour than the safety limit allows.',
  budget: () => `The share of this month's AI budget for this is used up. It goes on on ${firstOfNextMonth()}, or now with a higher budget.`,
  model_failing: () => 'The model did not answer the last 3 times. The box tries again every hour.',
}
const stop = (code: LogStop, since: number): LogStopped => ({ code, since: iso(since), text: STOP_TEXT[code]() })
/** The states a person can still start a look or a check in. */
const RUNS_ANYWAY = new Set<LogStop>(['budget', 'model_failing'])

/** Why the box would not read the logs with the profile of `job` now; null while it does. */
function stopped(job: AiJob): LogStopped | null {
  const forced = logStopStore.get()
  if (forced) return stop(forced, Date.now() - 2 * 60 * MIN)
  const since = Date.now() - 3 * 60 * MIN
  if (!aiLogsStore.get().on) return stop('off', since)
  if (!isOn('logs')) return stop('logs_off', since)
  const cfg = aiConfigStore.get()
  const profile = aiCandidates(job)[0]
  if (!cfg.configured) return stop('no_model', since)
  if (!profile) return stop(aiProfilesStore.get().length ? 'internal_only' : 'no_model', since)
  const test = testOf(profile.id).state
  if (test === 'failed') return stop('not_good_enough', since)
  if (test === 'too_slow' || test === 'reads_too_little') return stop(test, since)
  if (test === 'running') return stop('untested', since)
  return null
}

// ---- the sample story
const storyOf = (incident: string) => accessStories().find((x) => x.id === incident)
type Step = NonNullable<ReturnType<typeof storyOf>>['steps'][number]
const ref = (s: Step): LogRef => ({ ref: s.line!, at: s.until ?? s.at, source: s.source! })
/** The line references of the steps `at` of an incident; empty while the sample has no such incident. */
const refs = (incident: string, ...at: number[]): LogRef[] => {
  const steps = storyOf(incident)?.steps ?? []
  return at.flatMap((i) => (steps[i]?.line ? [ref(steps[i]!)] : []))
}
const fileRefs = (): LogRef[] => citedLines().map((r) => ({ ref: r.ref, at: r.at, source: r.source }))
const lastAt = (incident: string) => Date.parse(storyOf(incident)?.steps.at(-1)?.at ?? nowIso())

const result = (at: number, more: Partial<LogCheckResult>): LogCheckResult => ({ at: iso(Math.min(at, Date.now())), verdict: 'unclear', found_nothing: false, text: '', points: [], not_checked: [], after: 0, model: 'qwen3:8b', tokens: 18_400, ...more })
const done = (r: LogCheckResult): Partial<LogCheck> => ({ state: 'done', result: r })

const NOTICED_SAYS = 'jonas read 412 files on SRV-FILE in ten minutes, and SRV-FILE then sent 1.8 GB to 192.0.2.188.'

/** The check of each sample incident as the box would hold it before anybody presses a button. */
const SAMPLE: Record<string, () => Partial<LogCheck>> = {
  'in-acc-takeover': () => done(result(lastAt('in-acc-takeover') + 7 * MIN, {
    verdict: 'attack',
    text: 'Somebody guessed the password of admin from outside and then made sure they can come back: a new administrator, new access and a log server removed.',
    points: [
      { text: 'The accepted sign-in came right after 40 wrong passwords from the same address.', lines: refs('in-acc-takeover', 0, 1) },
      { text: 'The same sign-in added the account support2 and made it an administrator.', lines: refs('in-acc-takeover', 3, 4) },
      { text: 'It then downloaded the settings, opened new access and removed a log server.', lines: refs('in-acc-takeover', 5, 6, 7) },
    ],
    not_checked: ['Who typed the password: a line names the account, not the person.', 'What was done with the downloaded settings.'],
  })),
  'in-acc-admin': () => done(result(lastAt('in-acc-admin') + 6 * MIN, {
    verdict: null,
    points: [
      { text: 'No line of the last 24 hours shows it-admin coming from 198.51.100.77 before this.', lines: refs('in-acc-admin', 0) },
      { text: 'No wrong password came before this sign-in.', lines: refs('in-acc-admin', 0) },
      { text: 'After it, settings on FW-HQ were changed once.', lines: refs('in-acc-admin', 1) },
    ],
    not_checked: ['Where 198.51.100.77 belongs.'],
  })),
  'in-acc-scan': () => ({ state: 'waiting', due_at: iso(Date.now() + 4 * MIN) }),
  'in-acc-door': () => done(result(lastAt('in-acc-door') + 6 * MIN, {
    found_nothing: true, after: 2,
    text: 'The passwords tried from these addresses were all refused in the lines read.',
    points: [{ text: 'Each of the tries ends with a refused sign-in.', lines: refs('in-acc-door', 0) }],
    not_checked: ['Lines before the first try.'],
  })),
  'in-acc-no': () => ({ state: 'failed', reason: 'The model did not answer in time.' }),
  'in-acc-noticed': () => ({
    ...done(result(lastAt('in-acc-noticed') + 8 * MIN, {
      verdict: 'likely',
      text: 'Many files were read in a short time and then a large amount left for an address outside. Nothing that was read shows a planned backup.',
      points: [
        { text: 'The files were read one after another, far faster than a person opens them.', lines: fileRefs() },
        { text: 'The transfer outside began a minute after the reading ended.', lines: [...fileRefs().slice(-1), ...refs('in-acc-noticed', 1)] },
      ],
      not_checked: ['Whether a backup or a copy job runs at that hour.', 'What 192.0.2.188 is.'],
    })),
    noticed: storyOf('in-acc-noticed') ? [{ key: storyOf('in-acc-noticed')!.steps[1]!.key, says: NOTICED_SAYS, lines: [...fileRefs(), ...refs('in-acc-noticed', 1)], at: storyOf('in-acc-noticed')!.steps[1]!.at }] : [],
  }),
}

/** The checks a person started, by story: running until `until`. */
export const logCheckStore = collection<Record<string, { until: number }>>('ai_log_checks', () => ({}))

function checkOf(story: string): LogCheck {
  const incident = accessStories().find((x) => x.story === story)?.id ?? ''
  const why = stopped('log-investigate')
  const base: LogCheck = { state: 'none', stopped: why, due_at: null, result: null, reason: '', noticed: [] }
  const sample: LogCheck = { ...base, ...SAMPLE[incident]?.() }
  const step = storyOf(incident)?.steps[0]
  if (logNoticedStore.get().includes(story) && step?.line) sample.noticed = [{ key: step.key, says: 'A sign-in as an administrator from an address not seen before.', lines: [ref(step)], at: step.at }]
  const retry = logRetryStore.get().checks?.[story]
  if (retry) Object.assign(sample, { state: 'waiting', due_at: retry.at, reason: retry.reason })
  const asked = logCheckStore.get()[story]
  if (!asked) return sample
  if (Date.now() < asked.until) return { ...sample, state: 'running', reason: '' }
  const last = storyOf(incident)?.steps.at(-1)
  const again = sample.result ? { ...sample.result, at: iso(asked.until), after: 0 }
    : result(asked.until, { found_nothing: true, text: 'The lines around these steps show nothing more than the steps themselves.', points: last?.line ? [{ text: 'The line of the last step says what the step says.', lines: [ref(last)] }] : [] })
  return { ...sample, state: 'done', reason: '', result: again }
}

// ---- the watch
export const logWatchStore = collection<{ sample: boolean; busy_until: number; added: LogNote[]; looked: number[] }>('ai_log_watch',
  () => ({ sample: true, busy_until: 0, added: [], looked: [] }), () => ({ sample: false, busy_until: 0, added: [], looked: [] }))

const note = (n: Partial<LogNote> & Pick<LogNote, 'id' | 'at'>): LogNote => ({
  state: 'done', by: null, read: 0, sources: [], call: 'no', what: 'nothing', says: '', innocent: '', not_checked: [], lines: [], who: null,
  outcome: null, outcome_text: '', story: null, tried_to_instruct: false, withheld: 0, reason: '', model: 'qwen3:8b', tokens: 9_800, ...n,
})

/** The notes of the sample week, newest first; their times follow the sample incidents. */
function sampleNotes(): LogNote[] {
  const files = storyOf('in-acc-noticed')
  const taken = storyOf('in-acc-takeover')
  const now = Date.now()
  const after = (at: string | undefined, min: number, or: number) => iso(at ? Math.min(Date.parse(at) + min * MIN, now - 30 * MIN) : now - or * MIN)
  return [
    note({ id: 'ln-1', at: iso(now - 25 * MIN), read: 6, sources: ['FW-HQ', 'SRV-AD'], says: 'The new lines are sign-ins from addresses each account used before, and one change made in working hours.' }),
    note({
      id: 'ln-2', at: after(files?.steps.at(-1)?.at, 6, 180), read: 4, sources: ['SRV-FILE'], call: 'now', what: 'data_leaving', says: NOTICED_SAYS,
      innocent: 'A backup or a copy job started by hand would look the same.', not_checked: ['Whether a backup runs at that hour.'],
      lines: [...fileRefs(), ...refs('in-acc-noticed', 1)], who: files ? 'jonas' : null, outcome: files ? 'told' : null, outcome_text: files ? 'It is part of an incident.' : '', story: files?.story ?? null, tokens: 41_300,
    }),
    note({
      id: 'ln-3', at: after(taken?.steps.at(-1)?.at, 4, 300), read: 7, sources: ['FW-HQ'], call: 'now', what: 'takeover',
      says: 'An administrator account was taken over from outside: after many wrong passwords it signed in and added a second administrator.',
      lines: refs('in-acc-takeover', 0, 1, 3), who: taken ? 'admin' : null, outcome: taken ? 'told' : null, outcome_text: taken ? 'It is part of an incident.' : '', story: taken?.story ?? null, tokens: 33_900,
    }),
    note({
      id: 'ln-4', at: iso(now - 26 * 60 * MIN), read: 3, sources: ['SRV-AD'], call: 'today', what: 'unconfirmed_change',
      says: 'marco added the account lea. Nothing in the lines says who asked for it.', innocent: 'A new colleague needs an account.',
      outcome_text: 'A note only: a change to confirm does not make an incident.',
    }),
    note({
      id: 'ln-5', at: iso(now - 40 * 60 * MIN), read: 5, sources: ['RT-BACKUP', 'FW-HQ'], tried_to_instruct: true, withheld: 2,
      says: 'The new lines are refused sign-ins from one address that stopped after a minute.',
    }),
    note({
      id: 'ln-6', at: iso(now - 70 * 60 * MIN), read: 9, sources: ['FW-HQ'], call: 'now', what: 'break_in',
      says: 'A sign-in as backup-admin from an address outside was accepted after several wrong passwords.',
      outcome: 'resolved', outcome_text: 'Nothing new was told: a person resolved the same about backup-admin this week.', who: 'backup-admin',
    }),
    note({ id: 'ln-7', at: iso(now - 4 * 24 * 60 * MIN), state: 'failed', read: 3, sources: ['FW-HQ'], call: null, what: null, reason: 'The model did not answer in time.', tokens: 0 }),
  ]
}

/** Finishes a look whose time is up: its note, and nothing waits any more. */
function finishLook() {
  const w = logWatchStore.get()
  if (!w.busy_until || Date.now() < w.busy_until) return
  logWatchStore.set({ ...w, busy_until: 0, added: [note({ id: `ln-${w.busy_until}`, at: iso(w.busy_until), by: currentUser()?.email ?? null, read: 2, sources: ['FW-HQ'], says: 'Two sign-ins from addresses these accounts used before.' }), ...w.added] })
}

function watch(offset: number, limit: number): LogWatch {
  finishLook()
  const w = logWatchStore.get()
  const notes = [...w.added, ...(w.sample ? sampleNotes() : [])].sort((a, b) => b.at.localeCompare(a.at))
  const why = stopped('log-digest')
  const last = notes.find((n) => n.state === 'done')
  const looked = !!last
  return {
    on: aiLogsStore.get().on, stopped: why, busy: w.busy_until > Date.now(), retry: logRetryStore.get().watch ?? null, held_back: logHeldStore.get(),
    last: last ? { at: last.at, read: last.read, called: last.call !== 'no' } : null,
    waiting: w.sample && !w.added.length ? 2 : 0,
    next_at: why || !looked ? null : iso(Date.parse(last.at) + 60 * MIN),
    looks_today: w.sample ? 3 + w.added.length : w.added.length, looks_a_day: why ? 0 : 6, tokens_a_month: why ? 0 : 1_400_000,
    model: aiCandidates('log-digest')[0]?.model ?? null,
    notes: notes.slice(offset, offset + limit), total: notes.length,
  }
}

const offModule = () => (isOn('ai') ? null : fail(404, 'not_found', 'Not found.'))

// ---- learning to read a device
/** The runs a person started, by source: running until `until`; `done` once what they found is with the logs. */
export const logLearnStore = collection<Record<string, { until: number; done?: boolean }>>('ai_log_learn', () => ({}))

function learnOf(source: string): LogLearn {
  const base: LogLearn = { state: 'none', stopped: stopped('log-digest'), due_at: null, reason: '' }
  const run = logLearnStore.get()[source]
  if (!run) return base
  if (!run.done && Date.now() < run.until) return { ...base, state: 'running' }
  const s = logSources.get().find((x) => x.id === source)
  if (!run.done && s) {
    const v = learnedOf(s.id, s.kind)
    learnedStore.update((m) => ({ ...m, [s.id]: { ...v, ready: { at: iso(run.until), rules: sampleRules() }, tried: { at: iso(run.until), outcome: 'ready', lines: 118 } } }))
    logLearnStore.update((m) => ({ ...m, [source]: { ...run, done: true } }))
  }
  return { ...base, state: 'done' }
}
const refused = (why: LogStopped | null) => (why && !RUNS_ANYWAY.has(why.code) ? fail(409, 'log_ai_stopped', why.text) : null)

export const logAiHandlers = [
  http.get(`${API}/ai/logs/watch`, ({ request }) => {
    const denied = guard('viewer') ?? offModule(); if (denied) return denied
    const p = new URL(request.url).searchParams
    return HttpResponse.json(watch(Number(p.get('offset') ?? 0), Number(p.get('limit') ?? 20)))
  }),
  http.post(`${API}/ai/logs/watch`, () => {
    const denied = guard('operator') ?? offModule() ?? refused(stopped('log-digest')); if (denied) return denied
    finishLook()
    const w = logWatchStore.get()
    if (w.busy_until) return fail(409, 'busy', 'A look is running already.')
    const hour = w.looked.filter((t) => t > Date.now() - 60 * MIN)
    if (hour.length >= 6) return fail(429, 'rate_limited', 'You can start 6 looks an hour. Try again later.')
    logWatchStore.set({ ...w, busy_until: Date.now() + SAMPLE_RUN_MS, looked: [...hour, Date.now()] })
    logRetryStore.update((r) => ({ checks: r.checks }))
    audit('ai.log_look', 'logs', 'started')
    return HttpResponse.json(watch(0, 20))
  }),

  http.get(`${API}/ai/logs/checks/:story`, ({ params }) => guard('viewer') ?? offModule() ?? HttpResponse.json(checkOf(String(params.story)))),
  http.post(`${API}/ai/logs/checks/:story`, ({ params }) => {
    const story = String(params.story)
    const denied = guard('operator') ?? offModule() ?? refused(stopped('log-investigate')); if (denied) return denied
    if (!accessStories().some((x) => x.story === story)) return fail(404, 'not_found', 'The logs no longer keep the steps of this incident.')
    if ((logCheckStore.get()[story]?.until ?? 0) > Date.now()) return fail(409, 'busy', 'This incident is being checked already.')
    logCheckStore.update((m) => ({ ...m, [story]: { until: Date.now() + SAMPLE_RUN_MS } }))
    logRetryStore.update((r) => { const { [story]: _, ...checks } = r.checks ?? {}; return { ...r, checks } })
    audit('ai.log_check', story, 'started')
    return HttpResponse.json(checkOf(story))
  }),

  http.get(`${API}/ai/logs/learn/:source`, ({ params }) => guard('viewer') ?? offModule() ?? HttpResponse.json(learnOf(String(params.source)))),
  http.post(`${API}/ai/logs/learn/:source`, ({ params }) => {
    const source = String(params.source)
    const denied = guard('admin') ?? offModule() ?? refused(stopped('log-digest')); if (denied) return denied
    const s = logSources.get().find((x) => x.id === source)
    if (!s) return fail(404, 'not_found', 'This log source no longer exists.')
    if (!learnedOf(s.id, s.kind).learnable) return fail(409, 'not_learnable', 'Vedette already has a reader for this kind of device.')
    if (learnOf(source).state === 'running') return fail(409, 'busy', 'Vedette is looking at these lines already.')
    logLearnStore.update((m) => ({ ...m, [source]: { until: Date.now() + SAMPLE_RUN_MS } }))
    audit('ai.log_learn', s.name, 'started')
    return HttpResponse.json(learnOf(source))
  }),

  http.get(`${API}/ai/logs/test`, () => {
    const denied = guard('viewer') ?? offModule(); if (denied) return denied
    return HttpResponse.json({ profiles: Object.fromEntries(aiProfilesStore.get().map((p) => [p.id, testOf(p.id)])) })
  }),
  http.post(`${API}/ai/logs/test/:profile`, ({ params }) => {
    const denied = guard('admin') ?? offModule(); if (denied) return denied
    const p = aiProfilesStore.get().find((x) => x.id === params.profile)
    if (!p) return fail(404, 'not_found', 'This AI model no longer exists.')
    logTestStore.update((m) => ({ ...m, [p.id]: { ...NOT_RUN, state: 'running', text: 'The test takes a few minutes and about 60,000 to 100,000 tokens.', until: Date.now() + SAMPLE_RUN_MS } }))
    audit('ai.log_test', p.name, 'started')
    return HttpResponse.json(testOf(p.id))
  }),
]

/** The notice on log lines shows while it is open and the watch can read them; otherwise it waits (as the box does). */
export const logNoticeShown = () => {
  if (!aiLogsStore.get().notice) return false
  const why = stopped('log-digest')?.code
  return !why || why === 'untested' || why === 'paused' || RUNS_ANYWAY.has(why)
}

/** POST /ai/logs/notice, which answers the configuration (mocks.ts holds its view). */
export const logsNoticeHandler = (view: () => unknown) => http.post(`${API}/ai/logs/notice`, async ({ request }) => {
  const denied = guard('admin'); if (denied) return denied
  const b = await body<{ turn_off: boolean }>(request)
  aiLogsStore.update((s) => ({ on: b.turn_off ? false : s.on, notice: false }))
  audit('ai.config', 'logs_ai', b.turn_off ? 'switched off' : 'kept')
  return HttpResponse.json(view() as object)
})
