// A platform question (S-MIT-1): a CVE that affects a product only on some systems, asked on a software line when nothing Vedette
// trusts says which system the line runs on. The box sends each question's answers with what each decides for that CVE, worked out
// before the click (the line matched again as if the person had given it), and picks the one its trusted evidence names (the device
// states JUNOS over SNMP: "Another system"), with that evidence. The answer is kept on the LINE (PATCH …/software/{sid} {platform},
// never the device's OS), so it decides every CVE of the line whose question offers it: the dialog lists those CVEs and, for each
// choice, what it decides for each of them (one sentence when they agree, the CVEs by consequence when they do not). The suggested
// choice is selected, so one click saves it; the dialog stays open on what really came of it (the box matched the device in the
// request), with Undo, which puts back exactly the answer the line held before (`previous`, sent with `replace`).
// The branches of one distribution that decide alike for every CVE ("Alpine Linux 3.14" … "3.23", each "Affected") are one choice with
// a release list, so the person reads one consequence once.
import { createContext, Fragment, useContext, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { toast } from 'sonner'
import { useOutcomeWords, toastResult, type ShownResult } from '@/components/common/ActionResult'
import { CveList } from '@/components/common/status'
import { Tag } from '@/components/common/Tag'
import { TextLink } from '@/components/common/TextLink'
import { Button } from '@/components/ui/button'
import { RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Select } from '@/components/ui/input'
import { useDeviceAction } from '@/features/inventory/api'
import { errorText } from '@/lib/errorText'
import type { Outcome } from '@/lib/outcome'
import type { PossibleRow, UncheckedAnswer } from './types'

type Platform = NonNullable<UncheckedAnswer['platform']>

/** The answers of a row that say the line's system (a platform question the box worked the answers out for). */
export const platformChoices = (r: PossibleRow): UncheckedAnswer[] => (r.choices ?? []).filter((c) => !!c.platform)

/** The rows of a line that wait on its system and have the box's answers (open ones: an AI proposal waits for its own answer). */
const askedRows = (rows: PossibleRow[]) => rows.filter((r) => r.state === 'possible' && platformChoices(r).length > 0)

/** The rows of a line asked about with the same answers (the same systems): one question in the dialog. The group of `focus` when it
 *  has answers, else the first row's; null when no row has any. */
export function platformGroup(rows: PossibleRow[], focus?: PossibleRow): { rows: PossibleRow[]; choices: UncheckedAnswer[] } | null {
  const asked = askedRows(rows)
  const first = (focus && asked.find((r) => r.id === focus.id && r.cve === focus.cve)) ?? asked[0]
  if (!first) return null
  const sig = (r: PossibleRow) => platformChoices(r).map((c) => c.label).join('\u0000')
  const key = sig(first)
  return { rows: asked.filter((r) => sig(r) === key), choices: platformChoices(first) }
}

/** The answer of row r that a line's answer `p` gives: the same system, or an "Another system" whose systems `p` rules out (each one
 *  `p` names: the box settles such a question with it). undefined when r's question offers no such answer. */
export function answerFor(r: PossibleRow, p: Platform): UncheckedAnswer | undefined {
  return platformChoices(r).find((a) => (p.is ? a.platform!.is === p.is
    : !!p.not?.length && !a.platform!.is && !!a.platform!.not?.length && a.platform!.not.every((id) => p.not!.includes(id))))
}

/** What one answer of the line decides: each CVE it answers, with that CVE's own answer (its outcome and words). */
export type Decision = { row: PossibleRow; answer: UncheckedAnswer }
export const decisionsOf = (rows: PossibleRow[], p: Platform): Decision[] =>
  askedRows(rows).flatMap((row) => { const answer = answerFor(row, p); return answer ? [{ row, answer }] : [] })

/** One choice the dialog shows: one answer, or the branches of one system that decide alike for every CVE (a release to pick). */
export type Choice = { key: string; label: string; answers: UncheckedAnswer[]; chosen: UncheckedAnswer | null }

/** "Alpine Linux 3.23" → "Alpine Linux"; a label with no release is its own family. */
const familyOf = (label: string) => label.replace(/\s+(?:v?\d[\w.-]*|edge)$/i, '')

/** The answers as choices, in the box's order: the releases of one system are one choice when every CVE the line's answer decides
 *  (`rows`) gets the same outcome from each of them; otherwise each release is its own choice. */
export function choicesOf(answers: UncheckedAnswer[], rows: PossibleRow[] = []): Choice[] {
  const vector = (a: UncheckedAnswer) => decisionsOf(rows, a.platform!).map((d) => `${d.row.id}|${d.row.cve}:${d.answer.outcome ?? ''}`).join(',') || (a.outcome ?? '')
  const groups: Choice[] = []
  for (const a of answers) {
    const fam = a.platform?.is ? familyOf(a.label) : a.label
    const same = a.platform?.is && fam !== a.label ? groups.find((g) => g.label === fam && vector(g.answers[0]!) === vector(a)) : undefined
    if (same) { same.answers.push(a); if (a.chosen) same.chosen = a; continue }
    groups.push({ key: `c${groups.length}`, label: fam !== a.label && a.platform?.is ? fam : a.label, answers: [a], chosen: a.chosen ? a : null })
  }
  // a family that came out as two choices (its branches decide differently) is listed branch by branch
  const twice = new Set(groups.filter((g, i) => groups.findIndex((o) => o.label === g.label) !== i).map((g) => g.label))
  return groups.flatMap((g) => (twice.has(g.label) || g.answers.length === 1
    ? g.answers.map((a, i) => ({ key: `${g.key}-${i}`, label: a.label, answers: [a], chosen: a.chosen ? a : null }))
    : [g]))
}

/** What a choice decides, in words: the CVE's own sentence when it decides one CVE; one sentence without CVE names when the CVEs
 *  agree; else the CVEs grouped by consequence (each group's CVEs drawn by <CveList>, Consequence). */
export function consequenceOf(t: TFunction, c: Choice, rows: PossibleRow[]): { text: string; groups?: undefined } | { text?: undefined; groups: { outcome: string; rows: PossibleRow[] }[] } {
  const ds = decisionsOf(rows, c.answers[0]!.platform!)
  if (ds.length <= 1) return { text: ds[0]?.answer.says || c.answers[0]!.says || t(`platform.outcome.${c.answers[0]!.outcome ?? 'unknown'}`) }
  const by = new Map<string, PossibleRow[]>()
  for (const d of ds) { const o = d.answer.outcome ?? 'unknown'; by.set(o, [...(by.get(o) ?? []), d.row]) }
  if (by.size === 1) return { text: t(`platform.outcomeAll.${[...by.keys()][0]!}`, { count: ds.length }) }
  return { groups: [...by].map(([outcome, rs]) => ({ outcome, rows: rs })) }
}

/** A choice's consequence as the dialog and the drawer show it. */
function Consequence({ c, rows }: { c: Choice; rows: PossibleRow[] }) {
  const { t } = useTranslation('findings')
  const r = consequenceOf(t, c, rows)
  if (r.text !== undefined) return <>{r.text}</>
  return (
    <span className="grid gap-1" data-testid="platform-by-outcome">
      {r.groups.map((g) => (
        <span key={g.outcome} className="grid gap-0.5" data-outcome={g.outcome}>
          <span>{t(`platform.byOutcome.${g.outcome}`)}</span>
          <CveList all items={g.rows.map((x) => ({ cve: x.cve, severity: x.severity }))} label={t(`platform.byOutcome.${g.outcome}`)} />
        </span>
      ))}
    </span>
  )
}

/** The systems a CVE affects, from its answers: every answer that names one, by family ("Alpine Linux", "Windows or Linux"). */
function scopeOf(t: TFunction, answers: UncheckedAnswer[]): string {
  const fams = [...new Set(answers.filter((a) => a.platform?.is).map((a) => familyOf(a.label)))]
  if (fams.length <= 1) return fams[0] ?? ''
  return t('platform.or', { list: fams.slice(0, -1).join(', '), last: fams.at(-1) })
}

const nameOf = (r: PossibleRow, fallback: string) => (r.software ? (r.software.version ? `${r.software.name} ${r.software.version}` : r.software.name) : fallback)

/** The questions an answer of the line closes as the box answered: those it decides that the box said close (affected opens a finding,
 *  not affected settles it), no more than the questions the box says went. The rest of what came of it is said as it came. */
export function closedBy(ds: Decision[], o: Outcome | undefined): number {
  const expected = ds.filter((d) => d.answer.outcome === 'not_affected' || d.answer.outcome === 'affected').length
  return o ? Math.min(expected, o.questions.removed ?? 0) : expected
}

/** The question of a line's rows that wait on the system, in a dialog. `rows`: every row of the line (the answer decides each one
 *  whose question offers it); `focus`: the row it was opened from (its question is the one asked). */
export function PlatformDialog({ rows, focus, onClose }: { rows: PossibleRow[]; focus?: PossibleRow; onClose: () => void }) {
  // the rows and answers as the dialog opened: the list is read again after the answer, and the dialog speaks of what was asked
  const [state] = useState(() => ({ group: platformGroup(rows, focus), all: askedRows(rows) }))
  if (!state.group || !state.group.rows[0]?.software) return null
  return <PlatformForm group={state.group.rows} all={state.all} answers={state.group.choices} onClose={onClose} />
}

/** What Undo puts back: the answer the line held before (null: none), absent when the box offers no Undo for this save; `closed`: the
 *  questions the save closed (an Undo to no answer asks them again, which its sentence says). */
type Undo = { previous: Platform | null; closed: number }

function PlatformForm({ group, all, answers, onClose }: { group: PossibleRow[]; all: PossibleRow[]; answers: UncheckedAnswer[]; onClose: () => void }) {
  const { t } = useTranslation('findings')
  const id = useId()
  const first = group[0]!
  const sw = first.software!
  const device = { id: first.device.id, name: first.device.name }
  const act = useDeviceAction(device.id)
  const say = useOutcomeWords()
  const choices = choicesOf(answers, all)
  const suggested = choices.find((c) => c.chosen)
  const [picked, setPicked] = useState<string>(suggested?.key ?? '')
  // the release of each choice with several: the suggested one, else none yet (the person picks it)
  const [release, setRelease] = useState<Record<string, string>>(() => Object.fromEntries(choices.filter((c) => c.answers.length > 1).map((c) => [c.key, c.chosen?.label ?? ''])))
  const [tried, setTried] = useState(false)
  const [result, setResult] = useState<ShownResult | null>(null)
  const [undo, setUndo] = useState<Undo | null>(null)
  const [undone, setUndone] = useState(false)
  // the result on screen not closed yet, said as a toast if the dialog goes away under it (the line leaves the list once its question
  // closes), with Undo while the answer can still be taken back
  const unread = useRef<{ said: ShownResult; undo: Undo | null } | null>(null)
  const show = (said: ShownResult, u: Undo | null) => { unread.current = { said, undo: u }; setResult(said); setUndo(u) }
  const software = nameOf(first, t('possible.theSoftware'))
  const choice = choices.find((c) => c.key === picked)
  const answer = choice ? (choice.answers.length > 1 ? choice.answers.find((a) => a.label === release[choice.key]) : choice.answers[0]) : undefined
  // the CVEs the answer decides: of the choice picked (every CVE of the line its question offers it to), else of the question asked
  const decided = choice ? decisionsOf(all, choice.answers[0]!.platform!) : group.map((row) => ({ row, answer: answers[0]! }))
  const shown = decided.map((d) => d.row)
  const words = { software, device: device.name, cve: first.cve, count: group.length, systems: scopeOf(t, answers) }
  const error = !tried ? '' : !choice ? t('platform.pick') : !answer ? t('platform.pickRelease') : ''
  const saving = act.platform.isPending && !undone
  const undoing = act.platform.isPending && undone
  /** What the answer says, in the result's first sentence. */
  const savedText = (a: UncheckedAnswer) => (a.platform?.is ? t('platform.savedIs', { ...words, system: a.platform.is }) : t('platform.savedNot', words))
  /** The CVEs the answer decides that still wait for an answer (their answer asks the version or the package next, or cannot tell): said
   *  after the result, so a question the answer does not close is never hidden behind the ones it closed. */
  const after = (ds: Decision[]) => { const n = ds.filter((d) => d.answer.outcome !== 'not_affected' && d.answer.outcome !== 'affected').length; return n ? t('platform.stillDecides', { count: n }) : undefined }
  const undoText = (u: Undo) => t(u.previous ? 'platform.undoneBefore' : 'platform.undone', words)
  // an Undo to no answer asks again the questions the save closed, which its sentence says: the box reports them asked again, or asked
  // anew (a question that went comes back with a new row)
  const undoOwn = (u: Undo) => (u.previous ? {} : { askedAgain: u.closed, asked: u.closed })
  const sendUndo = (u: Undo) => act.platform.mutateAsync({ sid: sw.id, platform: { ...(u.previous ?? {}), replace: true } })
  useEffect(() => () => {
    const u = unread.current
    if (!u) return
    // dialog-toast: Undo in a toast runs after the dialog has closed
    const late = (x: Undo) => () => { sendUndo(x).then((res) => say.toast(res.outcome, { said: undoText(x), device, own: undoOwn(x) }), (er: unknown) => toast.error(errorText(er))) }
    toastResult(u.said, u.undo ? { action: { label: t('platform.undo'), onClick: late(u.undo) } } : {})
  }, []) // once, as the dialog goes away
  const close = () => { unread.current = null; onClose() }
  function submit(e: FormEvent) {
    e.preventDefault()
    setTried(true)
    if (!answer?.platform || act.platform.isPending || result) return
    const ds = decisionsOf(all, answer.platform)
    act.platform.mutate({ sid: sw.id, platform: answer.platform }, {
      onSuccess: (res) => (res.changed === false
        ? show({ text: t('platform.same', words), tone: 'ok' }, null)
        // Undo only when the box says what the line held before (absent: that answer was set aside, and no edit puts it back as it was)
        : show(say.result(res.outcome, { said: savedText(answer), device, own: { answered: closedBy(ds, res.outcome) }, after: after(ds) }),
          res.previous !== undefined ? { previous: res.previous, closed: closedBy(ds, res.outcome) } : null)),
    })
  }
  // Undo: the line holds again exactly what it held before; the result says what came of that
  function takeBack() {
    if (!undo) return
    const u = undo
    setUndone(true)
    sendUndo(u).then(
      (res) => show(say.result(res.outcome, { said: undoText(u), device, own: undoOwn(u) }), null),
      () => setUndone(false),
    )
  }
  return (
    <Dialog open onOpenChange={(v) => { if (!v) close() }}>
    <DialogContent title={t('platform.title', words)} description={t(words.systems ? 'platform.description' : 'platform.descriptionNoScope', words)} info={t('platform.info', words)}>
      <form onSubmit={submit} noValidate className="grid gap-4">
        <div className="grid gap-2" data-testid="platform-question">
          <p id={`${id}-legend`} className="text-sm font-medium">{t('platform.legend', words)}</p>
          <RadioGroup value={picked} aria-labelledby={`${id}-legend`} aria-describedby={error ? `${id}-error` : undefined} disabled={!!result}
            onValueChange={(v) => { setPicked(v); setTried(false) }} className="gap-2">
            {choices.map((c) => (
              <label key={c.key} htmlFor={`${id}-${c.key}`} data-testid="platform-choice" data-chosen={c.chosen ? 'true' : undefined} data-outcome={c.answers[0]?.outcome}
                className="flex cursor-pointer items-start gap-2.5 rounded-md border border-rule bg-surface px-3 py-2.5 has-[[data-state=checked]]:border-accent has-[[data-state=checked]]:bg-accent-soft">
                <RadioItem id={`${id}-${c.key}`} value={c.key} className="mt-0.5" aria-describedby={`${id}-${c.key}-says`} />
                <span className="grid min-w-0 gap-1">
                  <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm font-medium [overflow-wrap:anywhere]">
                    {c.label}
                    {c.chosen ? <Tag tone="accent">{t('platform.suggested')}</Tag> : null}
                  </span>
                  <span id={`${id}-${c.key}-says`} className="text-meta text-muted [overflow-wrap:anywhere]" data-testid="platform-says">
                    {c.chosen?.evidence ? <span className="block text-ink" data-testid="platform-evidence">{c.chosen.evidence}</span> : null}
                    <Consequence c={c} rows={all} />
                  </span>
                </span>
              </label>
            ))}
          </RadioGroup>
          {choice && choice.answers.length > 1 ? (
            <Field label={t('platform.release', { system: choice.label })} htmlFor={`${id}-release`}>
              <Select id={`${id}-release`} className="w-full" value={release[choice.key] ?? ''} disabled={!!result}
                onChange={(e) => { const v = e.target.value; setRelease((r) => ({ ...r, [choice.key]: v })); setTried(false) }}>
                {!release[choice.key] ? <option value="" disabled>{t('platform.chooseRelease')}</option> : null}
                {choice.answers.map((a) => <option key={a.label} value={a.label}>{a.label}</option>)}
              </Select>
            </Field>
          ) : null}
          {error ? <p id={`${id}-error`} role="alert" className="text-meta text-danger">{error}</p> : null}
        </div>
        <p className="text-meta text-muted" data-testid="platform-cves">
          {t('platform.decides', { count: shown.length })}{' '}
          {shown.slice(0, 8).map((r, i) => <Fragment key={`${r.id}|${r.cve}`}>{i ? ', ' : ''}<TextLink to={`/cve/${encodeURIComponent(r.cve)}`}>{r.cve}</TextLink></Fragment>)}
          {shown.length > 8 ? ` ${t('platform.andMore', { count: shown.length - 8 })}` : ''}
          {' · '}
          <TextLink to={`/devices/${encodeURIComponent(device.id)}#identity-edit-os`}>{t('platform.deviceOs', words)}</TextLink>
        </p>
        <DialogFooter error={act.platform} result={result}>
          {result ? (
            <>
              {undo || undoing ? <Button key="undo" busy={undoing} busyLabel={t('common:busy.saving')} onClick={takeBack}>{t('platform.undo')}</Button> : null}
              <Button key="done" variant="primary" autoFocus disabled={undoing} onClick={close}>{t('common:done')}</Button>
            </>
          ) : (
            <>
              <Button key="cancel" onClick={close}>{t('common:cancel')}</Button>
              <Button key="submit" type="submit" variant="primary" busy={saving} busyLabel={t('common:busy.saving')}>{t('platform.submit')}</Button>
            </>
          )}
        </DialogFooter>
      </form>
    </DialogContent>
    </Dialog>
  )
}

/** A row's platform question in its detail (the drawer): each answer with what it decides for the line's CVEs, the suggested one with
 *  what the box read, and the button that opens the question to answer it (operators). In a host, the line's rows are every listed
 *  row of the same device and software. */
export function PlatformSummary({ r, can, needRole }: { r: PossibleRow; can: boolean; needRole?: string }) {
  const { t } = useTranslation('findings')
  const [open, setOpen] = useState(false)
  const host = usePlatformAsk()
  const line = host ? host.lineOf(r) : [r]
  const choices = choicesOf(platformChoices(r), line)
  if (!choices.length) return null
  const software = nameOf(r, t('possible.theSoftware'))
  return (
    <div className="grid gap-2 text-sm" data-testid="platform-summary">
      <ul className="grid gap-1.5">
        {choices.map((c) => (
          <li key={c.key} className="grid gap-0.5">
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1 font-medium [overflow-wrap:anywhere]">
              {c.answers.length > 1 ? t('platform.branches', { system: c.label, count: c.answers.length }) : c.label}
              {c.chosen ? <Tag tone="accent">{t('platform.suggested')}</Tag> : null}
            </span>
            {c.chosen?.evidence ? <span className="text-meta [overflow-wrap:anywhere]">{c.chosen.evidence}</span> : null}
            <span className="text-meta text-muted [overflow-wrap:anywhere]"><Consequence c={c} rows={line} /></span>
          </li>
        ))}
      </ul>
      <Button size="sm" variant="primary" className="w-fit" disabled={!can} title={needRole} aria-label={t('possible.line.platformOf', { software, device: r.device.name })}
        onClick={() => (host ? host.ask(line, r) : setOpen(true))}>{t('possible.line.platform')}</Button>
      {open ? <PlatformDialog rows={line} focus={r} onClose={() => setOpen(false)} /> : null}
    </div>
  )
}

/** Opens a platform question from a list whose rows go away once it is answered: the host above the list keeps the dialog, so it stays
 *  open on the result after its line has left the list, and completes the rows to every listed row of the same line (a search or a
 *  state filter never hides a CVE the answer decides). null outside a host (the opener keeps the dialog itself). */
type Ask = { ask: (rows: PossibleRow[], focus?: PossibleRow) => void; lineOf: (r: PossibleRow) => PossibleRow[] }
const AskContext = createContext<Ask | null>(null)
export const usePlatformAsk = () => useContext(AskContext)

/** Every row of `all` on the same line (device and software) as `r`. */
const sameLine = (all: PossibleRow[], r: PossibleRow) => all.filter((x) => x.device.id === r.device.id && (x.software?.id ?? '') === (r.software?.id ?? ''))

/** The host of a list's platform questions (Needs review, a device's Maybe affected); `rows`: every row the list read. */
export function PlatformAskHost({ rows, children }: { rows: PossibleRow[]; children: ReactNode }) {
  const [asking, setAsking] = useState<{ rows: PossibleRow[]; focus?: PossibleRow } | null>(null)
  const lineOf = (r: PossibleRow) => { const l = sameLine(rows, r); return l.some((x) => x.id === r.id && x.cve === r.cve) ? l : [r, ...l] }
  const ask = (given: PossibleRow[], focus?: PossibleRow) => {
    const r = focus ?? given[0]
    if (r) setAsking({ rows: [...lineOf(r), ...given.filter((g) => !sameLine(rows, r).some((x) => x.id === g.id && x.cve === g.cve))], focus })
  }
  return (
    <AskContext.Provider value={{ ask, lineOf }}>
      {children}
      {asking ? <PlatformDialog rows={asking.rows} focus={asking.focus} onClose={() => setAsking(null)} /> : null}
    </AskContext.Provider>
  )
}
