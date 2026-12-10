// A platform question (S-MIT-1): a CVE that affects a product only on some systems, asked on a software line when nothing Vedette
// trusts says which system the line runs on. The box sends the answers with what each decides, worked out before the click (the
// line matched again as if the person had given it), and picks the one its trusted evidence names (the device states JUNOS over
// SNMP: "Another system"), with that evidence. Each answer is a button-like choice with its consequence; the suggested one is
// selected, so one click saves it. Saving is a correction of the software line (PATCH …/software/{sid} {platform}, never the device's
// OS); the dialog stays open on what really came of it (the box matched the device in the request), with Undo ({} clears the answer).
// The branches of one distribution that decide alike ("Alpine Linux 3.14" … "3.23", each "Affected") are one choice with a release
// list, so the person reads one consequence once.
import { createContext, Fragment, useContext, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { toastResult, useOutcomeWords, type ShownResult } from '@/components/common/ActionResult'
import { Tag } from '@/components/common/Tag'
import { TextLink } from '@/components/common/TextLink'
import { Button } from '@/components/ui/button'
import { RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Select } from '@/components/ui/input'
import { useDeviceAction } from '@/features/inventory/api'
import { errorText } from '@/lib/errorText'
import { toast } from 'sonner'
import type { PossibleRow, UncheckedAnswer } from './types'

/** The answers of a row that say the line's system (a platform question the box worked the answers out for). */
export const platformChoices = (r: PossibleRow): UncheckedAnswer[] => (r.choices ?? []).filter((c) => !!c.platform)

/** The rows of a line asked about with the same answers: one answer settles them all (the answer is kept on the line). The first
 *  row with answers decides the set; null when no row has any. */
export function platformGroup(rows: PossibleRow[]): { rows: PossibleRow[]; choices: UncheckedAnswer[] } | null {
  const first = rows.find((r) => platformChoices(r).length > 0)
  if (!first) return null
  const sig = (r: PossibleRow) => platformChoices(r).map((c) => c.label).join('\u0000')
  const key = sig(first)
  return { rows: rows.filter((r) => sig(r) === key), choices: platformChoices(first) }
}

/** One choice the dialog shows: one answer, or the branches of one system that decide alike (a release to pick). */
export type Choice = { key: string; label: string; answers: UncheckedAnswer[]; says: string; chosen: UncheckedAnswer | null }

/** "Alpine Linux 3.23" → "Alpine Linux"; a label with no release is its own family. */
const familyOf = (label: string) => label.replace(/\s+(?:v?\d[\w.-]*|edge)$/i, '')

/** The answers as choices, in the box's order: answers that name a release of one system and decide the same (same consequence) are
 *  one choice with a release list, unless that system would show twice (its branches decide differently: each stays its own). */
export function choicesOf(answers: UncheckedAnswer[]): Choice[] {
  const groups: Choice[] = []
  for (const a of answers) {
    const fam = a.platform?.is ? familyOf(a.label) : a.label
    const same = a.platform?.is && fam !== a.label ? groups.find((g) => g.label === fam && g.says === (a.says ?? '')) : undefined
    if (same) { same.answers.push(a); if (a.chosen) same.chosen = a; continue }
    groups.push({ key: `c${groups.length}`, label: fam !== a.label && a.platform?.is ? fam : a.label, answers: [a], says: a.says ?? '', chosen: a.chosen ? a : null })
  }
  // a family that came out as two choices (its branches decide differently) is listed branch by branch
  const twice = new Set(groups.filter((g, i) => groups.findIndex((o) => o.label === g.label) !== i).map((g) => g.label))
  return groups.flatMap((g) => (twice.has(g.label) || g.answers.length === 1
    ? g.answers.map((a, i) => ({ key: `${g.key}-${i}`, label: a.label, answers: [a], says: a.says ?? '', chosen: a.chosen ? a : null }))
    : [g]))
}

/** The systems a CVE affects, from its answers: every answer that names one, by family ("Alpine Linux", "Windows or Linux"). */
function scopeOf(t: TFunction, answers: UncheckedAnswer[]): string {
  const fams = [...new Set(answers.filter((a) => a.platform?.is).map((a) => familyOf(a.label)))]
  if (fams.length <= 1) return fams[0] ?? ''
  return t('platform.or', { list: fams.slice(0, -1).join(', '), last: fams.at(-1) })
}

/** "CVE-1, CVE-2 and 3 more". */
function cveList(t: TFunction, rows: PossibleRow[]) {
  const names = rows.slice(0, 3).map((r) => r.cve).join(', ')
  return rows.length > 3 ? t('platform.more', { list: names, count: rows.length - 3 }) : names
}

const nameOf = (r: PossibleRow, fallback: string) => (r.software ? (r.software.version ? `${r.software.name} ${r.software.version}` : r.software.name) : fallback)

/** The question of a line's rows that wait on the system, in a dialog: the rows of `rows` asked with the same answers (platformGroup). */
export function PlatformDialog({ rows, onClose }: { rows: PossibleRow[]; onClose: () => void }) {
  // the rows and answers as the dialog opened: the list is read again after the answer, and the dialog speaks of what was asked
  const [group] = useState(() => platformGroup(rows))
  if (!group || !group.rows[0]?.software) return null
  return <PlatformForm rows={group.rows} answers={group.choices} onClose={onClose} />
}

function PlatformForm({ rows, answers, onClose }: { rows: PossibleRow[]; answers: UncheckedAnswer[]; onClose: () => void }) {
  const { t } = useTranslation('findings')
  const id = useId()
  const first = rows[0]!
  const sw = first.software!
  const device = { id: first.device.id, name: first.device.name }
  const act = useDeviceAction(device.id)
  const say = useOutcomeWords()
  const choices = choicesOf(answers)
  const suggested = choices.find((c) => c.chosen)
  const [picked, setPicked] = useState<string>(suggested?.key ?? '')
  // the release of each choice with several: the suggested one, else none yet (the person picks it)
  const [release, setRelease] = useState<Record<string, string>>(() => Object.fromEntries(choices.filter((c) => c.answers.length > 1).map((c) => [c.key, c.chosen?.label ?? ''])))
  const [tried, setTried] = useState(false)
  const [result, setResult] = useState<ShownResult | null>(null)
  const [undone, setUndone] = useState(false)
  // the result on screen not closed yet, said as a toast if the dialog goes away under it (the line leaves the list once its question
  // closes), with Undo while the answer can still be taken back
  const unread = useRef<{ said: ShownResult; undo: boolean } | null>(null)
  const show = (said: ShownResult, canUndo: boolean) => { unread.current = { said, undo: canUndo }; setResult(said) }
  const software = nameOf(first, t('possible.theSoftware'))
  const words = { software, device: device.name, cve: first.cve, cves: cveList(t, rows), count: rows.length, systems: scopeOf(t, answers) }
  const choice = choices.find((c) => c.key === picked)
  const answer = choice ? (choice.answers.length > 1 ? choice.answers.find((a) => a.label === release[choice.key]) : choice.answers[0]) : undefined
  const error = !tried ? '' : !choice ? t('platform.pick') : !answer ? t('platform.pickRelease') : ''
  const saving = act.platform.isPending && !undone
  const undoing = act.platform.isPending && undone
  /** What the answer says, in the result's first sentence. */
  const savedText = (a: UncheckedAnswer) => (a.platform?.is ? t('platform.savedIs', { ...words, system: a.platform.is }) : t('platform.savedNot', words))
  const clear = act.platform.mutateAsync
  useEffect(() => () => {
    const u = unread.current
    if (!u) return
    // dialog-toast: Undo in a toast runs after the dialog has closed
    const late = () => { clear({ sid: sw.id, platform: {} }).then((res) => say.toast(res.outcome, { said: t('platform.undone', words), device, own: { askedAgain: rows.length } }), (er: unknown) => toast.error(errorText(er))) }
    toastResult(u.said, u.undo ? { action: { label: t('platform.undo'), onClick: late } } : {})
  }, []) // once, as the dialog goes away
  const close = () => { unread.current = null; onClose() }
  function submit(e: FormEvent) {
    e.preventDefault()
    setTried(true)
    if (!answer?.platform || act.platform.isPending || result) return
    act.platform.mutate({ sid: sw.id, platform: answer.platform }, {
      onSuccess: (res) => (res.changed === false
        ? show({ text: t('platform.same', words), tone: 'ok' }, false)
        : show(say.result(res.outcome, { said: savedText(answer), device, own: { answered: rows.length } }), true)),
    })
  }
  // Undo: the line's answer is cleared ({}); Vedette asks again, and the result says what came of that
  function undo() {
    setUndone(true)
    act.platform.mutate({ sid: sw.id, platform: {} }, {
      onSuccess: (res) => show(say.result(res.outcome, { said: t('platform.undone', words), device, own: { askedAgain: rows.length } }), false),
      onError: () => setUndone(false),
    })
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
                    {c.says || t(`platform.outcome.${c.answers[0]?.outcome ?? 'unknown'}`)}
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
          {t('platform.decides', { count: rows.length })}{' '}
          {rows.slice(0, 8).map((r, i) => <Fragment key={r.id}>{i ? ', ' : ''}<TextLink to={`/cve/${encodeURIComponent(r.cve)}`}>{r.cve}</TextLink></Fragment>)}
          {rows.length > 8 ? ` ${t('platform.andMore', { count: rows.length - 8 })}` : ''}
          {' · '}
          <TextLink to={`/devices/${encodeURIComponent(device.id)}#identity-edit-os`}>{t('platform.deviceOs', words)}</TextLink>
        </p>
        <DialogFooter error={act.platform} result={result}>
          {result ? (
            <>
              {!undone || undoing ? <Button key="undo" busy={undoing} busyLabel={t('common:busy.saving')} onClick={undo}>{t('platform.undo')}</Button> : null}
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

/** A row's platform question in its detail (the drawer): each answer with what it decides, the suggested one with what the box read,
 *  and the button that opens the question to answer it (operators). */
export function PlatformSummary({ r, can, needRole }: { r: PossibleRow; can: boolean; needRole?: string }) {
  const { t } = useTranslation('findings')
  const [open, setOpen] = useState(false)
  const ask = usePlatformAsk()
  const choices = choicesOf(platformChoices(r))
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
            <span className="text-meta text-muted [overflow-wrap:anywhere]">{c.says || t(`platform.outcome.${c.answers[0]?.outcome ?? 'unknown'}`)}</span>
          </li>
        ))}
      </ul>
      <Button size="sm" variant="primary" className="w-fit" disabled={!can} title={needRole} aria-label={t('possible.line.platformOf', { software, device: r.device.name })}
        onClick={() => (ask ? ask([r]) : setOpen(true))}>{t('possible.line.platform')}</Button>
      {open ? <PlatformDialog rows={[r]} onClose={() => setOpen(false)} /> : null}
    </div>
  )
}

/** Opens a platform question from a list whose rows go away once it is answered: the host above the list keeps the dialog, so it stays
 *  open on the result after its line has left the list. null outside a host (the opener keeps the dialog itself). */
const AskContext = createContext<((rows: PossibleRow[]) => void) | null>(null)
export const usePlatformAsk = () => useContext(AskContext)

/** The host of a list's platform questions (Needs review, a device's Maybe affected). */
export function PlatformAskHost({ children }: { children: ReactNode }) {
  const [rows, setRows] = useState<PossibleRow[] | null>(null)
  return (
    <AskContext.Provider value={setRows}>
      {children}
      {rows ? <PlatformDialog rows={rows} onClose={() => setRows(null)} /> : null}
    </AskContext.Provider>
  )
}
