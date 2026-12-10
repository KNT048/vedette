// What came of a person's write for the findings of the devices it changed, in words (docs/UI.md §8, Action result). The box matches
// the device in the request and answers `outcome` (web/src/lib/outcome.ts); this turns it into one plain sentence: "2 findings closed
// (CVE-…)", the box's own reason when nothing changed, "Vedette is still matching <device> with the change; the result will show on
// its page" (the device page then reads it: LastChange), and honest words for a match that failed, findings that are off, or a result
// nobody can tell. Every place that sends such a write says it through useOutcomeWords (web/src/test/outcomeGuard.test.ts):
// a dialog keeps it open with Done (DialogFooter result=), a one-click action says it in a toast.
import { Fragment, useEffect, useRef, useState, type ReactNode } from 'react'
import type { TFunction } from 'i18next'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import type { DialogResult } from '@/components/ui/dialog'
import type { Outcome } from '@/lib/outcome'
import { TextLink } from './TextLink'

/** The device the action was made on, named as the page names it (the pending sentence links to its page). */
export type OutcomeDevice = { id: string; name: string }

/** `said`: the action's own sentence, first ("Version 3.2 saved for OpenSSH."); `after`: what the page adds after the result (why
 *  some findings stay open); `device`: the device acted on; `here`: the words are
 *  shown on that device's own page (a pending result then says it is still coming, not where it will show); `own`: the questions the
 *  write itself answered, asked again or asked anew (`asked`), which `said` already tells (not said twice); `quiet`: an action whose point is not the
 *  findings (a source switched, a merge): a match that changed nothing is not mentioned. */
export type OutcomeSay = { said?: string; after?: string; device?: OutcomeDevice | null; here?: boolean; quiet?: boolean; own?: { answered?: number; askedAgain?: number; asked?: number; handled?: number } }

/** One sentence of the result: its words, and the CVE ids it lists after them (at most 5; `more` the others). */
type Sentence = { text: string; cves?: string[]; more?: number; device?: OutcomeDevice }

/** The CVE ids a result lists (the box sends at most 5 of each kind). */
const CVE_LIST = 5

/** Where the device's name goes in a sentence that links it (never typed by anyone). */
const MARK = '\u0000'

/** How long a toast with a result stays: long enough to read a sentence with CVE ids. */
export const RESULT_TOAST_MS = 10_000

const STATE_RANK: Record<Outcome['state'], number> = { settled: 0, findings_off: 1, unknown: 2, pending: 3, failed: 4 }

/** Several writes made as one action (each CVE of a line answered on its own) as one outcome: the counts added up, the first CVE ids
 *  kept, the state the least settled of them. undefined when none answered one. */
export function combineOutcomes(list: (Outcome | undefined)[]): Outcome | undefined {
  const all = list.filter((o): o is Outcome => !!o)
  if (all.length <= 1) return all[0]
  const add = (k: 'opened' | 'closed' | 'handled' | 'reopened') => {
    const cves = [...new Set(all.flatMap((o) => o[k].cves))]
    return { count: all.reduce((n, o) => n + o[k].count, 0), cves: cves.slice(0, CVE_LIST) }
  }
  const worst = all.reduce((w, o) => (STATE_RANK[o.state] > STATE_RANK[w.state] ? o : w))
  const last = all.at(-1)!
  const changed = all.some((o) => !o.unchanged_why)
  return {
    state: worst.state, since: all.map((o) => o.since).sort()[0]!, devices: [...new Set(all.flatMap((o) => o.devices))].sort(),
    opened: add('opened'), closed: add('closed'), handled: add('handled'), reopened: add('reopened'),
    questions: {
      open: last.questions.open, added: all.reduce((n, o) => n + o.questions.added, 0), asked_again: all.reduce((n, o) => n + o.questions.asked_again, 0),
      removed: all.some((o) => o.questions.removed === null) ? null : all.reduce((n, o) => n + (o.questions.removed ?? 0), 0),
      reason: [...all].reverse().find((o) => o.questions.reason)?.questions.reason ?? '',
    },
    other_changes: all.some((o) => o.other_changes),
    ...(changed ? {} : { unchanged_why: last.unchanged_why }),
    ...(worst.failed_why ? { failed_why: worst.failed_why } : {}),
    ...(all.find((o) => o.follow) ? { follow: all.find((o) => o.follow)!.follow } : {}),
  }
}

/** The facts of an outcome, one clause each: what closed, was handled, opened, opened again, and what the questions did (less the
 *  write's own answers, which its sentence says). */
function facts(t: TFunction, o: Outcome, own: OutcomeSay['own'] = {}): Sentence[] {
  const out: Sentence[] = []
  const list = (key: string, c: Outcome['closed']) => {
    if (c.count) out.push({ text: t(`common:outcome.${key}`, { count: c.count }), cves: c.cves, more: Math.max(0, c.count - c.cves.length) })
  }
  list('closed', o.closed)
  list('handled', { count: Math.max(0, o.handled.count - (own.handled ?? 0)), cves: own.handled ? [] : o.handled.cves })
  list('opened', o.opened)
  list('reopened', o.reopened)
  const q = { ...o.questions, removed: Math.max(0, (o.questions.removed ?? 0) - (own.answered ?? 0)), asked_again: Math.max(0, o.questions.asked_again - (own.askedAgain ?? 0)),
    added: Math.max(0, o.questions.added - (own.asked ?? 0)) }
  if (q.added) out.push({ text: q.reason ? t('common:outcome.askedWhy', { count: q.added, reason: q.reason }) : t('common:outcome.asked', { count: q.added }) })
  if (q.asked_again) out.push({ text: !q.added && q.reason ? t('common:outcome.askedAgainWhy', { count: q.asked_again, reason: q.reason }) : t('common:outcome.askedAgain', { count: q.asked_again }) })
  if (q.removed) out.push({ text: t('common:outcome.removed', { count: q.removed }) })
  return out
}

/** Something the person should look at came of it: a new finding, one opened again, a question asked (again) beyond the write's own. */
const needsLook = (o: Outcome, own: OutcomeSay['own'] = {}) => o.opened.count + o.reopened.count + Math.max(0, o.questions.added - (own.asked ?? 0)) + Math.max(0, o.questions.asked_again - (own.askedAgain ?? 0)) > 0

/** The outcome as sentences and a tone (the words of `outcomeSentences`, shared by the dialog and the toast). */
export function outcomeSentences(t: TFunction, o: Outcome | undefined, say: OutcomeSay = {}): { lines: (Sentence | Sentence[])[]; tone: DialogResult['tone'] } {
  const r = sentencesOf(t, o, say)
  return say.after ? { ...r, lines: [...r.lines, { text: say.after }] } : r
}

function sentencesOf(t: TFunction, o: Outcome | undefined, say: OutcomeSay): { lines: (Sentence | Sentence[])[]; tone: DialogResult['tone'] } {
  const lines: (Sentence | Sentence[])[] = say.said ? [{ text: say.said }] : []
  // an older box, or one built without findings: the write's own sentence is all there is to say
  if (!o) return { lines, tone: 'ok' }
  const f = facts(t, o, say.own)
  const one = o.devices.length <= 1
  const named = say.device && (o.devices.length === 0 || o.devices[0] === say.device.id) ? say.device : null
  const device: OutcomeDevice | undefined = one && o.devices[0] ? { id: o.devices[0], name: named?.name ?? t('common:outcome.theDevice') } : undefined
  const others = o.other_changes && f.length ? [{ text: t('common:outcome.others') }] : []
  switch (o.state) {
    case 'settled':
      // the write's own answer is the change: nothing more came of it, which needs no reason
      if (!f.length && (say.quiet || say.own?.answered || say.own?.askedAgain || say.own?.asked || say.own?.handled)) return { lines, tone: 'ok' }
      if (!f.length) return { lines: [...lines, { text: o.unchanged_why || t('common:outcome.nothing') }], tone: 'warn' }
      return { lines: [...lines, f, ...others], tone: needsLook(o, say.own) ? 'warn' : 'ok' }
    case 'pending': {
      const still = say.here ? { text: t('common:outcome.stillHere', { count: Math.max(1, o.devices.length) }) }
        : one && device ? { text: t('common:outcome.pending', { device: MARK }), device } : { text: t('common:outcome.pendingMany', { count: Math.max(1, o.devices.length) }) }
      return { lines: [...lines, still, ...(f.length ? [{ text: t('common:outcome.soFar') }, f] : []), ...others], tone: 'ok' }
    }
    case 'failed':
      return { lines: [...lines, { text: o.failed_why || t('common:outcome.failed') }, ...(f.length ? [{ text: t('common:outcome.soFar') }, f] : []), ...others], tone: 'warn' }
    case 'findings_off':
      return { lines: [...lines, { text: t('common:outcome.off') }], tone: 'warn' }
    case 'unknown':
      return { lines: [...lines, { text: t('common:outcome.unknown') }, ...(f.length ? [{ text: t('common:outcome.sinceThen') }, f] : [])], tone: 'warn' }
  }
}

/** A sentence as text: its words, then its CVE ids in brackets. */
function plain(t: TFunction, s: Sentence): string {
  const text = s.device ? s.text.replace(MARK, s.device.name) : s.text
  if (!s.cves?.length) return text
  const ids = s.cves.slice(0, CVE_LIST).join(', ')
  return `${text} (${s.more ? t('common:outcome.more', { list: ids, count: s.more }) : ids})`
}

/** A sentence with links: each CVE id to its page, the device to its page. */
function linked(t: TFunction, s: Sentence): ReactNode {
  const [head, tail] = s.device ? s.text.split(MARK) : [s.text, undefined]
  const text = s.device ? <>{head}<TextLink to={`/devices/${encodeURIComponent(s.device.id)}`}>{s.device.name}</TextLink>{tail}</> : s.text
  if (!s.cves?.length) return text
  const ids = s.cves.slice(0, CVE_LIST).map((c, i) => <Fragment key={c}>{i ? ', ' : ''}<TextLink to={`/cve/${encodeURIComponent(c)}`}>{c}</TextLink></Fragment>)
  return <>{text} ({ids}{s.more ? ` ${t('common:outcome.andMore', { count: s.more })}` : ''})</>
}

/** Sentences end with a full stop; the clauses of one fact list are joined with semicolons. */
const end = (s: string) => (/[.!?:]$/.test(s.trim()) ? s.trim() : `${s.trim()}.`)

/** The outcome as text (a toast). */
export function outcomeText(t: TFunction, o: Outcome | undefined, say: OutcomeSay = {}): { text: string; tone: DialogResult['tone'] } {
  const { lines, tone } = outcomeSentences(t, o, say)
  const text = lines.map((l) => end(Array.isArray(l) ? l.map((s) => plain(t, s)).join('; ') : plain(t, l))).join(' ')
  return { text, tone }
}

/** A result shown with links, and the same words as text for a toast (which is drawn outside the page's router). */
export type ShownResult = DialogResult & { plain?: string }

/** The outcome with links (a dialog's result, a status line). */
export function outcomeResult(t: TFunction, o: Outcome | undefined, say: OutcomeSay = {}): ShownResult {
  const { lines, tone } = outcomeSentences(t, o, say)
  const plainText = outcomeText(t, o, say).text
  const text = (
    <span data-testid="outcome" data-state={o?.state ?? 'none'}>
      {lines.map((l, i) => (
        <Fragment key={i}>
          {i ? ' ' : ''}
          {Array.isArray(l) ? l.map((s, j) => <Fragment key={j}>{j ? '; ' : ''}{linked(t, s)}</Fragment>) : linked(t, l)}
          {terminal(Array.isArray(l) ? l.at(-1)! : l)}
        </Fragment>
      ))}
    </span>
  )
  return { text, tone, plain: plainText }
}

/** The full stop a linked sentence needs (a list of CVE ids ends with a bracket). */
const terminal = (s: Sentence) => (s.cves?.length || !/[.!?:]$/.test(s.text.trim()) ? '.' : '')

/** Says a result as a toast of its tone, long enough to read (a result with links as its text). */
export function toastResult(said: string | ShownResult, opts: Parameters<typeof toast.success>[1] = {}) {
  const o = { duration: RESULT_TOAST_MS, ...opts }
  if (typeof said === 'string') { toast.success(said, o); return }
  const text = said.plain ?? said.text
  if (said.tone === 'ok') toast.success(text, o)
  else if (said.tone === 'warn') toast.warning(text, o)
  else toast.error(text, o)
}

/** What an answer's dialog says from the box's answer: the result it stays open on (what the write did to the device's findings and
 *  questions), or, from a box that answers no outcome, the write's own sentence as the dialog closes (AskDialog's `done`). */
export function outcomeDone(say: ReturnType<typeof useOutcomeWords>, o: Outcome | undefined, opts: OutcomeSay & { said: string }): string | ShownResult {
  return o ? say.result(o, opts) : opts.said
}

/** The result a dialog stays open on (DialogFooter result=), with Done. A result still unread when the dialog goes away without Done
 *  (the row it was opened from left the list as the result changed it) is said as a toast, so it is never lost. */
export function useDialogResult() {
  const [result, setResult] = useState<ShownResult | null>(null)
  const unread = useRef<ShownResult | null>(null)
  useEffect(() => () => { if (unread.current) toastResult(unread.current) }, [])
  return {
    result,
    show: (r: ShownResult) => { unread.current = r; setResult(r) },
    /** The person read it (Done), or a new opening starts over. */
    clear: () => { unread.current = null; setResult(null) },
  }
}

/**
 * The words of a write's outcome, bound to the page's language: `result` for a dialog that stays open on it (DialogFooter result=),
 * `text` for a sentence, `toast` for a one-click action. Each takes the write's own sentence first (`said`) and the device acted on.
 */
export function useOutcomeWords() {
  const { t } = useTranslation('common')
  return {
    result: (o: Outcome | undefined, say?: OutcomeSay) => outcomeResult(t, o, say),
    text: (o: Outcome | undefined, say?: OutcomeSay) => outcomeText(t, o, say),
    toast: (o: Outcome | undefined, say?: OutcomeSay, opts?: Parameters<typeof toast.success>[1]) => toastResult(outcomeText(t, o, say), opts),
  }
}
