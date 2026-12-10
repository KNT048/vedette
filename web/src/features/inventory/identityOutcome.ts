// What a change to the device's identity (its OS, its type, a detected value used instead of a person's) did to its findings. The box
// matches the device in the request and answers what came of it (`outcome`, web/src/lib/outcome.ts); this keeps the result of the
// identity block's last change for the field it was made on, and says it with the outcome words (useOutcomeWords): what closed and
// opened, the box's reason when nothing changed, or that the match still runs. A match still running when the box answered is read
// later by the same query as the device page's "Your last change" (useLaterOutcome), so the line under the field and that line say
// the same result. A change that matches nothing (Keep mine) says only that it was saved.
import { useState, useRef } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useOutcomeWords, type ShownResult } from '@/components/common/ActionResult'
import type { Outcome } from '@/lib/outcome'
import { laterOf, useFollowed, useLaterOutcome, type WithOutcome } from '@/lib/outcomeFollow'

/** The result of a change: the sentence of what was saved and the box's outcome (absent for a write that matches nothing); `at`:
 *  when the box answered. */
export type IdentityResult = { field: string; seq: number; lead: string; outcome?: Outcome; at: number }

export type IdentityWrite = {
  /** The row the result shows under (os, kind, vendor, model, hostname). */
  field: string
  /** The sentence that says what was saved ("Saved.", "Type changed to Switch."); the result follows it. */
  lead: string
  /** The write; its answer's `outcome` is the result. */
  write: () => Promise<WithOutcome | unknown>
}

/** The result of the identity block's last change. run() resolves once the write is saved, with the number of its result (its failure
 *  rejects, for the dialog to show, and leaves the result of an earlier save as it was). A result still coming in the answer is the
 *  later read's (useLaterOutcome), read again here only when "Your last change" does not (it follows the device's newest change). */
export function useIdentityOutcome(device: { id: string; name: string }) {
  const qc = useQueryClient()
  const [saved, setResult] = useState<IdentityResult | null>(null)
  const seq = useRef(0)
  const later = laterOf(saved?.outcome, saved?.at ?? 0)
  const followed = useFollowed(device.id)
  const read = useLaterOutcome(device.id, later, followed?.since !== later?.since)
  const result = saved && later && read.data ? { ...saved, outcome: read.data } : saved
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['inventory'] })
    void qc.invalidateQueries({ queryKey: ['findings'] })
    void qc.invalidateQueries({ queryKey: ['feeds'] })
  }

  async function run(w: IdentityWrite): Promise<number> {
    const res = await w.write()
    const mine = ++seq.current
    const outcome = res && typeof res === 'object' ? (res as WithOutcome).outcome : undefined
    setResult({ field: w.field, seq: mine, lead: w.lead, outcome, at: Date.now() })
    refresh()
    return mine
  }

  return { result, run, device }
}
export type IdentityOutcome = ReturnType<typeof useIdentityOutcome>

/** The words of a result, said on the device's own page: a host name is not matched on, so a match that changed nothing is not
 *  mentioned for it. */
export function useIdentityWords(out: IdentityOutcome) {
  const say = useOutcomeWords()
  return (r: IdentityResult): ShownResult => say.result(r.outcome, { said: r.lead, device: out.device, here: true, quiet: r.field === 'hostname' })
}

/** The result changed a finding or a question: the line links to them. */
export const changedFindings = (r: IdentityResult) => {
  const o = r.outcome
  return !!o && o.opened.count + o.closed.count + o.handled.count + o.reopened.count + o.questions.added + o.questions.asked_again > 0
}

/** Where a one-click action on a field says what came of it (ResultLine): after it, focus goes to this line (the button that ran it
 *  is gone). */
export const focusResult = (field: string) => requestAnimationFrame(() => document.getElementById(`identity-result-${field}`)?.focus())
