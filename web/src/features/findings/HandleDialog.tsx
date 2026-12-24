// "Close…": the one dialog that closes findings on the Findings screen and the finding page, for one finding, a fix block or a device
// of a fix. Its choices, grouped by what the person knows: it is fixed (Patched), the attack is blocked while the flaw stays (Mitigated:
// the measure is required, with a day to review it; not a close, Vedette keeps checking it), it does not apply (Not relevant, False
// positive), or live with it until a day (Accept risk). Confirming a finding is not a way to close it: "Confirm affected" is its own
// button (Confirm.tsx). The handlings always act on findings of one device (accepting a risk on device A never touches device B), say
// on how many findings and CVEs they act, and send one request (POST /findings/handle) with one note; the box writes one history and
// audit row per finding. A public target's findings are External exposure's: the box hands the handling to it, so the dialog asks
// nothing External exposure does not keep (no ports to watch, no review day) and says when closing one closes a scan result that names
// other CVEs too.
import { useId, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Notice } from '@/components/common/PageHeader'
import { Button } from '@/components/ui/button'
import { Checkbox, RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Textarea } from '@/components/ui/input'
import { SeverityBadge, StatusBadge, useStatusLabel } from '@/components/common/status'
import { ApiError } from '@/lib/api'
import { FINDING_RESOLUTIONS } from '@/lib/statusCodes'
import { AcceptUntil } from './AcceptRisk'
import { defaultReview, untilOk, watchWords } from './accept'
import { useHandle, useMitigationPorts, usePublicOthers, type HandleInput, type MarkPort } from './api'
import { MAX_HANDLE } from './contract'
import { MarkPorts, ReviewOn } from './Mitigate'
import { fmtDate } from '@/lib/format'
import type { CveSeverity, DeviceRef, Resolution, StatusCode } from './types'
import { errorText } from '@/lib/errorText'

/** A finding the dialog offers. */
export type HandleRow = { id: string; cve: string; severity?: CveSeverity | null; status?: StatusCode; software?: string | null }

/** What a note is required for (the API answers note_required otherwise; measure_required for mitigated, whose note is the measure). */
export const NOTE_NEEDED: readonly Resolution[] = ['accepted', 'not_relevant', 'false_positive', 'mitigated']

/**
 * The dialog. `rows` are the findings offered, all ticked; the person may untick some. With `fix`, when every row is still ticked
 * and `complete` says the rows are every open finding of that fix on the device, the request names the device and the fix (the
 * box handles exactly that fix's open findings there); otherwise it names the ids. `resolutions` narrows the choices ("Not
 * affected…" offers Not relevant and False positive only).
 */
/** The choices in their groups, in the order the dialog offers them. */
const GROUPS: { id: string; choices: readonly Resolution[] }[] = [
  { id: 'fixed', choices: ['patched'] },
  { id: 'blocked', choices: ['mitigated'] },
  { id: 'notAffected', choices: ['not_relevant', 'false_positive'] },
  { id: 'live', choices: ['accepted'] },
]

/** `decide`: one finding (its drawer and page): the dialog speaks of that finding, not of a count. `note`: the note it opens with (a
 *  mitigation checked again starts from its measure). `excludeExploited`: a bulk offer that never closes an exploited finding: the box
 *  leaves out the findings exploited or under attack by the time it writes, and the result says how many. */
export function HandleDialog({ device, rows, fix, software, complete = false, resolutions = FINDING_RESOLUTIONS, title, decide = false, note: initialNote = '', submit: submitLabel, excludeExploited = false, onClose }: {
  device: DeviceRef; rows: HandleRow[]; fix?: string; software?: string | null; complete?: boolean; resolutions?: readonly Resolution[]; title?: string
  decide?: boolean; note?: string; submit?: string; excludeExploited?: boolean; onClose: () => void
}) {
  const { t } = useTranslation('findings')
  const handle = useHandle()
  const id = useId()
  const label = useStatusLabel()
  const offered: Resolution[] = [...resolutions]
  // nothing is chosen for the person: "Patched" ticked in advance on findings with no fix was a claim nobody made
  const [resolution, setResolution] = useState<Resolution | null>(offered.length === 1 ? offered[0]! : null)
  const [howError, setHowError] = useState<string | undefined>()
  const [picked, setPicked] = useState<ReadonlySet<string>>(() => new Set(rows.map((r) => r.id)))
  const [note, setNote] = useState(initialNote)
  const [until, setUntil] = useState('')
  const [review, setReview] = useState(defaultReview)
  const [reviewError, setReviewError] = useState<string | undefined>()
  const [error, setError] = useState<string | undefined>()
  const [untilError, setUntilError] = useState<string | undefined>()
  const [pickError, setPickError] = useState<string | undefined>()
  // "patched" on a finding the device's latest reading still shows: the box says so once (409 still_reported) and the person keeps it
  const [still, setStill] = useState<string | undefined>()
  const accept = resolution === 'accepted'
  const mitigated = resolution === 'mitigated'
  const needNote = !!resolution && NOTE_NEEDED.includes(resolution)
  const chosen = rows.filter((r) => picked.has(r.id))
  const cves = new Set(chosen.map((r) => r.cve)).size
  const all = chosen.length === rows.length
  const toggle = (rid: string, on: boolean) => { setPickError(undefined); setStill(undefined); setPicked((s) => { const n = new Set(s); if (on) n.add(rid); else n.delete(rid); return n }) }
  // Mitigated: the open ports of the chosen findings' lines, ticked: all of them, or, marking a mitigation again, the ones its mark
  // watches (a port opened since is new, unticked); the person's own ticks win. They untick the ones the measure leaves open.
  const markPorts = useMitigationPorts(chosen.map((r) => r.id), mitigated && !device.public)
  const [ticks, setTicks] = useState<ReadonlyMap<number, boolean>>(new Map())
  const portList = markPorts.data ? markPorts.data.ports : null
  const portsRead = markPorts.data?.read ?? false
  const remark = markPorts.data?.remark ?? false
  const ticked = (p: MarkPort) => ticks.get(p.port) ?? (!remark || p.marked)
  // sent only when the person leaves a listed port out: the ticked ones ([] none); all ticked, nothing is sent and the box takes every
  // open port of each line, the same ports (and a long list never meets the request's limit)
  const sentPorts = mitigated && portsRead && portList?.some((p) => !ticked(p)) ? portList.filter(ticked).map((p) => p.port) : undefined
  const queries = useQueryClient()
  // a public target: its scan results may name other CVEs, which close with them
  const pub = !!device.public
  const othersOf = usePublicOthers(pub ? rows.map((r) => r.id) : [])
  const picks = new Set(chosen.map((r) => r.cve))
  const alsoCloses = [...new Set(chosen.flatMap((r) => othersOf.get(r.id) ?? []))].filter((c) => !picks.has(c)).sort()

  function submit(confirm = false) {
    const noPick = chosen.length === 0
    const tooMany = !(fix && complete && all) && chosen.length > MAX_HANDLE
    setPickError(noPick ? t('handle.pickOne') : tooMany ? t('handle.tooMany', { max: MAX_HANDLE }) : undefined)
    const badUntil = accept && !untilOk(until)
    setUntilError(badUntil ? t('accept.untilRequired') : undefined)
    const badReview = mitigated && !pub && !untilOk(review)
    setReviewError(badReview ? t('mitigate.reviewRequired') : undefined)
    const badNote = needNote && note.trim().length < 3
    setError(badNote ? t(mitigated ? 'handle.measureRequired' : 'handle.noteRequired') : undefined)
    setHowError(resolution ? undefined : t('handle.pickHow'))
    // The first field to fix gets the focus, so the reason is in view however long the dialog is (a Save that seems to do nothing
    // was a field error below the fold).
    const first = noPick || tooMany ? `${id}-${rows[0]!.id}` : !resolution ? `${id}-r-${offered[0]}` : badUntil ? `${id}-until` : badNote ? `${id}-note` : badReview ? `${id}-review` : null
    if (first) document.getElementById(first)?.focus()
    if (first || !resolution) return
    const target = fix && complete && all ? { device: device.id, fix, ...(software ? { software } : {}) } : { ids: chosen.map((r) => r.id) }
    const body: HandleInput = { ...target, resolution, note: note.trim(), ...(accept ? { until } : {}), ...(mitigated && !pub ? { review } : {}), ...(confirm ? { confirm: true } : {}),
      ...(excludeExploited ? { exclude_exploited: true } : {}), ...(sentPorts ? { ports: sentPorts } : {}) }
    handle.mutate(body, {
      onSuccess: (r) => {
        // the status in a sentence: "Risk accepted until 31 Dec 2026", not the option's "Accept risk"; a mitigation is not a close
        const done = mitigated && pub ? t('handle.donePublicMitigated', { count: r.handled })
          : mitigated ? [t('handle.doneMitigated', { count: r.handled, date: fmtDate(review) }), r.handled > 0 ? watchWords(t, r.ports) : ''].filter(Boolean).join(' ')
          : t('handle.done', { count: r.handled, status: label(resolution, { until: accept ? until : null }) })
        // what was left out: already handled this way, and (a bulk offer) exploited by now, which a person decides one at a time
        const exploited = r.exploited ?? 0
        const already = r.skipped - exploited
        // nothing closed because every one is exploited by now: say that, not "Closed 0 findings"
        const said = r.handled === 0 && already === 0 && exploited > 0 ? t('handle.nothingExploited', { count: exploited })
          : [done, already > 0 ? t('handle.skipped', { count: already }) : '', exploited > 0 ? t('handle.skippedExploited', { count: exploited }) : ''].filter(Boolean).join(' ')
        if (exploited > 0) toast.warning(said); else toast.success(said)
        onClose()
      },
      onError: (e) => {
        if (e instanceof ApiError && e.code === 'still_reported') { setStill(e.message); return }
        // a scan changed the line's ports since the list was read: read it again for the person to choose anew
        if (e instanceof ApiError && e.code === 'bad_ports') void queries.invalidateQueries({ queryKey: ['findings', 'mitigation-ports'] })
        setError(errorText(e))
      },
    })
  }

  return (
    <Dialog open onOpenChange={(v) => { if (!v) onClose() }}>
      <DialogContent dirty={note !== initialNote} title={title ?? t('handle.title')} description={decide ? t('decide.on', { device: device.name }) : t('handle.scope', { count: chosen.length, cves, device: device.name })}>
        {rows.length > 1 ? (
          <fieldset className="grid gap-1.5">
            <legend className="mb-1 text-sm font-medium">{t('handle.which')}</legend>
            <ul className="grid max-h-56 gap-1 overflow-y-auto rounded-md border border-rule p-2">
              {rows.map((r) => (
                <li key={r.id} className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <Checkbox id={`${id}-${r.id}`} checked={picked.has(r.id)} onCheckedChange={(v) => toggle(r.id, v === true)} />
                  <label htmlFor={`${id}-${r.id}`} className="text-sm font-medium">{r.cve}</label>
                  {r.software ? <span className="text-meta text-muted">{r.software}</span> : null}
                  {r.severity !== undefined ? <SeverityBadge severity={r.severity} compact /> : null}
                  {r.status ? <StatusBadge code={r.status} /> : null}
                </li>
              ))}
            </ul>
            {pickError ? <p role="alert" className="text-meta text-danger">{pickError}</p> : null}
          </fieldset>
        ) : null}
        <RadioGroup value={resolution ?? ''} aria-label={t('handle.how')} aria-invalid={!!howError} className="gap-4"
          onValueChange={(v) => { setResolution(v as Resolution); setError(undefined); setUntilError(undefined); setReviewError(undefined); setHowError(undefined); setStill(undefined) }}>
          {GROUPS.map((g) => {
            const choices = g.choices.filter((c) => offered.includes(c))
            if (!choices.length) return null
            return (
              <div key={g.id} role="group" aria-labelledby={`${id}-g-${g.id}`} className="grid gap-2">
                {offered.length > 1 ? <p id={`${id}-g-${g.id}`} className="text-caption font-medium text-faint">{t(`handle.group.${g.id}`)}</p> : null}
                {choices.map((r) => (
                  <div key={r} className="flex items-start gap-2.5">
                    <RadioItem id={`${id}-r-${r}`} value={r} className="mt-1" />
                    <label htmlFor={`${id}-r-${r}`} className="grid text-sm">
                      <span className="font-medium">{t(`handle.option.${r}`)}</span>
                      <span className="text-meta text-muted">{t(`handle.hint.${r}`)}</span>
                    </label>
                  </div>
                ))}
              </div>
            )
          })}
        </RadioGroup>
        {howError ? <p role="alert" className="text-meta text-danger">{howError}</p> : null}
        {accept ? <AcceptUntil id={`${id}-until`} value={until} onChange={(v) => { setUntil(v); setUntilError(undefined) }} error={untilError} /> : null}
        <Field htmlFor={`${id}-note`} label={mitigated ? t('handle.measureLabel') : needNote ? t('handle.noteRequiredLabel') : t('handle.noteLabel')} error={error}>
          <Textarea id={`${id}-note`} value={note} maxLength={500} placeholder={mitigated ? t('handle.measurePlaceholder') : undefined} onChange={(e) => { setNote(e.target.value); setError(undefined) }}
            aria-invalid={!!error} aria-describedby={error ? `${id}-note-error` : undefined} />
        </Field>
        {mitigated && !pub ? <MarkPorts id={id} ports={portList} read={portsRead} failed={markPorts.isError} remark={remark} ticked={ticked}
          onToggle={(port, on) => setTicks((s) => new Map(s).set(port, on))} /> : null}
        {mitigated && !pub ? <ReviewOn id={`${id}-review`} value={review} onChange={(v) => { setReview(v); setReviewError(undefined) }} error={reviewError} /> : null}
        {alsoCloses.length ? <p className="text-meta text-muted" data-testid="also-closes">{t('handle.alsoCloses', { count: alsoCloses.length, cves: alsoCloses.join(', ') })}</p> : null}
        {still ? (
          <Notice tone="warn" role="alert" className="mb-0" title={still}
            actions={<Button size="sm" busy={handle.isPending} busyLabel={t('common:busy.saving')} onClick={() => submit(true)}>{t('handle.patchedAnyway')}</Button>} />
        ) : null}
        <DialogFooter>
          <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
          <Button variant="primary" disabled={chosen.length === 0} busy={handle.isPending} busyLabel={t('common:busy.saving')} onClick={() => submit()}>
            {submitLabel ?? (decide ? t('decide.submit') : t('handle.submit', { count: chosen.length }))}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
