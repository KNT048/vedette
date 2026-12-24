// The parts of an AI answer (S-MIT-1, S-AI-6), "affected" or "not affected", about a CVE Vedette could not decide, for Needs
// review's drawer: one evidence line (pages read, whether the box found the quote, tokens, model), "How it decided" (the steps and
// pages), its facts (confidence, inferred, community, a line released after every fix) and the dialog that accepts one or many. Nothing
// closes until a person accepts; an exploited CVE only with an extra tick. POST /findings/review/confirm.
import { useState } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useDialogResult, useOutcomeWords } from '@/components/common/ActionResult'
import { ExternalLink } from 'lucide-react'
import { Tag } from '@/components/common/Tag'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { useConfirmReview } from './api'
import { Chip, CommunityMeta, useRoles } from './Possible'
import { confidenceOf, isCommunity, isInferred, modelOf, pagesRead, quoteChecked, researchOf, tokens } from './research'
import type { PossibleRow } from './types'


/** The one evidence line of an AI answer: "3 pages read · quote checked · 4,210 tokens · qwen3:8b". */
export function EvidenceLine({ row }: { row: PossibleRow }) {
  const { t } = useTranslation('findings')
  const r = researchOf(row.check)
  if (!r) return <span>{t('review.evidence.none')}</span>
  const quote = !row.check?.quote ? t('review.evidence.noQuote')
    : r.quote_check === 'person' ? t('review.evidence.quoteByPerson')
    : quoteChecked(r) ? t('review.evidence.quoteChecked') : t('review.evidence.quoteNotFound')
  const model = modelOf(r)
  return <span data-testid="review-evidence">{[t('review.evidence.pages', { count: pagesRead(r) }), quote, t('review.evidence.tokens', { count: r.tokens, formatted: tokens(r.tokens) }), model].filter(Boolean).join(' · ')}</span>
}

/** Whether the box found the AI's quote on the page it names: said in the row only when it did not, or when there is no quote or no
 *  research at all (the rest of the evidence, pages, tokens and model, is under "How it decided"). */
export function QuoteTag({ row }: { row: PossibleRow }) {
  const { t } = useTranslation('findings')
  const r = researchOf(row.check)
  if (!r) return <Tag>{t('review.evidence.none')}</Tag>
  if (!row.check?.quote) return <Tag>{t('review.evidence.noQuote')}</Tag>
  if (r.quote_check === 'person' || quoteChecked(r)) return null
  return <Tag tone="warn">{t('review.evidence.quoteNotFound')}</Tag>
}

/** An address as host/path, without the scheme (the line says it was not opened, so it is not a link). */
const shortUrl = (u: string) => u.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '')

/** "How it decided": every layer that ran (model, how it read the web, pages, tokens, its own answer) and what it could not do. */
export function HowItDecided({ row }: { row: PossibleRow }) {
  const { t } = useTranslation('findings')
  const r = researchOf(row.check)!
  const d = r.detail
  return (
    <div className="grid gap-2 border-l border-rule pl-3 text-meta">
      <p className="text-faint"><EvidenceLine row={row} /></p>
      <p className="text-muted">{t('review.how.summary', { mode: d.mode, basis: t(`review.how.basis_${d.released_after_fix ? 'later' : d.basis === 'inferred' ? 'inferred' : 'stated'}`) })}</p>
      {d.note ? <p>{d.note}</p> : null}
      <ol aria-label={t('review.how.steps')} className="grid gap-2">
        {d.steps.map((s, i) => (
          <li key={i} className="grid gap-1">
            <span className="font-medium text-ink">{t('review.how.step', { n: i + 1, layer: t(`review.how.layer_${s.layer}`), model: s.model })}</span>
            <span className="text-muted">
              {t(`review.how.web_${s.web}`)} · {t('review.evidence.tokens', { count: s.tokens_in + s.tokens_out, formatted: tokens(s.tokens_in + s.tokens_out) })}
              {s.verdict ? ` · ${t('review.how.answer', { verdict: s.verdict.replace('_', ' '), confidence: s.confidence || '-' })}` : ''}
            </span>
            {s.error ? <span className="text-muted">{s.error}</span> : null}
            {s.pages.length ? (
              <ul aria-label={t('review.how.pages')} className="grid gap-0.5">
                {s.pages.map((p) => (
                  <li key={p}>
                    <a href={p} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-accent underline-offset-4 [overflow-wrap:anywhere] hover:underline">{p}<ExternalLink aria-hidden className="size-3 shrink-0" /></a>
                  </li>
                ))}
              </ul>
            ) : null}
            {s.refused?.length ? <span className="text-muted [overflow-wrap:anywhere]" data-testid="review-refused">{t('review.how.refused', { urls: s.refused.map(shortUrl).join(', ') })}</span> : null}
          </li>
        ))}
      </ol>
    </div>
  )
}

/** Confirm these answers, all of one verdict: says how many, what it records, and that an exploited CVE is accepted as not affected
 *  only on purpose. */
export function ConfirmDialog({ rows, acknowledged, onClose, onDone }: { rows: PossibleRow[]; acknowledged: boolean; onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation('findings')
  const confirm = useConfirmReview()
  const say = useOutcomeWords()
  // what the confirmation did, said here with Done (the answers left the list under the dialog)
  const { result, show, clear } = useDialogResult()
  const finish = () => { clear(); onDone() }
  const roles = useRoles() // the box refuses a confirmation from below Operator: the dialog never sends one
  // "affected" records findings: an admin's action, as answering affected, and nothing is hidden by it, so no extra tick
  const affected = rows.every((r) => r.check?.verdict === 'affected')
  const may = affected ? roles.admin : roles.operator
  const need = affected ? roles.needAdmin : roles.needOperator
  const exploited = affected ? [] : rows.filter((r) => r.exploited)
  // an exploited CVE is confirmed not affected only with a person's extra tick: unticked, a confirmation of several leaves the exploited ones out
  const [checked, setChecked] = useState(acknowledged)
  const sending = checked || affected ? rows : rows.filter((r) => !r.exploited)
  const send = () => confirm.mutate(
    { ids: [...new Set(sending.map((r) => r.id))], ...(checked && exploited.length ? { include_exploited: [...new Set(exploited.map((r) => r.cve))] } : {}) },
    {
      onSuccess: (res) => {
        const said = [affected ? t('review.doneAffected', { count: res.findings }) : t('review.done', { count: res.confirmed }), res.skipped.length ? t('review.skipped', { count: res.skipped.length }) : ''].filter(Boolean).join(' ')
        const devices = new Set(sending.map((r) => r.device.id))
        const one = devices.size === 1 ? sending[0]!.device : null
        const shown = say.result(res.outcome, { said, device: one ? { id: one.id, name: one.name } : null, own: { answered: res.confirmed } })
        show(res.skipped.length ? { ...shown, tone: 'warn' } : shown)
      },
    },
  )
  return (
    <Dialog open onOpenChange={(o) => { if (!o) { if (result) finish(); else onClose() } }}>
      <DialogContent title={t(affected ? 'review.dialogTitleAffected' : 'review.dialogTitle', { count: rows.length })} description={t(affected ? 'review.dialogBodyAffected' : 'review.dialogBody', { count: rows.length })}>
        <AcceptList rows={rows} />
        {exploited.length && acknowledged ? <p className="text-sm text-muted">{t('review.dialogExploited', { count: exploited.length })}</p> : null}
        {exploited.length && !acknowledged ? (
          <label className="flex items-start gap-2 text-sm">
            <Checkbox className="mt-0.5" checked={checked} onCheckedChange={(v) => setChecked(v === true)} />
            {t('review.acknowledge', { count: exploited.length })}
          </label>
        ) : null}
        <DialogFooter error={confirm} result={result}>
          {result ? <Button variant="primary" autoFocus onClick={finish}>{t('common:done')}</Button> : (
            <>
              <Button onClick={onClose}>{t('common:cancel')}</Button>
              {/* empty-guard: the dialog opens only for at least one answer; an exploited one alone waits for the tick */}
              <Button variant="primary" disabled={!sending.length || !may} title={need} busy={confirm.isPending} busyLabel={t('common:busy.saving')} onClick={send}>{t('review.submit', { count: sending.length || rows.length })}</Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** Rows a confirmation lists before "and N more" shows the rest. */
const LISTED = 6

/** What a confirmation accepts, named: each CVE with its software (and its device when there are several), exploited ones marked. */
function AcceptList({ rows }: { rows: PossibleRow[] }) {
  const { t } = useTranslation('findings')
  const devices = new Set(rows.map((r) => r.device.id)).size
  const [all, setAll] = useState(false)
  const listed = all ? rows : rows.slice(0, LISTED)
  return (
    <div className="grid gap-1.5">
      <p className="text-meta font-medium text-muted">{t('review.dialogList')}</p>
      <ul aria-label={t('review.dialogList')} className="max-h-72 divide-y divide-rule overflow-y-auto rounded-md border border-rule text-sm">
        {listed.map((r) => (
          <li key={r.id} className="flex flex-wrap items-baseline gap-x-2 px-3 py-1.5">
            <span className="font-mono text-meta text-ink">{r.cve}</span>
            <span className="min-w-0 truncate text-meta text-muted">
              {[r.software ? [r.software.name, r.software.version].filter(Boolean).join(' ') : '', devices > 1 ? r.device.name : ''].filter(Boolean).join(' · ')}
            </span>
            {r.exploited ? <Tag tone="danger">{t('common:findingStatus.exploited')}</Tag> : null}
            {/* what the answer rests on, and why Vedette did not take it by itself */}
            {r.check?.quote ? <span className="w-full text-meta italic [overflow-wrap:anywhere]">“{r.check.quote}”</span> : null}
            {r.check?.reason ? <span className="w-full text-meta text-muted">{r.check.reason}</span> : null}
          </li>
        ))}
      </ul>
      {rows.length > LISTED && !all ? <button type="button" className="justify-self-start text-meta link" aria-expanded={false} onClick={() => setAll(true)}>{t('review.dialogMore', { count: rows.length - LISTED })}</button> : null}
    </div>
  )
}

/** What the drawer of an AI answer says beside the quote: its confidence, inferred or "line released after the CVE", the community's
 *  share, and for a line released after every fix the box's reason with the dated sentences and their pages; the finding it would
 *  close. */
export function ReviewFacts({ r }: { r: PossibleRow }) {
  const { t } = useTranslation('findings')
  const check = r.check!
  const later = researchOf(check)?.detail.released_after_fix
  const conf = confidenceOf(check)
  return (
    <div className="grid gap-2 text-sm" data-testid="review-facts">
      <div className="flex flex-wrap items-center gap-1.5">
        {conf ? <Chip tone={conf === 'high' ? 'ok' : 'off'}>{t(`review.confidence_${conf}`)}</Chip> : null}
        {later ? <Chip tone="off" title={t('review.laterTitle')}>{t('review.later')}</Chip>
          : isInferred(check) ? <Chip tone="off" title={t('review.inferredTitle')}>{t('review.inferred')}</Chip> : null}
        {isCommunity(check) ? <Chip tone="off" title={t('review.communityTitle')}>{t('review.community')}</Chip> : null}
        <QuoteTag row={r} />
        <CommunityMeta check={check} />
      </div>
      {later ? <p data-testid="review-later">{check.reason}</p> : null}
      {later ? <p className="[overflow-wrap:anywhere]">“{later.quote}”</p> : null}
      {later?.url ? <a href={later.url} target="_blank" rel="noopener noreferrer" className="inline-flex w-fit items-center gap-1 link">{t('review.releaseSource')}<ExternalLink aria-hidden className="size-3" /></a> : null}
      {later?.fix_quote ? <p className="[overflow-wrap:anywhere]">“{later.fix_quote}”</p> : null}
      {later?.fix_url ? <a href={later.fix_url} target="_blank" rel="noopener noreferrer" className="inline-flex w-fit items-center gap-1 link">{t('review.fixSource')}<ExternalLink aria-hidden className="size-3" /></a> : null}
      {r.finding ? <Link to={`/findings/${encodeURIComponent(r.finding)}`} className="w-fit link">{t('review.wouldClose')}</Link> : null}
    </div>
  )
}
