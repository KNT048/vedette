import type { ReactNode } from 'react'
// The parts of a CVE brief that the CVE page and a finding's summary card both show: the facts, the affected and fixed versions,
// the sources. Each reads the brief only (GET /feeds/cve/{id}); the finding page adds the device's own line.
import { useTranslation } from 'react-i18next'
import { KeyValue } from '@/components/common/PageHeader'
import { SeverityBadge } from '@/components/common/status'
import { TextLink } from '@/components/common/TextLink'
import { fmtDate, fmtPercent } from '@/lib/format'
import { cn } from '@/lib/utils'
import { affectedGroups, briefSources, fixRows, refLabel } from './brief'
import type { CveBrief } from './types'

const link = 'link'

/** Severity with who scored it, weakness, exploit likelihood, dates, NVD's status, CISA's assessment and the two records.
 *  `severity={false}`: the page shows the severity chip already (the CVE page's header); the facts keep who scored it and the reading. */
export function BriefFacts({ b, product = false, severity = true }: { b: CveBrief; product?: boolean; severity?: boolean }) {
  const { t } = useTranslation('feeds')
  const s = b.cvss
  const ssvc = b.ssvc.exploitation || b.ssvc.automatable || b.ssvc.technical_impact
  const items = [
    ...(product ? [{ label: t('brief.facts.product'), value: b.display ?? b.products[0] ?? '–' }] : []),
    ...(!severity && !s ? [] : [{ label: t(severity ? 'brief.facts.severity' : 'brief.facts.scored'), value: (
      <span className="grid gap-1">
        {severity ? <SeverityBadge severity={s ? { band: s.severity, score: s.score, version: s.version, vector: s.vector } : null} detail /> : null}
        {s ? <span className={severity ? 'text-caption text-muted' : 'text-ink'}>{t('brief.scoredBy', { version: s.version, source: t(`brief.scorer.${s.source}`) })}</span> : null}
        {s?.reading ? <span className="text-meta text-muted">{s.reading.summary}</span> : null}
      </span>
    ) }]),
    ...(b.cwe.length ? [{ label: t('brief.facts.weakness'), value: (
      <span className="grid gap-0.5">
        {b.cwe.map((c) => <a key={c.id} className={cn('w-fit', link)} href={`https://cwe.mitre.org/data/definitions/${c.id.slice(4)}.html`} target="_blank" rel="noopener noreferrer">{c.name ? `${c.id}: ${c.name}` : c.id}</a>)}
      </span>
    ) }] : []),
    ...(b.epss ? [{ label: t('brief.facts.epss'), value: t('brief.epssValue', { score: fmtPercent(b.epss.score), percentile: fmtPercent(Math.floor(b.epss.percentile * 100) / 100, 0) }) }] : []), // a percentile is floored: 0.999 is "higher than 99%", never 100%
    ...(b.published ? [{ label: t('brief.facts.published'), value: fmtDate(b.published) }] : []),
    ...(b.modified ? [{ label: t('brief.facts.modified'), value: fmtDate(b.modified) }] : []),
    ...(b.nvd_status ? [{ label: t('brief.facts.nvd'), value: b.nvd_status }] : []),
    ...(ssvc ? [{ label: t('brief.facts.ssvc'), value: t('brief.ssvcValue', {
      exploitation: b.ssvc.exploitation ?? t('brief.notKnown'), automatable: b.ssvc.automatable ?? t('brief.notKnown'), impact: b.ssvc.technical_impact ?? t('brief.notKnown'),
    }) }] : []),
    { label: t('brief.facts.ids'), value: (
      <span className="flex flex-wrap gap-x-3">
        <a className={link} href={b.nvd_url} target="_blank" rel="noopener noreferrer">{t('brief.nvdLink')}</a>
        <a className={link} href={b.record_url} target="_blank" rel="noopener noreferrer">{t('brief.recordLink')}</a>
      </span>
    ) },
  ]
  return <KeyValue items={items} />
}

/** The row a device's own fix belongs to: its product ("vendor|product", as the brief's rows) and release train. */
export type FixMark = { key: string; train: string }

/**
 * The releases that fix the CVE, one row per product and release train (or fixed release). The product column shows only when the
 * rows name more than one product: the page already names the CVE's product. `mark`: the row of the device's own fix, matched by
 * product and train (never by the release text); no mark when the finding does not say which row it is.
 */
export function FixTable({ b, mark }: { b: CveBrief; mark?: FixMark | null }) {
  const { t } = useTranslation('feeds')
  const rows = fixRows(b)
  if (!rows.length) return null
  const products = new Set(rows.map((r) => r.key)).size > 1
  const trains = rows.some((r) => r.train)
  const th = 'h-8.5 px-3.5 font-medium'
  return (
    <div className="max-w-full overflow-x-auto rounded-lg border border-rule bg-surface">
      <table className="w-full text-left text-sm">
        <thead className="bg-subtle text-caption text-faint">
          <tr>
            {products ? <th scope="col" className={th}>{t('brief.affected.product')}</th> : null}
            {trains ? <th scope="col" className={th}>{t('brief.affected.train')}</th> : null}
            <th scope="col" className={th}>{t('brief.affected.versions')}</th>
            <th scope="col" className={th}>{t('brief.affected.fixed')}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-rule border-t border-rule">
          {rows.map((r) => {
            const mine = !!mark && mark.key === r.key && !!r.train && mark.train === r.train
            return (
              <tr key={`${r.key}-${r.train}-${r.fixed}`} className={mine ? 'bg-accent-soft' : undefined} data-device={mine || undefined}>
                {products ? <td className="px-3.5 py-2">{r.product}</td> : null}
                {trains ? <td className="px-3.5 py-2 tabular-nums">{r.train || '–'}</td> : null}
                <td className="px-3.5 py-2 text-muted">{r.versions || '–'}</td>
                <td className="px-3.5 py-2 font-medium text-ink">{r.fixed}{mine ? <span className="ml-2 text-caption font-medium text-accent">{t('brief.affected.yourDevice')}</span> : null}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

/** Every affected-versions row, by who stated it and the product. `fixes`: the table of fixed releases, folded in first (when the
 *  page leads with the reader's own fix instead). */
export function AffectedAll({ b, fixes }: { b: CveBrief; fixes?: ReactNode }) {
  const { t } = useTranslation('feeds')
  const groups = affectedGroups(b)
  if (!groups.length && !fixes) return null
  return (
    <details className="text-sm">
      <summary className="link-action w-fit cursor-pointer">{t('brief.affected.all', { count: b.ranges.length })}</summary>
      {fixes ? <div className="mt-2.5">{fixes}</div> : null}
      <dl className="mt-2 grid gap-2">
        {groups.map((g) => (
          <div key={`${g.origin}-${g.product}`} className="grid gap-0.5">
            <dt className="font-medium">{g.product} <span className="font-normal text-caption text-muted">{t(`brief.affected.origin.${g.origin}`)}{g.counts ? '' : ` (${t('brief.affected.notUsed')})`}</span></dt>
            <dd className="text-meta [overflow-wrap:anywhere]">{g.versions.join(', ')}</dd>
          </div>
        ))}
      </dl>
    </details>
  )
}

/** The fix as the record states it: the vendor's solution text, then the workaround, or the plain line that none is published. */
export function BriefRemedy({ b }: { b: CveBrief }) {
  const { t } = useTranslation('feeds')
  return (
    <>
      {b.solution ? <li className="pl-1"><span className="font-medium">{t('brief.todo.vendor')}</span> <span lang="en" className="whitespace-pre-line">{b.solution}</span></li> : null}
      <li className="pl-1">{b.workaround ? <><span className="font-medium">{t('brief.todo.workaround')}</span> <span lang="en" className="whitespace-pre-line">{b.workaround}</span></> : t('brief.todo.noWorkaround')}</li>
    </>
  )
}

/** Every reference under its tag (Vendor advisory, Patch, Exploit …), each a short label ("support.broadcom.com › 25390") that opens
 *  the page in a new tab, the full address on hover. */
export function BriefSources({ b }: { b: CveBrief }) {
  const { t } = useTranslation('feeds')
  const groups = briefSources(b)
  if (!groups.length) return null
  return (
    <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-[minmax(120px,max-content)_minmax(0,1fr)]">
      {groups.map((g) => (
        <div key={g.group} className="contents">
          <dt className="text-meta text-faint sm:pt-px">{t(`brief.ref.${g.group}`)}</dt>
          <dd className="grid min-w-0 justify-items-start gap-1">
            {g.links.map((l) => <TextLink key={l.url} href={l.url} title={l.url} className="max-w-full [overflow-wrap:anywhere]">{refLabel(l.url)}</TextLink>)}
          </dd>
        </div>
      ))}
    </dl>
  )
}
