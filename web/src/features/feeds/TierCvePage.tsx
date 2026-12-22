// S-TIER-1: the CVE page of a CVE on no exploited list, from the tier data (EPSS of FIRST, NVD's record of the
// last 12 months). Its devices are the open findings of the CVE (GET /findings/devices searched for it).
import { useTranslation } from 'react-i18next'
import { Monitor } from 'lucide-react'
import { KeyValue, PageHeader, Section } from '@/components/common/PageHeader'
import { Card } from '@/components/common/Card'
import { ActionItem, ActionList } from '@/components/common/ActionList'
import { Loading, ModuleOff, QueryState } from '@/components/common/States'
import { Tag } from '@/components/common/Tag'
import { TextLink } from '@/components/common/TextLink'
import { SeverityChip, UrgencyMarker, VerificationLine } from '@/components/common/status'
import { fmtDate, fmtPercent } from '@/lib/format'
import { useModuleEnabled } from '@/lib/modules'
import type { OpenFindingStatus } from '@/lib/statusCodes'
import { useCveFindings } from '@/features/findings/api'
import { useFixTitle } from '@/features/findings/parts'
import { refLabel } from './brief'
import type { TierCve } from './types'

export function TierCvePage({ v }: { v: TierCve }) {
  const { t } = useTranslation('feeds')
  const links = [`https://nvd.nist.gov/vuln/detail/${v.cve}`, `https://www.cve.org/CVERecord?id=${v.cve}`]
  return (
    <>
      <PageHeader title={v.cve} breadcrumbs={[{ label: t('common:shell.lookup'), to: '/lookup' }]} stories={['S-TIER-1']} info={t(v.tier ? 'tierCve.intro' : 'tierCve.introOld')}
        titleAction={<SeverityChip className="ml-2.5 self-center" severity={v.severity ? { band: v.severity, score: v.score } : null} />}
        lead={<>
          <UrgencyMarker status="update_recommended" />
          {v.tier ? <Tag tone={v.tier === 'likely' ? 'warn' : 'neutral'}>{t(`tierCve.tier.${v.tier}`)}</Tag> : <Tag>{t('tierCve.tier.old')}</Tag>}
        </>}
        summary={<p className="max-w-[72ch] text-base leading-relaxed text-ink">{v.products[0] ? t('tierCve.headline', { product: v.products[0] }) : t('tierCve.headlineNone')}</p>} />
      <div className="grid gap-x-10 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="min-w-0">
          <Section id="devices" title={t('cve.matched')} stories={['S-TIER-1']}><TierDevices cve={v.cve} /></Section>
          <Section id="sources" title={t('brief.sources')}>
            <ul className="grid justify-items-start gap-1 text-sm">
              {links.map((l) => <li key={l}><TextLink href={l} title={l}>{refLabel(l)}</TextLink></li>)}
            </ul>
          </Section>
        </div>
        <aside aria-label={t('cve.facts')} className="min-w-0">
          <Section id="facts" title={t('cve.facts')}>
            <Card>
              <KeyValue items={[
                { label: t('tierCve.products'), value: v.products.length ? v.products.join(', ') : <span className="text-muted">{t('tierCve.productsNone')}</span> },
                { label: t('cve.published'), value: v.published ? fmtDate(v.published) : <span className="text-muted">{t('tierCve.publishedNone')}</span> },
                { label: t('cve.epss'), value: v.epss === null ? <span className="text-muted">{t('tierCve.epssNone')}</span> : <span className="grid gap-0.5"><span className="tabular-nums">{fmtPercent(v.epss)}</span><span className="text-caption text-faint">{t('tierCve.epssHint', { date: fmtDate(v.epss_date) })}</span></span> },
                { label: t('tierCve.status'), value: v.nvd_status ? <span className="grid gap-0.5"><span>{v.nvd_status}</span>{v.last_modified ? <span className="text-caption text-faint">{t('tierCve.changed', { date: fmtDate(v.last_modified) })}</span> : null}</span> : '–' },
                { label: t('tierCve.ranges'), value: v.published ? t(v.ranges ? 'tierCve.rangesYes' : 'tierCve.rangesNo') : '–' },
              ]} />
            </Card>
          </Section>
        </aside>
      </div>
    </>
  )
}

/** The devices that have this CVE as an open finding, each with the fix that closes it and how the finding is known; a row opens
 *  the finding (its page names the device and links to it). */
export function TierDevices({ cve }: { cve: string }) {
  const { t } = useTranslation('feeds')
  const on = useModuleEnabled('findings')
  const { query, hits } = useCveFindings(cve, on === true)
  const title = useFixTitle()
  if (on === false) return <ModuleOff module="findings" />
  // the answer is most often one line or one device: a short skeleton, so what follows hardly moves
  if (query.isPending) return <Loading rows={1} />
  return (
    <QueryState query={query}>
      {() => hits.length === 0 ? <p className="text-sm text-muted">{t('tierCve.noDevice')}</p> : (
        <div className="grid gap-3">
          <ActionList label={t('cve.matched')}>
            {hits.map(({ device, block, finding }) => (
              <ActionItem key={finding.id} icon={Monitor} to={`/findings/${encodeURIComponent(finding.id)}`} note={<UrgencyMarker status={finding.status as OpenFindingStatus} />}
                sub={<span className="grid gap-0.5"><span>{title(block.fix, block.software)}</span><VerificationLine verified={finding.verified} /></span>}>
                <span className="font-medium">{device.name}</span>
              </ActionItem>
            ))}
          </ActionList>
          <TextLink to={`/findings?cve=${encodeURIComponent(cve)}`} className="w-fit text-sm">{t('tierCve.toFindings', { count: hits.length })}</TextLink>
        </div>
      )}
    </QueryState>
  )
}
