// The CVE page: everything the box knows about one CVE, from its brief (GET /feeds/cve/{id}), for any CVE the catalogue holds.
// The header says what it is (the id, its severity, the exploited marker and the brief in one plain sentence); then the brief's
// sections (CveBriefSections, shared with a finding): what to do with the fixed releases first, the exploit evidence, the
// description and the references; your devices (Yes / Maybe / No) and the facts on the side.
import { Link, useParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { CircleCheck, Monitor } from 'lucide-react'
import { PageHeader, Section } from '@/components/common/PageHeader'
import { Card } from '@/components/common/Card'
import { ActionItem, ActionList } from '@/components/common/ActionList'
import { EmptyState, ModuleOff, QueryState } from '@/components/common/States'
import { Tag } from '@/components/common/Tag'
import { TextLink } from '@/components/common/TextLink'
import { SeverityChip, UrgencyMarker } from '@/components/common/status'
import { Slot } from '@/components/common/Slot'
import { fmtDate } from '@/lib/format'
import { CVE_ID, useCve, useTierCve } from './api'
import { ApiError } from '@/lib/api'
import { TierCvePage, TierDevices } from './TierCvePage'
import { YouHaveCell } from './YouHaveCell'
import { useModuleEnabled } from '@/lib/modules'
import { useSteady } from '@/lib/useAtMost'
import { useCveFindings } from '@/features/findings/api'
import { useFixTitle } from '@/features/findings/parts'
import { briefSentence, briefStatus } from './brief'
import { BriefFacts } from './BriefParts'
import { CveBriefSections } from './CveBriefSections'
import type { CveDetail } from './types'

const yearAgo = () => new Date(Date.now() - 365 * 86_400_000).toISOString().slice(0, 10)

export default function CvePage() {
  const { t } = useTranslation('feeds')
  const { id: raw = '' } = useParams()
  const id = raw.trim().toUpperCase() // the API only knows CVE ids in capitals; the mock used to forgive a lower-case address
  const cve = useCve(id)
  // S-TIER-1: a CVE the catalogue does not hold may still have EPSS data: the tier page answers instead of a dead end
  const missing = cve.error instanceof ApiError && cve.error.code === 'not_in_data'
  const tier = useTierCve(id, missing)
  // docs/UI.md §3: a CVE page's parent is Lookup (where any CVE is looked up), shown in every state of the page. Breadcrumbs show where
  // the page sits, not the path taken (Primer, Atlassian page header): Home and Findings link here too, the browser's Back returns there.
  // Every state has the page's one h1: a loading, an error or a not-an-id page names the CVE asked for; the brief and the tier page name it themselves.
  const head = <PageHeader title={raw.trim().slice(0, 40) || t('common:shell.lookup')} breadcrumbs={[{ label: t('common:shell.lookup'), to: '/lookup' }]} />
  if (missing && !(tier.error instanceof ApiError && tier.error.code === 'not_in_data')) {
    return (
      <>
        {tier.data ? null : head}
        <QueryState query={tier}>{(v) => <TierCvePage v={v} />}</QueryState>
      </>
    )
  }
  return (
    <>
      {CVE_ID.test(id) && cve.data ? null : head}
      {!CVE_ID.test(id) ? <EmptyState title={t('cve.notAnId', { id: raw.trim().slice(0, 80) })}>{t('cve.notAnIdBody')}<p className="mt-2"><Link to={`/lookup?q=${encodeURIComponent(raw.trim().slice(0, 200))}`} className="link">{t('cve.tryLookup')}</Link></p></EmptyState> : null}
      {CVE_ID.test(id) ? <QueryState query={cve}>{(b) => <Brief b={b} />}</QueryState> : null}
      {CVE_ID.test(id) && cve.error ? <p className="mt-4 text-sm"><Link to={`/lookup?q=${encodeURIComponent(id)}`} className="link">{t('cve.tryLookup')}</Link></p> : null}
    </>
  )
}

function Brief({ b }: { b: CveDetail }) {
  const { t } = useTranslation('feeds')
  const k = b.lists[0]
  const status = briefStatus(b)
  const ransomware = b.lists.some((l) => l.ransomware)
  // an old CVE: a device that matches by name only is listed but is no finding; said beside the list, only when it lists devices
  const old = !!k && !!b.matched?.length && !!b.published && b.published < yearAgo()
  // the reader's devices that have this CVE open, each with its own fix: What to do leads with them
  const findings = useModuleEnabled('findings')
  const findingsOn = findings !== false // not known yet counts as on: the places below are held for it
  const { query, hits } = useCveFindings(b.cve, findings === true)
  // until they are read, the devices the box answers Yes for say how many to expect: that much of the step's place is held
  // (for a moment only: read later than that, they go under the general step already drawn)
  const { held, late } = useSteady(findingsOn && query.isPending)
  const waiting = held ? (b.matched ?? []).filter((m) => m.how === 'yes').length : 0
  const title = useFixTitle()
  const yours = [...new Map(hits.map((h) => [`${h.device.id}\n${h.block.fix.key}`, { id: h.finding.id, device: h.device.name, fix: title(h.block.fix, h.block.software) }])).values()]
  return (
    <>
      <PageHeader title={b.cve} breadcrumbs={[{ label: t('common:shell.lookup'), to: '/lookup' }]} stories={['S-FEED-1', 'S-FEED-3']}
        titleAction={<SeverityChip className="ml-2.5 self-center" detail severity={b.cvss ? { band: b.cvss.severity, score: b.cvss.score, version: b.cvss.version, vector: b.cvss.vector } : null} />}
        lead={status || ransomware ? <>
          {status ? <UrgencyMarker status={status} /> : null}
          {ransomware ? <Tag tone="danger">{t('cve.ransomware')}</Tag> : null}
        </> : undefined}
        summary={<p className="max-w-[72ch] text-base leading-relaxed text-ink" data-testid="cve-sentence">{briefSentence(t, b)}</p>} />
      {/* Your devices answers "do I have it?" first on a narrow screen; on a wide one it heads the side column, the facts under it */}
      <div className="grid gap-x-10 xl:grid-cols-[minmax(0,1fr)_360px] xl:grid-rows-[auto_1fr]">
        <aside aria-label={t('cve.matched')} className="min-w-0 xl:col-start-2 xl:row-start-1">
          <Section id="devices" title={t('cve.matched')} stories={['S-FEED-1', 'S-TIER-4']}
            info={old ? <><p>{t('cve.oldNote', { date: fmtDate(b.published) })}</p><p>{t('cve.oldNoteInfo')}</p></> : undefined}>
            {k ? <Devices b={b} findingsOn={findingsOn} openFindings={hits.length} /> : <TierDevices cve={b.cve} />}
          </Section>
        </aside>
        <div className="min-w-0 xl:col-start-1 xl:row-span-2 xl:row-start-1">
          <CveBriefSections b={b} yours={yours} waiting={waiting} late={late} />
          <Slot name="cve.panels" props={{ cve: b.cve }} />
        </div>
        <aside aria-label={t('cve.facts')} className="min-w-0 xl:col-start-2 xl:row-start-2">
          <Section id="facts" title={t('cve.facts')}>
            <Card><BriefFacts b={b} severity={false} /></Card>
          </Section>
        </aside>
      </div>
    </>
  )
}

/** The devices whose product matches the exploited-list entry, each with Vedette's answer (Yes / Maybe), and the way to their open
 *  findings; when none matches, the plain No and how to add one. */
function Devices({ b, findingsOn, openFindings }: { b: CveDetail; findingsOn: boolean; openFindings: number }) {
  const { t } = useTranslation('feeds')
  if (b.matched === null) return <ModuleOff module="inventory" />
  return (
    <div className="grid gap-3">
      {b.matched.length === 0 && b.not_affected ? (
        <p className="text-sm text-muted">{t('cve.notAffected', { count: b.not_affected })}</p>
      ) : b.matched.length === 0 ? (
        <div className="grid gap-0.5 rounded-lg border border-rule bg-surface px-3.5 py-3 text-sm">
          <p className="flex items-center gap-2 font-medium text-ink"><CircleCheck aria-hidden className="size-4 text-ok" />{t('cve.matchedNone')}</p>
          <p className="pl-6 text-meta text-muted">{t('cve.matchedNoneBody')} <TextLink to="/devices">{t('cve.toDevices')}</TextLink></p>
        </div>
      ) : (
        <ActionList label={t('cve.matched')}>
          {b.matched.map((m) => (
            <ActionItem key={m.id} icon={Monitor} to={`/devices/${encodeURIComponent(m.id)}`} note={<YouHaveCell value={m.how} tip={false} />}
              sub={<><code className="font-mono text-caption">{m.ip}</code>{m.how === 'maybe' ? <span className="block">{t('youHave.maybeHint')}</span> : null}</>}>
              <span className="font-medium">{m.hostname ?? m.display}</span>
            </ActionItem>
          ))}
        </ActionList>
      )}
      {b.matched.length && b.not_affected ? <p className="text-meta text-muted">{t('cve.notAffected', { count: b.not_affected })}</p> : null}
      {/* "See findings" only when this CVE has open findings (a matched device may not be a finding, or all are closed); its line is kept
          under a list of devices, so the link arrives without moving what follows */}
      {openFindings > 0 || (findingsOn && b.matched.length) ? (
        <div className="min-h-5 text-sm">{openFindings > 0 ? <TextLink to={`/findings?cve=${b.cve}`} className="w-fit">{t('cve.toFindings', { count: openFindings })}</TextLink> : null}</div>
      ) : null}
    </div>
  )
}
