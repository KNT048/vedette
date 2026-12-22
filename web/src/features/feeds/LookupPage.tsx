import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react'
import { Navigate, useNavigate, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Search, SearchX, ShieldAlert, ShieldCheck } from 'lucide-react'
import { PageHeader, Section, KeyValue } from '@/components/common/PageHeader'
import { Card } from '@/components/common/Card'
import { EmptyState, ErrorState, Loading } from '@/components/common/States'
import { Chip } from '@/components/common/StatusChip'
import { Tag } from '@/components/common/Tag'
import { TextAction } from '@/components/common/TextLink'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { ListRow, RowList } from '@/components/common/ListParts'
import { CveRow, ListFoot, ListHead, ListTable } from '@/components/common/ListTable'
import { useModuleEnabled } from '@/lib/modules'
import { OPEN_FINDING_STATUSES, type OpenFindingStatus } from '@/lib/statusCodes'
import { useDeviceCards } from '@/features/findings/api'
import type { CveRow as CveRowT, DeviceCards } from '@/features/findings/types'
import { fmtDate, fmtNumber, fmtPercent } from '@/lib/format'
import { DEVICE_TYPES, kindLabel } from '@/lib/deviceTypes'
import { useDevicesWhere, useSoftwareMatches } from '@/features/inventory/api'
import { useAtMost } from '@/lib/useAtMost'
import { kindIcon } from '@/features/inventory/kinds'
import { observedName } from '@/features/inventory/nameOf'
import { RiskMarker } from '@/features/inventory/RiskMarker'
import type { DeviceRow } from '@/features/inventory/types'
import { useSearch } from './api'

const CVE = /^CVE-\d{4}-\d{4,}$/i
const SHOWN = 20

/**
 * The search results of the box (S-FEED-3), where the top bar's search (⌘K) lands: a CVE id opens its page; anything else lists what
 * the box knows under that word: the devices it names (by name, address, MAC, maker or model) or that run it (their software), then
 * the exploited vulnerabilities of that product, or the threat lists' verdict on an IP address or domain. Nothing is sent out.
 */
export default function LookupPage() {
  // The device rows speak the inventory words (risk marker): load that namespace with the page, not when the first device row
  // mounts, which would suspend the results once more and ask every search again.
  const { t } = useTranslation(['feeds', 'inventory'])
  const [params, setParams] = useSearchParams()
  const q = (params.get('q') ?? '').trim()
  const [draft, setDraft] = useState(q)
  useEffect(() => setDraft(q), [q])
  function submit(e: FormEvent) {
    e.preventDefault()
    setParams(draft.trim() ? { q: draft.trim() } : {})
  }
  // A CVE id is a page of its own, as from the top bar: the address of a lookup that names one goes there.
  if (CVE.test(q)) return <Navigate replace to={`/cve/${q.toUpperCase()}`} />
  return (
    <>
      <PageHeader title={t('common:shell.lookup')} summary={t('lookup.meta')} info={t('lookup.metaInfo')} stories={['S-FEED-3']} />
      <form role="search" aria-label={t('lookup.formLabel')} onSubmit={submit} className="mb-8 flex max-w-3xl flex-wrap gap-2">
        <div className="relative min-w-0 flex-1 basis-64">
          <Search aria-hidden className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-faint" />
          <Input autoFocus value={draft} maxLength={200} className="pl-9" onChange={(e) => setDraft(e.target.value)} placeholder={t('search.placeholder')} aria-label={t('search.placeholder')} />
        </div>
        <Button type="submit" variant="primary">{t('search.submit')}</Button>
      </form>
      {/* what was typed can be 200 characters without a space: break it, never widen the page */}
      <div className="grid max-w-5xl [overflow-wrap:anywhere]">
        {!q ? <EmptyState icon={Search} title={t('lookup.emptyTitle')}>{t('lookup.emptyBody')}</EmptyState> : <Results key={q} q={q} />}
      </div>
    </>
  )
}

function Results({ q }: { q: string }) {
  const { t } = useTranslation('feeds')
  const res = useSearch(q)
  const devices = useDeviceMatches(q)
  const r = res.data
  const vulns = r?.kind === 'text' ? r.vulns : []
  // the open findings that hold these words: which of the listed CVEs are on which of your devices (one request, the first page)
  const findingsOn = useModuleEnabled('findings') === true
  const cards = useDeviceCards({ q }, { offset: 0, limit: 100 }, findingsOn && vulns.length > 0)
  const placing = useAtMost(cards.isLoading)
  // The devices come first on the page, so what the lists answer waits a moment for them: drawn before, it would be pushed down by
  // every device found. Devices later than that go under the lists' answer, which then stays where it is.
  const early = devices.pending && !res.isPending
  const holding = useAtMost(early)
  const [late, setLate] = useState(false)
  if (early && !holding && !late) setLate(true)
  if (r?.kind === 'cve') return <Navigate replace to={`/cve/${r.cve}`} />
  if (devices.pending && !late) return <Loading key="all" label={t('lookup.searching')} rows={3} />
  const nothing = !devices.pending && !res.isPending && !res.error && r?.kind === 'text' && !r.vulns.length && !devices.rows.length
  if (nothing) return <EmptyState icon={SearchX} title={t('lookup.nothing', { q })}>{t('lookup.nothingBody')}</EmptyState>
  const found = devices.pending ? <Loading key="devices" rows={3} /> : devices.rows.length ? <Devices rows={devices.rows} q={q} /> : null
  return (
    <>
      {late ? null : found}
      {res.isPending || placing ? <Loading label={t('lookup.searching')} rows={3} />
        : res.error ? <ErrorState error={res.error} onRetry={() => void res.refetch()} />
        : r?.kind === 'ioc' ? (
          <Section title={t('lookup.threatLists')} id="lookup-ioc">
            {r.hit ? (
              <Card className="grid gap-4">
                <div className="flex flex-wrap items-center gap-3">
                  <ShieldAlert aria-hidden className="size-4.5 text-danger" />
                  <span className="font-mono font-medium text-ink">{r.hit.value}</span>
                  <Chip tone={r.hit.verdict === 'block' ? 'danger' : 'warn'}>{t(`lookup.verdict.${r.hit.verdict}`)}</Chip>
                </div>
                <KeyValue items={[
                  { label: t('lookup.category'), value: r.hit.category },
                  { label: t('lookup.sources'), value: r.hit.sources.join(', ') },
                  { label: t('lookup.score'), value: fmtPercent(r.hit.score, 0) },
                  { label: t('lookup.seen'), value: t('lookup.seenRange', { first: fmtDate(r.hit.first_seen), last: fmtDate(r.hit.last_seen) }) },
                ]} />
                <p className="text-meta text-muted">{t('lookup.iocNote')}</p>
              </Card>
            ) : <EmptyState icon={ShieldCheck} title={t('lookup.iocClean', { value: r.value })}>{t('lookup.iocCleanBody')}</EmptyState>}
          </Section>
        ) : r?.kind === 'text' ? <Vulns q={q} vulns={vulns} cards={cards.data?.items} /> : null}
      {late ? found : null}
    </>
  )
}

type Vuln = Extract<NonNullable<ReturnType<typeof useSearch>['data']>, { kind: 'text' }>['vulns'][number]

/** The exploited CVEs of that name, as Findings draws a CVE: the shared row, the ones on your devices first and saying where. The order
 *  is settled when the list is first drawn: when the word on your devices comes later than that, it is written on the rows where they
 *  are, and one of yours beyond the rows shown is added under them, so no row moves. */
function Vulns({ q, vulns: all, cards }: { q: string; vulns: Vuln[]; cards: DeviceCards['items'] | undefined }) {
  const { t } = useTranslation('feeds')
  const navigate = useNavigate()
  const [yoursFirst] = useState(cards !== undefined)
  const on = useMemo(() => {
    const m = new Map<string, { devices: string[]; severity: CveRowT['severity']; status: CveRowT['status'] }>()
    for (const c of cards ?? []) for (const b of c.blocks) for (const f of b.findings) {
      const had = m.get(f.cve)
      if (had) { if (!had.devices.includes(c.device.name)) had.devices.push(c.device.name) } else m.set(f.cve, { devices: [c.device.name], severity: f.severity, status: f.status })
    }
    return m
  }, [cards])
  const sorted = yoursFirst ? [...all].sort((a, b) => Number(on.has(b.cve)) - Number(on.has(a.cve))) : all
  const vulns = sorted.filter((v, i) => i < SHOWN || (!yoursFirst && on.has(v.cve)))
  const total = all.length
  const yours = all.filter((v) => on.has(v.cve)).length
  return (
    <Section title={<Counted n={total}>{t('lookup.vulnsTitle')}</Counted>} id="lookup-vulns"
      description={yours ? t('lookup.vulnsOnYours', { count: yours }) : t('lookup.vulnsDescription')}>
      {total ? (
        <ListTable flat label={t('lookup.results', { q })}>
          <ListHead first={t('lookup.colCve')} severity=" " devices={t('lookup.colDevices')} count=" " />
          {vulns.map((v) => {
            const mine = on.get(v.cve)
            return (
              <CveRow key={v.cve} cve={v.cve} status={mine && (OPEN_FINDING_STATUSES as readonly string[]).includes(mine.status) ? mine.status as OpenFindingStatus : 'exploited'}
                severity={mine?.severity} note={[v.display, t('lookup.addedOn', { date: fmtDate(v.date_added) })].join(' · ')}
                device={mine ? t('lookup.onDevices', { list: mine.devices.join(', ') }) : undefined} deviceTitle={mine?.devices.join(', ')}
                onOpen={() => void navigate(`/cve/${v.cve}`)}>
                {v.ransomware ? <Tag tone="danger">{t('lookup.ransomware')}</Tag> : null}
              </CveRow>
            )
          })}
          {total > vulns.length ? <ListFoot>{t('lookup.moreVulns', { count: total - vulns.length })}</ListFoot> : null}
        </ListTable>
      ) : <p className="text-sm text-muted">{t('lookup.textNone', { q })} {t('lookup.textNoneBody')}</p>}
    </Section>
  )
}

function Counted({ n, children }: { n: number; children: ReactNode }) {
  return <span className="inline-flex items-baseline gap-2">{children}<span className="text-sm font-normal text-faint tabular-nums">{fmtNumber(n)}</span></span>
}

type Match = { row: DeviceRow; runs: string[] }

/** The devices the words name (name, address, MAC, maker, model, a type whose name holds them) and the devices that run software of
 *  that name, once each. The box matches (GET /inventory/devices?q=, ?type=, ?software=): the page never loads every device. */
function useDeviceMatches(q: string): { rows: Match[]; pending: boolean } {
  const needle = q.toLowerCase()
  const fits = q.length <= 80 // the box searches at most 80 characters; a longer text names no device
  const text = useDevicesWhere(fits ? new URLSearchParams({ q }).toString() : '')
  const kinds = fits && needle.length >= 2 ? DEVICE_TYPES.filter((k) => k.label.toLowerCase().includes(needle)).map((k) => k.id) : []
  const byKind = useDevicesWhere(kinds.length ? new URLSearchParams({ type: kinds.join(',') }).toString() : '')
  const soft = useSoftwareMatches(fits && q.length >= 2 ? [q] : [])
  return useMemo(() => {
    const out = new Map<string, Match>()
    for (const d of [...(text.data?.items ?? []), ...(byKind.data?.items ?? [])]) if (!out.has(d.id)) out.set(d.id, { row: d, runs: [] })
    for (const d of soft.data?.items ?? []) {
      const runs = (d.matched_software ?? []).filter((s) => !s.not_installed).map((s) => [s.display, s.version].filter(Boolean).join(' '))
      out.set(d.id, { row: out.get(d.id)?.row ?? d, runs })
    }
    // a disabled read is "pending" with nothing to wait for: only a read that runs counts (isLoading)
    return { rows: [...out.values()], pending: text.isLoading || byKind.isLoading || soft.isLoading }
  }, [text.data, text.isLoading, byKind.data, byKind.isLoading, soft.data, soft.isLoading])
}

function Devices({ rows, q }: { rows: Match[]; q: string }) {
  const { t } = useTranslation('feeds')
  const [all, setAll] = useState(false)
  const shown = all ? rows : rows.slice(0, SHOWN)
  return (
    <Section title={<Counted n={rows.length}>{t('lookup.devicesTitle')}</Counted>} id="lookup-devices" description={t('lookup.devicesDescription')}>
      <Card flush>
        <RowList flush label={t('lookup.devicesLabel', { q })}>
          {shown.map(({ row: d, runs }) => {
            const I = kindIcon(d.kind)
            const kind = kindLabel(d.kind)
            return (
              <ListRow key={d.id} to={`/devices/${encodeURIComponent(d.id)}`}
                title={<span className="inline-flex items-center gap-2"><I aria-hidden className="size-4 shrink-0 text-faint" strokeWidth={1.9} />{observedName(d, kind)}</span>}
                sub={[kind, d.ip !== '—' ? d.ip : null].filter(Boolean).join(' · ')}
                badges={<>
                  <RiskMarker id={d.id} risk={d.risk} />
                  {!d.approved ? <Tag>{t('lookup.notAdded')}</Tag> : null}
                </>}
                meta={[runs.length ? t('lookup.runs', { list: runs.join(', ') }) : null]} />
            )
          })}
        </RowList>
        {rows.length > SHOWN ? (
          <div className="border-t border-rule px-4 py-3">
            <TextAction className="text-meta" onClick={() => setAll(!all)}>{all ? t('lookup.fewer') : t('lookup.allDevices', { count: rows.length })}</TextAction>
          </div>
        ) : null}
      </Card>
    </Section>
  )
}
