/** 1 = Monday … 7 = Sunday. */
export const DAY_ORDER = [1, 2, 3, 4, 5, 6, 7]

/** The Scans page: every engine, the scan policy, the runs. Its tabs are `?tab=overview|policy|runs|engines`. */
export const SCANS = '/scans'

/** Where one run opens: its own page, whatever engine runs it. Its breadcrumb and menu follow what the run is about (an exposure target,
 *  a device); a link from the Scans page says so (`from`), and the page then leads back there. */
export const runHref = (id: string, from?: 'scans') => `/runs/${encodeURIComponent(id)}${from ? `?from=${from}` : ''}`

/** `from` of a run link that leads back to Scans (`settings`: a link made while the page was Scans). */
export const fromScans = (from: string | null) => from === 'scans' || from === 'settings'

/** Where a run's page belongs, for its breadcrumb and the menu: the exposure target or the device it is about, or Scans for a run
 *  opened from there (`from`), and for a run about no one subject (a LAN sweep). It reads only the run, so a link pasted elsewhere
 *  leads back to the same place. */
export type RunPlace = { kind: 'target' | 'device'; id: string; label: string } | { kind: 'scans' }
export function runPlace(subject: { kind: string; id: string; label: string } | null, from: string | null): RunPlace {
  if (fromScans(from) || !subject) return { kind: 'scans' }
  if (subject.kind === 'target' || subject.kind === 'device') return { kind: subject.kind, id: subject.id, label: subject.label }
  return { kind: 'scans' }
}

/** The Runs tab of Scans, filtered (`runs.status`, `runs.device`: the list's keys in the URL). */
export function runsHref(filter: { status?: string; device?: string } = {}): string {
  const p = new URLSearchParams({ tab: 'runs' })
  if (filter.status) p.set('runs.status', filter.status)
  if (filter.device) p.set('runs.device', filter.device)
  return `${SCANS}?${p}`
}

/** The link leads to the page being shown (same path and query): it is said as text there, not offered as a link. */
export function isHere(to: string, here: { pathname: string; search: string }): boolean {
  const u = new URL(to, `http://here${here.pathname}${here.search}`)
  const canon = (s: string) => [...new URLSearchParams(s)].map(([k, v]) => `${k}=${v}`).sort().join('&')
  return u.pathname === here.pathname && canon(u.search) === canon(here.search)
}

/** The engine whose card on the Engines tab belongs to a run's lane (a lane is what runs one at a time; a few lanes are one engine's own);
 *  null for a lane that several engines share (an exposure scan), where no one card is the place to look. */
const LANE_ENGINE: Record<string, string> = { nmap: 'nmap-discovery', nuclei: 'nuclei', snmp: 'snmp', openvas: 'openvas', zap: 'zap' }
export const laneEngine = (lane: string | null | undefined): string | null => (lane ? LANE_ENGINE[lane] ?? null : null)

/** The card of one engine on the Engines tab. */
export const engineHref = (engine: string) => `${SCANS}?tab=engines#${encodeURIComponent(engine)}`
