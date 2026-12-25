// The guide of docs/cookbook (a Help page) for each main screen, by the path's first parts; the longest match wins. A guide may name
// the section of the page it opens on (`<slug>#<anchor>`). A test checks that every guide and section named here exists
// (features/help/help.test.tsx).
export const GUIDE_OF: Record<string, string> = {
  '/devices': '02-add-devices-and-agents',
  '/settings/declared-software': '02-add-devices-and-agents',
  '/findings': '03-read-and-fix-a-finding',
  '/plan': '03-read-and-fix-a-finding',
  '/cve': '03-read-and-fix-a-finding',
  '/settings/channels': '04-alerts-email-telegram-zalo',
  '/settings/feeds': '09-vulncheck-key',
  '/settings/log': '10-system-log',
  '/exposure': '05-external-exposure-scan',
  '/honeypot': '06-honeypot-decoys',
  '/reports': '07-periodic-report',
  '/settings/updates': '08-updates-backup-restore#part-a-updates',
  '/settings/data': '08-updates-backup-restore#part-b-backup-and-restore',
}

const BY_LENGTH = Object.keys(GUIDE_OF).sort((a, b) => b.length - a.length)

/** The guide of a screen, `<slug>` or `<slug>#<section>`; undefined for a screen without one. */
export function guideOf(pathname: string): string | undefined {
  const hit = BY_LENGTH.find((p) => pathname === p || pathname.startsWith(`${p}/`))
  return hit ? GUIDE_OF[hit] : undefined
}
