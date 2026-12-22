// The systems a person picks a device's OS from (INV-41), so what they set is a name Vedette's matching reads (its vocabulary of
// systems, the distributions' feeds by release) rather than a word typed in passing ("freebsd" on a Junos switch). Each family writes
// the name the way the device itself states it (an agent's report, an SNMP answer), so a device that later states the same OS agrees
// with the person's value. A release list where releases are few and known; the release typed where the vendor's builds are many
// (Junos, IOS, FortiOS).

export type OsFamily = {
  id: string
  /** The family in the list ("Juniper Junos OS"). */
  name: string
  /** Known releases, newest first; absent: the release is typed (example: `example`). */
  releases?: string[]
  /** A release as the vendor writes it, for the typed field's hint. */
  example?: string
  /** The OS name stored for a release: as the device states it. */
  format: (release: string) => string
  /** Reads the family in an OS name. */
  match: RegExp
}

export const OS_FAMILIES: OsFamily[] = [
  { id: 'ubuntu', name: 'Ubuntu', releases: ['26.04 LTS', '25.10', '24.04 LTS', '22.04 LTS', '20.04 LTS'], format: (r) => `Ubuntu ${r}`, match: /\bubuntu\b/i },
  { id: 'debian', name: 'Debian', releases: ['13 (trixie)', '12 (bookworm)', '11 (bullseye)'], format: (r) => `Debian GNU/Linux ${r}`, match: /\b(debian|raspbian)\b/i },
  { id: 'alpine', name: 'Alpine Linux', releases: ['3.23', '3.22', '3.21', '3.20', '3.19', 'edge'], format: (r) => `Alpine Linux ${r}`, match: /\balpine\b/i },
  { id: 'rhel', name: 'Red Hat Enterprise Linux', releases: ['10', '9', '8'], format: (r) => `Red Hat Enterprise Linux ${r}`, match: /\b(red ?hat|rhel)\b/i },
  { id: 'rocky', name: 'Rocky Linux', releases: ['10', '9', '8'], format: (r) => `Rocky Linux ${r}`, match: /\brocky\b/i },
  { id: 'alma', name: 'AlmaLinux', releases: ['10', '9', '8'], format: (r) => `AlmaLinux ${r}`, match: /\balma ?linux\b/i },
  { id: 'suse', name: 'SUSE Linux Enterprise Server', releases: ['16', '15 SP7', '15 SP6'], format: (r) => `SUSE Linux Enterprise Server ${r}`, match: /\b(suse|sles)\b/i },
  { id: 'winserver', name: 'Windows Server', releases: ['2025', '2022', '2019', '2016'], format: (r) => `Microsoft Windows Server ${r}`, match: /\bwindows server\b/i },
  { id: 'windows', name: 'Windows', releases: ['11', '10'], format: (r) => `Microsoft Windows ${r}`, match: /\bwindows\b/i },
  { id: 'macos', name: 'macOS', releases: ['26 Tahoe', '15 Sequoia', '14 Sonoma', '13 Ventura'], format: (r) => `macOS ${r}`, match: /\b(mac ?os|os x)\b/i },
  { id: 'freebsd', name: 'FreeBSD', releases: ['15.0', '14.3', '14.2', '13.5'], format: (r) => `FreeBSD ${r}`, match: /\bfreebsd\b/i },
  { id: 'junos', name: 'Juniper Junos OS', example: '15.1R7.9', format: (r) => `JUNOS ${r}`, match: /\bjunos\b/i },
  { id: 'iosxe', name: 'Cisco IOS XE', example: '17.9.5', format: (r) => `Cisco IOS XE ${r}`, match: /\bios[ -]?xe\b/i },
  { id: 'ios', name: 'Cisco IOS', example: '15.2(7)E9', format: (r) => `Cisco IOS ${r}`, match: /\bcisco ios\b/i },
  { id: 'nxos', name: 'Cisco NX-OS', example: '10.3(5)', format: (r) => `Cisco NX-OS ${r}`, match: /\bnx-?os\b/i },
  { id: 'fortios', name: 'FortiOS', example: '7.4.8', format: (r) => `FortiOS ${r}`, match: /\bfortios\b/i },
  { id: 'panos', name: 'Palo Alto PAN-OS', example: '11.1.6', format: (r) => `PAN-OS ${r}`, match: /\bpan-?os\b/i },
  { id: 'routeros', name: 'MikroTik RouterOS', example: '7.19', format: (r) => `RouterOS ${r}`, match: /\brouter ?os\b/i },
  { id: 'dsm', name: 'Synology DSM', example: '7.2.2', format: (r) => `Synology DSM ${r}`, match: /\b(synology )?dsm\b/i },
  { id: 'esxi', name: 'VMware ESXi', example: '8.0 U3', format: (r) => `VMware ESXi ${r}`, match: /\besxi\b/i },
]

// the systems findings' computerOS names (core/platformid): kept the same, or the page and the box disagree on what to ask
const COMPUTER_OS = /\b(windows|linux|alpine|ubuntu|debian|raspbian|red ?hat|rhel|centos|rocky|almalinux|oracle linux|fedora|amazon linux|(open)?suse|sles|mac ?os|os x|freebsd|openbsd|netbsd)\b/i
/** A computer's system (Windows, a Linux distribution, macOS, FreeBSD): its name alone gives Vedette nothing to compare, what is
 *  installed on the machine does (findings `computerOS`). */
export const namesComputerOs = (os: string) => COMPUTER_OS.test(os)

/** The catalogue's product of a Windows system name ("Microsoft Windows 11" → "Windows 11", "Windows" without a release), undefined
 *  for any other system. */
export function windowsProductName(os: string): string | undefined {
  const m = os.match(/\bwindows( server \d{4}( r2)?| \d+(\.\d)?)?/i)
  if (!m) return undefined
  return 'Windows' + (m[1] ?? '').replace(/ server/i, ' Server').replace(/ r2/i, ' R2')
}

/** A typed release: letters, digits and the marks vendors write in builds ("15.1R7.9", "15.2(7)E9", "8.0 U3"), at most 40. */
export const RELEASE_RE = /^[A-Za-z0-9][A-Za-z0-9 ._()+/-]{0,39}$/

/** The family an OS name names (the first in the list's order that matches: "Windows Server" before "Windows"); undefined for none. */
export function familyOf(os: string): OsFamily | undefined {
  return OS_FAMILIES.find((f) => f.match.test(os))
}

/** An OS name read back as family and release: the release the list knows that the name carries, or the text after the family's
 *  words for a typed release ("JUNOS 15.1R7.9" → junos, "15.1R7.9"); the release is "" when none reads. */
export function pickOf(os: string): { family: OsFamily; release: string } | undefined {
  const family = familyOf(os)
  if (!family) return undefined
  if (family.releases) {
    const known = family.releases.find((r) => new RegExp(`(^|\\s)v?${r.split(' ')[0]!.replace(/[.()]/g, '\\$&')}(\\b|\\s|$)`, 'i').test(os))
    return { family, release: known ?? '' }
  }
  const m = os.match(/(\d[A-Za-z0-9 ._()+/-]*)$/)
  const release = m?.[1]?.trim() ?? ''
  return { family, release: RELEASE_RE.test(release) ? release : '' }
}

/** Whether two OS names name different systems: different families of the list, or, where either is not in the list, different words
 *  once releases and builds are left out ("JUNOS 15.1R7.9" and "JUNOS 21.4R3" are one system; "FreeBSD" and "JUNOS 15.1R7.9" are two). */
export function otherSystem(a: string, b: string): boolean {
  const fa = familyOf(a), fb = familyOf(b)
  if (fa && fb) return fa.id !== fb.id
  const words = (s: string) => s.toLowerCase().split(/[^a-z]+/).filter((w) => w.length > 1 && !['microsoft', 'version', 'release', 'build'].includes(w)).join(' ')
  return words(a) !== words(b)
}
