import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import core from '../../locales/en/core.json'

// Settings → Privacy must match PRIVACY.md. Flow 6 is word for word (bold markers are not shown in the UI);
// every flow must name each host that PRIVACY.md lists in its "Where to" cell.
const rows = new Map<number, string[]>()
const containerRows = new Map<number, string[]>() // "| 6 (container-only) | …": what a container-only install shows
for (const line of readFileSync(resolve(__dirname, '../../../../PRIVACY.md'), 'utf8').split('\n')) {
  const m = /^\| (\d+)( \(container-only\))? \| /.exec(line)
  if (m) (m[2] ? containerRows : rows).set(Number(m[1]!), line.replace(/^\||\|$/g, '').split(/ \| /).map((c) => c.trim()))
}
type Texts = { name?: string; what: string; to: string; control: string; items?: string[] }
const flows = (core as { privacy: { flow: Record<string, Texts & { container?: Texts }> } }).privacy.flow
const plain = (s: string) => s.replaceAll('**', '')

describe('Settings → Privacy flows match PRIVACY.md', () => {
  it("flow 1 names NVD's copy on GitHub (fkie-cad) and its file host, in PRIVACY.md and on the screen", () => {
    for (const to of [plain(rows.get(1)![2]!).replaceAll('`', ''), flows['1']!.to]) {
      expect(to).toContain('github.com/fkie-cad/nvd-json-data-feeds')
      expect(to).toContain('CVE-all.json.xz')
      expect(to).toContain('release-assets.githubusercontent.com')
    }
  })
  it('flow 6 is word for word', () => {
    const r = rows.get(6)!
    expect(flows['6']!.what).toBe(plain(r[2]!))
    expect(flows['6']!.to).toBe(plain(r[3]!))
    expect(flows['6']!.control).toBe(plain(r[4]!))
  })
  it('flow 2 says word for word what may reach the project, the feed download while sharing is off included', () => {
    expect(flows['2']!.what).toBe(`Not sent. ${plain(rows.get(2)![2]!)}.`)
    expect(flows['2']!.what).toContain('and receiving, the download of the signed feed from the project\'s GitHub releases, while its own switch is on')
  })
  it('flow 17 says where the relay puts a submission, word for word (backticks are not shown)', () => {
    expect(flows['17']!.to).toBe(plain(rows.get(17)![3]!).replaceAll('`', ''))
    expect(flows['17']!.to).toContain('as a public file on the submissions branch of the feed repository github.com/KNT048/vedette-feed')
  })
  it('flow 16 (Greenbone) says what it downloads word for word, the weekly feed update included', () => {
    const r = rows.get(16)!
    expect(flows['16']!.what).toBe(`${plain(r[2]!)}.`)
    expect(flows['16']!.what).toMatch(/^Vedette's system helper vedette-host has this box's container engine download/) // review r1 M2: who downloads
    expect(flows['16']!.what).toMatch(/then once a week while it stays on \(Vedette's feed update/)
  })
  it('flow 9: ownership is checked once when the scan starts, and the name check is not Greenbone\'s', () => {
    expect(plain(rows.get(9)![2]!)).toContain('The scan itself goes only to your own verified targets, checked once when the scan starts (their proof passed within the last 90 days)')
    expect(flows['9']!.what).toContain('The scan itself goes only to your own verified targets, checked once when the scan starts (proven within the last 90 days)')
    expect(flows['9']!.what).toMatch(/one request-log row for the run written before it starts\. For the names of your domain, one web-page check by name on ports 80 and 443\./)
  })
  it('flow 9: the DNS lookups of a domain scan go through the box\'s resolver, the same words in both (exposure INV-27)', () => {
    const sentence = "through this box's own DNS resolver (and from it the domain's DNS provider), the box looks up the A, AAAA and CNAME records"
    expect(plain(rows.get(9)![2]!)).toContain(sentence)
    expect(flows['9']!.what).toContain(sentence)
  })
  it('flow 9: a domain\'s deep scan reaches every address its names resolve to, the same words in both (LEGAL-2)', () => {
    for (const text of [plain(rows.get(9)![2]!), flows['9']!.what]) {
      expect(text).toContain("whatever serves it: your own server, a hosting provider, a CDN or a proxy, whose machines may also serve other people's systems (you need the provider's permission; Vedette does not check who owns those addresses).")
      expect(text).toContain('Private and IPv6 addresses are never contacted. No new kind of destination.')
    }
    for (const to of [plain(rows.get(9)![3]!), flows['9']!.to]) expect(to).toContain('for a domain, every public address its names resolve to, including a hosting provider, CDN or proxy in front of them')
  })
  it('flow 9: the WordPress reads of a scan, the same words in both', () => {
    const sentence = 'the box also reads the version of WordPress and of the WordPress plugins and themes that are on an exploited-vulnerability list: GET requests only'
    for (const text of [plain(rows.get(9)![2]!), flows['9']!.what]) {
      expect(text).toContain(sentence)
      expect(text).toContain('one at a time and at most one every two seconds (one every four at the gentle speed), at most 70 a site and 3 sites a scan')
      expect(text).toContain('besides the component files (at most 70 a site), each site gets up to two reads of how it answers a missing file and at most one read of a file every WordPress site has (/wp-includes/css/buttons.min.css), and, when the page does not name its version, one read of /wp-links-opml.php')
      expect(text).toContain('Redirects are not followed, except one redirect of / to another path of the same site, read once to tell WordPress.')
      expect(text).not.toContain('Redirects are not followed. ')
    }
  })
  it('flow 9: the check of the ports the box\'s own network answers reaches no one, the same words in both (exposure INV-44)', () => {
    const sentence = 'to 192.0.2.1, 198.51.100.1 and 203.0.113.1, documentation addresses (RFC 5737) that are never routed on the Internet, so the packets reach no one'
    for (const text of [plain(rows.get(9)![2]!), flows['9']!.what]) expect(text).toContain(sentence)
  })
  it('flow 9: the re-check of the ports a scan missed is said, the same words in both (exposure INV-22)', () => {
    const sentence = 'to tell a closed port (a reset) from one that gives no answer at all (a firewall or WAF that blocks the box), so a blocked port is not taken for closed'
    for (const text of [plain(rows.get(9)![2]!), flows['9']!.what]) expect(text).toContain(sentence)
  })
  it('flow 9: automatic scans only when an administrator sets them up, and how to turn them off, the same words in both (exposure INV-36)', () => {
    const sentence = 'A target is scanned by itself only when an administrator sets up automatic scans on its page (how often, and which checks)'
    const risky = "the denial-of-service, password-guessing and data-changing checks only when turned on there and confirmed by an administrator with two-step sign-in"
    for (const text of [plain(rows.get(9)![2]!), flows['9']!.what]) {
      expect(text).toContain(sentence)
      expect(text).toContain(risky)
      expect(text).not.toMatch(/never a scheduled scan|never with the risky checks|\(a scan a person starts\)/)
    }
    for (const text of [plain(rows.get(9)![4]!), flows['9']!.control]) expect(text).toContain("Turn off or remove a target's automatic scans (on its page) to send its scans only when you select Scan now")
  })
  it('flow 9: withdrawing the testing terms removes the target, the same words in both', () => {
    const sentence = "Remove a target to stop scanning it (withdrawing its testing terms on the Ownership tab removes it)"
    expect(plain(rows.get(9)![4]!)).toContain(sentence)
    expect(flows['9']!.control).toContain(`${sentence}.`)
  })
  it('flow 3 is a lead sentence and one item per AI job, word for word', () => {
    const [lead, list] = rows.get(3)![2]!.split('<ul>')
    const items = list!.replace(/<\/ul>$/, '').split('</li>').filter(Boolean).map((i) => plain(i.replace(/^<li>/, '')))
    expect(flows['3']!.what).toBe(plain(lead!))
    expect(flows['3']!.items).toEqual(items)
    expect(items.length).toBeGreaterThan(10)
  })
  it.each([6, 10])('flow %i of a container-only install is word for word (S-CORE-4)', (id) => {
    const r = containerRows.get(id)!
    expect(flows[String(id)]!.container).toEqual({ what: plain(r[2]!), to: plain(r[3]!), control: plain(r[4]!) })
  })
  it('the mirror-port paragraph is word for word on the page', () => {
    const md = readFileSync(resolve(__dirname, '../../../../PRIVACY.md'), 'utf8').split('\n').find((l) => l.startsWith('**Mirror port traffic stays on the box.**'))
    const note = (core as { privacy: { mirrorNote: { bodyInfo: string } } }).privacy.mirrorNote
    expect(note.bodyInfo).toBe(plain(md!))
    expect(note.bodyInfo).toContain('It never reads or keeps pages, files, cookies, web addresses, accounts or messages.')
    expect(note.bodyInfo).toContain('from devices on your own network only')
    expect(note.bodyInfo).toContain('everything that matches nothing is dropped at once, unless an administrator turns on Save logs for the mirror port (Logs, Settings; off by default)')
  })
  it('the package-origin paragraph is word for word on the page', () => {
    const md = readFileSync(resolve(__dirname, '../../../../PRIVACY.md'), 'utf8').split('\n').find((l) => l.startsWith('**Who built each package stays on the box.**'))
    const note = (core as { privacy: { packageNote: { bodyInfo: string } } }).privacy.packageNote
    expect(note.bodyInfo).toBe(plain(md!))
    expect(note.bodyInfo).toContain('only the domain: the name and the address are cut on the device')
    expect(note.bodyInfo).toContain('sends none of it anywhere, with one exception')
    expect(note.bodyInfo).toContain('your own AI model when it identifies software')
  })
  it('the paragraph on what devices say about themselves is word for word on the page', () => {
    const md = readFileSync(resolve(__dirname, '../../../../PRIVACY.md'), 'utf8').split('\n').find((l) => l.startsWith('**What devices say about themselves stays on the box.**'))
    const note = (core as { privacy: { saysNote: { bodyInfo: string } } }).privacy.saysNote
    expect(note.bodyInfo).toBe(plain(md!))
    expect(note.bodyInfo).toContain('never part of the data export')
    expect(note.bodyInfo).toContain('Nothing is sent anywhere')
    expect(note.bodyInfo).toContain('is part of the data export: none of that changes')
  })
  it('the paragraph on what the box keeps about people is word for word on the page', () => {
    const md = readFileSync(resolve(__dirname, '../../../../PRIVACY.md'), 'utf8').split('\n').find((l) => l.startsWith('**What the box keeps about people from the logs stays on the box.**'))
    const note = (core as { privacy: { peopleNote: { bodyInfo: string } } }).privacy.peopleNote
    expect(note.bodyInfo).toBe(plain(md!))
    expect(note.bodyInfo).toContain('for 90 days after it was last seen')
    expect(note.bodyInfo).toContain('your AI model reading the logs, flow 3')
  })
  it('flow 3 says that log lines go to the model, what stays in them and how to stop it', () => {
    const text = `${flows['3']!.items!.join(' ')} ${flows['3']!.control}`
    expect(text).toContain('send lines of your devices\' logs by themselves')
    expect(text).toContain('Names, email addresses, phone numbers and IP addresses in a line are not masked')
    expect(text).toContain('turn on the rule Logs and device data go only to models inside your network')
    expect(text).toContain('Let the AI read log lines')
    expect(text).not.toContain('never a log line')
  })
  it('the paragraph on what a proxy sees is word for word on the page', () => {
    const md = readFileSync(resolve(__dirname, '../../../../PRIVACY.md'), 'utf8').split('\n').find((l) => l.startsWith('**A proxy sees where the box connects.**'))
    const note = (core as { privacy: { proxyNote: { bodyInfo: string } } }).privacy.proxyNote
    expect(note.bodyInfo).toBe(plain(md!))
    expect(note.bodyInfo).toContain('whoever runs the proxy can read everything sent through it')
  })
  it('PRIVACY.md has container-only rows only for the flows the page swaps', () => expect([...containerRows.keys()]).toEqual([6, 10]))
  it.each([...rows.keys()])('flow %i names every host of its "Where to" cell', (id) => {
    const ui = `${flows[String(id)]!.what} ${(flows[String(id)]!.items ?? []).join(' ')} ${flows[String(id)]!.to}`
    const hosts = (plain(rows.get(id)![3]!).match(/[a-z0-9*-]+(?:\.[a-z0-9-]+)+/g) ?? []).filter((h) => /\.(com|org|net|io|me|gov|dev|google|co)$/.test(h))
    for (const h of hosts) expect(ui, `flow ${id}: ${h}`).toContain(h)
  })
})
