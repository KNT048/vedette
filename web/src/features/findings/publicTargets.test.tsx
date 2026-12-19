// A public target of External exposure as a device of the findings model, on the sample box: 198.51.100.2 (a public IP) with a FortiOS
// CVE a check proved (an open finding, in "Update FortiOS to 7.2.7" beside FW-HQ) and a GitLab CVE known by the product name only (Needs
// review's public group), git.example.com (a name under example.com) with an Apache CVE a later scan no longer found (Closed).
import { afterEach, describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { api } from '@/lib/api'
import { modulesStore, sessionStore } from '@/mocks/stores'
import type { Overview, PossibleList } from './types'

const T = { timeout: 5000 }
const STRONG = 'ext:xt-14:xs-14-6:CVE-2024-21762'
const WEAK = 'ext:xt-14:xs-14-4:CVE-2021-22205'
const posts: { url: string; body: unknown }[] = []
server.events.on('request:start', ({ request }) => {
  if (request.method === 'POST') void request.clone().json().then((body: unknown) => posts.push({ url: new URL(request.url).pathname, body }), () => undefined)
})
afterEach(() => { posts.length = 0 })
/** The API read straight from a test, as an admin. */
const asAdmin = () => sessionStore.set({ userId: 'u-admin' })
const exposure = (enabled: boolean) => modulesStore.update((l) => l.map((m) => (m.id === 'exposure' ? { ...m, enabled } : m)))

describe('a public target in the open findings', () => {
  it('By device: one device row, marked Public IP, its name leading to its target page, never Add device', async () => {
    renderApp('/findings?group=device&status=all')
    const table = await screen.findByRole('region', { name: 'Open findings by device' }, T)
    const row = (await within(table).findAllByTestId('device-row', {}, T)).find((r) => within(r).queryByRole('link', { name: '198.51.100.2' }))!
    expect(within(row).getByRole('link', { name: '198.51.100.2' })).toHaveAttribute('href', '/exposure/xt-14')
    expect(row).toHaveTextContent('Public IP')
    // the External tag says where it was found, as on its fix rows; a device of the network carries none
    expect(within(row).getAllByTitle('On one of your public addresses, found by the External exposure scan')[0]).toHaveTextContent('External')
    const lan = (await within(table).findAllByTestId('device-row', {}, T)).find((r) => within(r).queryByRole('link', { name: 'FW-HQ' }))!
    expect(within(lan).queryByText('External')).toBeNull()
    await userEvent.click(within(row).getByRole('button', { name: 'Show or hide the findings of 198.51.100.2' }))
    expect(within(row).queryByRole('button', { name: /Add device/ })).toBeNull()
  })

  it('By fix: its FortiOS CVE shares FW-HQ\'s update, and its CVE row opens the drawer', async () => {
    renderApp('/findings?status=all&q=CVE-2024-21762')
    const table = await screen.findByRole('region', { name: 'Open findings by fix' }, T)
    const fix = await within(table).findByRole('button', { name: /Update FortiOS to 7\.2\.7/ }, T)
    expect(fix).toHaveTextContent('198.51.100.2')
    expect(fix).toHaveTextContent('External') // one of its devices is a public target
    await userEvent.click(fix)
    await userEvent.click(await within(table).findByRole('button', { name: /CVE-2024-21762.*198\.51\.100\.2/ }, T))
    expect(await screen.findByRole('dialog', { name: /^CVE-2024-21762/ }, T)).toBeInTheDocument()
  })
})

describe('the tags of a list row', () => {
  it('a fix of the network\'s devices only has no External tag; a CVE ransomware campaigns use carries the Ransomware tag', async () => {
    renderApp('/findings?status=all&q=CVE-2022-27593')
    const table = await screen.findByRole('region', { name: 'Open findings by fix' }, T)
    const fix = await within(table).findByRole('button', { name: /QNAP Photo Station|Photo Station/ }, T)
    expect(fix).not.toHaveTextContent('External')
    await userEvent.click(fix)
    const row = await within(table).findByRole('button', { name: /CVE-2022-27593/ }, T)
    expect(row.closest('.lt-cve')).toHaveTextContent('Ransomware')
  })
})

describe('the drawer of a public finding', () => {
  it('says what External exposure found and where, leads to the scan result, and has no page of its own', async () => {
    renderApp(`/findings?finding=${encodeURIComponent(STRONG)}`)
    const drawer = await screen.findByRole('dialog', { name: /^CVE-2024-21762/ }, T)
    const facts = await within(drawer).findByTestId('public-facts', {}, T)
    expect(within(facts).getByRole('link', { name: '198.51.100.2' })).toHaveAttribute('href', '/exposure/xt-14')
    expect(facts).toHaveTextContent('198.51.100.2:10443')
    expect(facts).toHaveTextContent('Confirmed by a check')
    expect(within(facts).getByRole('link', { name: 'Open the scan result on the target\'s page' })).toHaveAttribute('href', '/exposure/xt-14?tab=issues&issue=xi-26')
    expect(within(drawer).queryByRole('link', { name: 'Open the full page' })).toBeNull()
    expect(within(drawer).getByTestId('public-facts')).toHaveTextContent('Public IP') // its target is named once, with what it is
  })

  it('Decide: closing it says the scan result names another CVE, asks no review day, and sends the id', async () => {
    renderApp(`/findings?finding=${encodeURIComponent(STRONG)}`)
    const drawer = await screen.findByRole('dialog', { name: /^CVE-2024-21762/ }, T)
    await userEvent.click(await within(drawer).findByRole('button', { name: 'Close…' }, T))
    const dialog = await screen.findByRole('dialog', { name: 'Close CVE-2024-21762' }, T)
    expect(await within(dialog).findByTestId('also-closes', {}, T)).toHaveTextContent('This also closes the scan result that names CVE-2024-23113')
    await userEvent.click(within(dialog).getByRole('radio', { name: /^Mitigated/ }))
    expect(within(dialog).queryByLabelText(/Review/)).toBeNull()
    await userEvent.type(within(dialog).getByRole('textbox'), 'SSL VPN turned off on the WAN')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Close finding' }))
    await waitFor(() => expect(posts.find((p) => p.url.endsWith('/findings/handle'))?.body).toEqual({ ids: [STRONG], resolution: 'mitigated', note: 'SSL VPN turned off on the WAN' }), T)
  })

  it('a link to its page opens the drawer instead', async () => {
    renderApp(`/findings/${encodeURIComponent(STRONG)}`)
    expect(await screen.findByRole('dialog', { name: /^CVE-2024-21762/ }, T)).toBeInTheDocument()
  })
})

describe('Needs review: the public targets whose version is not confirmed', () => {
  it('lists them apart, read only, linked to the target page; their count joins the tab\'s', async () => {
    asAdmin()
    const [o, possible] = await Promise.all([api.get<Overview>('/findings/overview'), api.get<PossibleList>('/findings/possible?limit=1')])
    expect(o.public_review).toBe(1)
    renderApp('/findings?tab=review')
    const group = await screen.findByRole('region', { name: 'Public targets: version not confirmed' }, T)
    expect(within(group).getByRole('link', { name: '198.51.100.2' })).toHaveAttribute('href', '/exposure/xt-14')
    await userEvent.click(within(group).getByRole('button', { name: 'Show or hide the CVEs of 198.51.100.2' }))
    const cve = await within(group).findByRole('button', { name: /CVE-2021-22205/ }, T)
    expect(cve).toHaveTextContent('Product name only: may be a false alarm')
    expect(within(group).queryByRole('button', { name: /Confirm|Not affected|Check with AI|Answer/ })).toBeNull()
    const tab = screen.getByRole('tab', { name: /^Needs review/ })
    // the tab counts the rows it lists: the possible CVEs (the AI suggestions among them), those waiting for data, each line with no
    // version once (its CVEs are none of the possible ones), and this public one
    const c = possible.counts
    expect(c.version_waiting.length).toBeGreaterThan(0)
    await waitFor(() => expect(Number(/(\d+)/.exec(tab.textContent ?? '')?.[1])).toBe(c.possible + c.older_build + c.distro_pending + c.deferred + c.version_waiting.length + 1), T)
    await userEvent.click(cve)
    const drawer = await screen.findByRole('dialog', { name: /^CVE-2021-22205/ }, T)
    expect(await within(drawer).findByText(/does not prove the flaw/, {}, T)).toBeInTheDocument()
    expect(new URLSearchParams(window.location.search).get('finding') ?? WEAK).toBe(WEAK)
  })
})

describe('Closed: a public finding a later scan no longer found', () => {
  it('says so, names the target as a public domain under its domain, and offers no Reopen', async () => {
    renderApp('/findings?tab=closed')
    const table = await screen.findByRole('table', {}, T)
    const row = (await within(table).findByRole('link', { name: 'CVE-2021-41773' }, T)).closest('tr')!
    expect(row).toHaveTextContent('No longer found by a scan')
    expect(row).toHaveTextContent('Public domain under example.com')
    expect(within(row).getByRole('link', { name: 'git.example.com' })).toHaveAttribute('href', '/exposure/xt-12')
    expect(within(row).queryByRole('button', { name: /Reopen/ })).toBeNull()
  })
})

describe('Home', () => {
  it('counts the public findings with the others: no tile of their own, the unproved ones waiting in Needs review', async () => {
    renderApp('/')
    const posture = await screen.findByRole('region', { name: 'Your posture' }, T)
    expect(posture).not.toHaveTextContent('Public addresses')
    expect(await screen.findByText(/exploited CVE on a public address, version not confirmed/, {}, T)).toBeInTheDocument()
  })
})

describe('External exposure off', () => {
  it('no public target in any list or count, and one quiet line says the public addresses are not checked', async () => {
    exposure(false)
    asAdmin()
    try {
      expect((await api.get<Overview>('/findings/overview')).public_review).toBe(0)
      renderApp('/findings?group=device&status=all')
      expect(await screen.findByTestId('external-off', {}, T)).toHaveTextContent('External exposure is off')
      const table = await screen.findByRole('region', { name: 'Open findings by device' }, T)
      expect(within(table).queryByRole('link', { name: '198.51.100.2' })).toBeNull()
    } finally {
      exposure(true)
    }
  })
})
