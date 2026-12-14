// The exposure screens on the target tree: the tree with whose proof covers what, add and edit in dialogs, rows with first
// and last seen, issue handling in the shared vocabulary, the names of a chosen scope, and a scan stopped through its run.
import { describe, expect, it } from 'vitest'
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { usersStore } from '@/mocks/stores'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { exposureTreeRowsStore, exposureTreeStore, greenboneChoiceStore } from './mocks'

const tree = () => screen.findByRole('table', { name: 'Targets' })
const rowOf = async (table: HTMLElement, text: string) => (await within(table).findByRole('link', { name: text })).closest('tr')!

describe('exposure screens: the target tree', () => {
  it('a name under a domain sits under it and says whose proof covers it; the counts open the target; axe clean', async () => {
    renderApp('/exposure')
    const table = await tree()
    const names = within(table).getAllByRole('row').slice(1).map((r) => within(r).getAllByRole('link')[0]!.textContent)
    expect(names).toEqual(['198.51.100.2', '198.51.100.3', 'example.com', 'git.example.com', 'shop.example.net'])
    const git = await rowOf(table, 'git.example.com')
    expect(git).toHaveTextContent('under example.com')
    expect(git).toHaveTextContent('Verified')
    expect(git).toHaveTextContent('by the proof of example.com')
    expect(within(git).getByRole('link', { name: '2 open issues on git.example.com' })).toHaveAttribute('href', '/exposure/xt-12?tab=issues')
    expect(await rowOf(table, 'shop.example.net')).toHaveTextContent('Not verified')
    expect(within(await rowOf(table, 'example.com')).getByText('Verified')).toBeInTheDocument()
    expect(within(await rowOf(table, '198.51.100.3')).getByText('Not verified')).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('Add target is a dialog: a name under a proven domain is said to be covered, and the scope chosen is sent', async () => {
    renderApp('/exposure')
    await userEvent.click(await screen.findByRole('button', { name: 'Add target' }))
    const dialog = await screen.findByRole('dialog', { name: 'Add a target' })
    await userEvent.type(within(dialog).getByRole('textbox', { name: 'Domain' }), 'api.example.com')
    expect(within(dialog).getByRole('status')).toHaveTextContent('It goes under example.com, whose ownership proof covers it')
    await userEvent.click(within(dialog).getByRole('radio', { name: /Only api\.example\.com/ }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Add' }))
    // covered by its parent: no proof to do, so the page asks what comes next, once; nothing is scheduled by itself
    const next = await screen.findByRole('dialog', { name: 'Next step for api.example.com' })
    for (const name of ['Deep scan now', 'Set up automatic scans', 'Later']) expect(within(next).getByRole('button', { name })).toBeEnabled()
    await userEvent.click(within(next).getByRole('button', { name: 'Later' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'api.example.com' })).toBeInTheDocument() // its title is the target
    expect(screen.getByTestId('auto-line')).toHaveTextContent('Not scanned automaticallySet up')
    expect(screen.getByText('This name only')).toBeInTheDocument()
    expect(screen.getAllByRole('link', { name: 'example.com' }).map((a) => a.getAttribute('href'))).toEqual(['/exposure/xt-11']) // the proof that covers it, once
    expect(screen.getAllByText('Verified').length).toBeGreaterThan(0)
  })
})

describe('exposure screens: a target page', () => {
  it('the Ownership tab shows the testing terms as accepted by default; Withdraw opens the Delete target dialog', async () => {
    renderApp('/exposure/xt-12?tab=ownership')
    expect(await screen.findByText(/^Accepted by default\./)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Withdraw' }))
    expect(await screen.findByRole('dialog', { name: /Delete/ })).toBeInTheDocument()
  })

  it('a target without proof opens on Ownership with its TXT record; Scan now says why it is locked', async () => {
    renderApp('/exposure/xt-13')
    expect(await screen.findByRole('tab', { name: /Ownership/, selected: true })).toBeInTheDocument()
    expect(screen.getByTestId('proof-host')).toHaveTextContent('@ (that is example.net)')
    expect(screen.getByText('vedette-verify=0f3b6c2d9a8e7145')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Deep scan now' })).toBeDisabled()
    expect(screen.getByText(/Cannot scan yet: shop\.example\.net has no ownership proof/)).toBeInTheDocument()
  })

  it('services and names are rows with first and last seen; a name that is its own target links there', async () => {
    renderApp('/exposure/xt-11?tab=services')
    const services = await screen.findByRole('table', { name: 'Services of example.com' })
    expect(within(services).getAllByRole('row')).toHaveLength(6) // the header and the five open services
    expect(within(services).getByText('198.51.100.21:25/tcp').closest('tr')).toHaveTextContent('Certificate for mail.example.com')
    await userEvent.click(screen.getByRole('radio', { name: /^No longer seen 1$/ }))
    expect(within(await screen.findByRole('table', { name: 'Services of example.com' })).getByText('198.51.100.22:443/tcp')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('tab', { name: 'Names' }))
    const names = await screen.findByRole('table', { name: 'Names under example.com' })
    const git = within(names).getByText('git.example.com', { selector: 'span' }).closest('tr')!
    expect(within(git).getByRole('link', { name: 'git.example.com' })).toHaveAttribute('href', '/exposure/xt-12')
    expect(git).toHaveTextContent('Scanned as its own target')
    expect(within(names).getByText('vpn.example.com').closest('tr')).toHaveTextContent(/first .+ · last .+/) // one relative time when both are the same day, a date after two weeks
  })

  it('an open service the last scans could not reach says since when, with what happens to it; one they reached does not', async () => {
    exposureTreeRowsStore.update((r) => ({ ...r, services: { ...r.services, 'xt-11': (r.services['xt-11'] ?? []).map((s) =>
      s.id === 'xs-11-3' ? { ...s, not_reached_since: '2026-11-03T08:00:00.000Z' } : { ...s, not_reached_since: null }) } }))
    renderApp('/exposure/xt-11?tab=services')
    const services = await screen.findByRole('table', { name: 'Services of example.com' })
    const smtp = within(services).getByText('198.51.100.21:25/tcp').closest('tr')!
    expect(smtp).toHaveTextContent('Not reached since 3 Nov 2026')
    expect(within(smtp).getByRole('button', { name: /Not reached since 3 Nov 2026/ })).toHaveAccessibleDescription(/^The last scans could not reach this port from the box\./)
    const https = within(services).getByText('198.51.100.20:443/tcp').closest('tr')!
    expect(https).not.toHaveTextContent('Not reached')
    expect(within(services).getAllByText(/^Not reached since/)).toHaveLength(1)
  })

  it('with the scope "names I choose", picked names are added to the choice', async () => {
    renderApp('/exposure/xt-13?tab=names')
    const names = await screen.findByRole('table', { name: 'Names under shop.example.net' })
    expect(screen.getByText(/shop\.example\.net and 1 chosen name are scanned/)).toBeInTheDocument()
    expect(within(names).getByText('staging.shop.example.net').closest('tr')).toHaveTextContent('Not in scope')
    await userEvent.click(within(names).getByRole('checkbox', { name: 'Select staging.shop.example.net' }))
    await userEvent.click(screen.getByRole('button', { name: 'Scan this name' }))
    await waitFor(() => expect(screen.getByText(/shop\.example\.net and 2 chosen names are scanned/)).toBeInTheDocument())
  })

  it('the page has one action and no More menu; the danger zone turns all scanning off and on again, the scope stays on Names', async () => {
    renderApp('/exposure/xt-12?tab=ownership')
    const zone = await screen.findByRole('region', { name: 'Danger zone' })
    expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull()
    await userEvent.click(within(zone).getByRole('button', { name: 'Turn off scanning' }))
    expect(await screen.findByText('Off')).toBeInTheDocument() // the header's one status
    expect(screen.getByRole('button', { name: 'Deep scan now' })).toBeDisabled()
    expect(screen.getByText('Cannot scan: scanning git.example.com is turned off.')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Turn it on' })).toHaveAttribute('href', expect.stringContaining('tab=ownership#danger-zone'))
    await userEvent.click(within(zone).getByRole('button', { name: 'Turn scanning on' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Deep scan now' })).toBeEnabled())
    // Remove this target opens the Delete dialog
    await userEvent.click(within(zone).getByRole('button', { name: 'Remove target' }))
    expect(await screen.findByRole('dialog', { name: 'Delete git.example.com?' })).toBeInTheDocument()
  })

  it('the danger zone is for administrators only', async () => {
    renderApp('/exposure/xt-12?tab=ownership', { role: 'operator' })
    expect(await screen.findByRole('heading', { name: 'Testing terms (deep scan)' })).toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Danger zone' })).toBeNull()
  })

  it('a domain\'s scope is edited from its Names tab, without an on/off switch', async () => {
    renderApp('/exposure/xt-11?tab=names')
    await userEvent.click(await screen.findByRole('button', { name: 'Change scope' }))
    const dialog = await screen.findByRole('dialog', { name: 'Edit example.com' })
    expect(within(dialog).queryByRole('switch')).toBeNull()
    await userEvent.click(within(dialog).getByRole('radio', { name: /Only example\.com/ }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(exposureTreeStore.get().find((n) => n.id === 'xt-11')?.scope_mode).toBe('self'))
  })

  it('Scan now: the Scans tab reads Scanning while the run is live, and the running scan is its first row', async () => {
    renderApp('/exposure/xt-12', { role: 'operator' })
    await userEvent.click(await screen.findByRole('button', { name: 'Deep scan now' }))
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Scan git.example.com' })).getByRole('button', { name: 'Start scan' }))
    const tab = await screen.findByRole('tab', { name: 'Scanning' })
    expect(await screen.findByText(/Scan of git\.example\.com (started|queued)/)).toBeInTheDocument() // the box's answer, with its run
    await userEvent.click(tab)
    expect(await screen.findByText('Running')).toBeInTheDocument()
    expect(screen.getAllByRole('link').some((l) => /^\/runs\/run-/.test(l.getAttribute('href') ?? ''))).toBe(true)
  })

  it('while a scan runs the header says Scanning… with Stop beside it; Stop reports what the box answered', async () => {
    renderApp('/exposure/xt-12', { role: 'operator' })
    await userEvent.click(await screen.findByRole('button', { name: 'Deep scan now' }))
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Scan git.example.com' })).getByRole('button', { name: 'Start scan' }))
    const stop = await screen.findByRole('button', { name: 'Stop' })
    expect(screen.getByRole('button', { name: /Scanning…/ })).toBeDisabled()
    await userEvent.click(stop)
    expect(await screen.findByText('Stopped the scan of git.example.com.')).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Stop' })).toBeNull())
    expect(exposureTreeRowsStore.get().scans.find((x) => x.target_id === 'xt-12')?.status).toBe('stopped')
  })

  it("an administrator's first Scan now shows the sentence it records in the Scan drawer; without two-step the refusal stays there with the way out", async () => {
    usersStore.update((l) => l.map((u) => (u.id === 'u-admin' ? { ...u, twofa: false } : u)))
    renderApp('/exposure/xt-15?tab=ownership')
    // the mock finds the proof file at this check: the page then offers the first scan, which shows the sentence before it records it
    await userEvent.click(await screen.findByRole('button', { name: 'Check' }))
    // proven now: the proof offers the next steps too, so the header's button is the first of two
    await userEvent.click((await screen.findAllByRole('button', { name: 'Deep scan now' }))[0]!)
    const drawer = await screen.findByRole('dialog', { name: 'Scan 198.51.100.3' })
    expect(within(drawer).getByTestId('scan-notice')).toHaveTextContent('my company owns 198.51.100.3')
    expect(within(drawer).getByTestId('scan-scope')).toHaveTextContent(/^Deep scan: the testing terms of this IP are accepted\. Includes risky checks\.$/)
    await userEvent.click(within(drawer).getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('dialog')).toBeNull()
    await userEvent.click(screen.getAllByRole('button', { name: 'Deep scan now' })[0]!)
    const again = await screen.findByRole('dialog', { name: 'Scan 198.51.100.3' })
    await userEvent.click(within(again).getByRole('button', { name: 'Confirm and scan' }))
    const alert = await within(again).findByRole('alert')
    expect(alert).toHaveTextContent('Turn on two-step sign-in for your account first')
    expect(within(alert).getByRole('link', { name: 'Turn on two-step sign-in' })).toHaveAttribute('href', '/settings/account?tab=sign-in#two-step')
  })

  it('Deep scan now opens the Scan drawer with the warning about the load in front of the target; Cancel starts nothing', async () => {
    renderApp('/exposure/xt-14', { role: 'operator' })
    await userEvent.click(await screen.findByRole('button', { name: 'Deep scan now' }))
    const drawer = await screen.findByRole('dialog', { name: 'Scan 198.51.100.2' })
    expect(drawer).toHaveTextContent('A deep scan can put a heavy load on the router or firewall in front of the target (for example a CPU spike) while it runs.')
    expect(within(drawer).getByTestId('scan-scope')).toHaveTextContent('Deep scan: the testing terms of this IP are accepted. Includes risky checks.')
    await userEvent.click(within(drawer).getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(screen.queryByRole('tab', { name: 'Scanning' })).toBeNull()
    expect(screen.queryAllByText(/heavy load on the router or firewall/)).toHaveLength(0) // shown at that moment only, not on the page
  })

  it('a deep scan of a domain includes the risky checks on every address it resolves to; with every risky check off the scope says so', async () => {
    renderApp('/exposure/xt-11')
    await userEvent.click(await screen.findByRole('button', { name: 'Deep scan now' }))
    const drawer = await screen.findByRole('dialog', { name: 'Scan example.com' })
    const scope = within(drawer).getByTestId('scan-scope')
    expect(scope).toHaveTextContent('Deep scan: the testing terms of this domain are accepted. Includes risky checks.')
    for (const name of ['Password guessing and default logins', 'Active web attacks', 'Exploit checks that may change data']) await userEvent.click(within(drawer).getByRole('switch', { name }))
    expect(scope).toHaveTextContent(/^Deep scan: the testing terms of this domain are accepted\.$/)
  })
})

describe('exposure screens: issues', () => {
  it('accepting a risk needs a note and a last day; the handled view shows the shared badge and who handled it; reopen brings it back', async () => {
    renderApp('/exposure/xt-11')
    const table = await screen.findByRole('table', { name: 'Issues of example.com' })
    // one issue is handled from its details (the drawer's action); several from the selection
    await userEvent.click(within(table).getByRole('button', { name: 'Content Security Policy (CSP) header not set' }))
    const detail = await screen.findByRole('dialog', { name: 'Content Security Policy (CSP) header not set' })
    await userEvent.click(within(detail).getByRole('button', { name: 'Close…' }))
    const dialog = await screen.findByRole('dialog', { name: 'Close the issue' })
    await userEvent.click(within(dialog).getByRole('radio', { name: /Risk accepted/ }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Close issue' }))
    expect(within(dialog).getByText('Give a reason (at least 3 characters), so the next person understands.')).toBeInTheDocument()
    await userEvent.type(within(dialog).getByRole('textbox', { name: 'Reason (required)' }), 'Only reachable through the VPN')
    await userEvent.click(within(dialog).getByRole('button', { name: 'Close issue' }))
    expect(within(dialog).getByText('Choose a last day from tomorrow up to one year ahead.')).toBeInTheDocument()
    await userEvent.click(within(dialog).getByRole('button', { name: '90 days' }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Close issue' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    await userEvent.click(screen.getByRole('radio', { name: /^(Handled|Closed) 2$/ }))
    const handled = await screen.findByRole('table', { name: 'Issues of example.com' })
    const row = within(handled).getByRole('button', { name: 'Content Security Policy (CSP) header not set' }).closest('tr')!
    expect(row.querySelector('[data-status="accepted"]')).toHaveTextContent(/^Risk accepted$/)
    expect(within(row).getByTestId('accepted-until')).toHaveTextContent(/^until \d{1,2} \w{3,4} 20\d\d$/)
    expect(row).toHaveTextContent(/by admin@acme\.example \(\d{1,2} \w{3,4}\): Only reachable through the VPN/)
    await userEvent.click(within(row).getByRole('button', { name: 'Content Security Policy (CSP) header not set' }))
    await userEvent.click(within(await screen.findByRole('dialog', { name: 'Content Security Policy (CSP) header not set' })).getByRole('button', { name: 'Reopen' }))
    await waitFor(() => expect(screen.getByRole('radio', { name: /^Open 6$/ })).toBeInTheDocument())
  })

  it('several issues are handled at once; the CVEs of an issue show their severity; the details are one click away', async () => {
    renderApp('/exposure/xt-12')
    const table = await screen.findByRole('table', { name: 'Issues of git.example.com' })
    expect(within(table).getByRole('list', { name: 'CVEs of Vulnerable JS library: DOMPurify 3.2.3' })).toHaveTextContent('CVE-2025-26791Medium4.5')
    await userEvent.click(within(table).getByRole('button', { name: 'Vulnerable JS library: DOMPurify 3.2.3' }))
    const detail = await screen.findByRole('dialog', { name: 'Vulnerable JS library: DOMPurify 3.2.3' })
    expect(detail).toHaveTextContent('Update GitLab, which ships the library.')
    expect(detail).toHaveTextContent('https://git.example.com:10443/assets/webpack/main.chunk.js')
    await userEvent.click(within(detail).getByRole('button', { name: 'Close' }))
    await userEvent.click(within(table).getByRole('checkbox', { name: 'Select all 2 issues shown' }))
    await userEvent.click(screen.getByRole('button', { name: 'Close 2…' }))
    const dialog = await screen.findByRole('dialog', { name: 'Close 2 issues' })
    await userEvent.click(within(dialog).getByRole('radio', { name: /Mitigated/ }))
    await userEvent.click(within(dialog).getByRole('button', { name: 'Close 2 issues' }))
    expect(await screen.findByText('Closed 2 issues.')).toBeInTheDocument()
    expect(await screen.findByRole('radio', { name: /^(Handled|Closed) 2$/ })).toBeInTheDocument()
  })

  it('a viewer sees the issues but cannot handle them', async () => {
    renderApp('/exposure/xt-11', { role: 'viewer' })
    const table = await screen.findByRole('table', { name: 'Issues of example.com' })
    expect(within(table).queryByRole('checkbox')).not.toBeInTheDocument()
    await userEvent.click(within(table).getAllByRole('row')[1]!.querySelector('button')!)
    expect(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Close…' })).toBeDisabled()
  })
})

describe('exposure screens: the Scan drawer remembers the checks', () => {
  const settingsOf = (id: string) => exposureTreeStore.get().find((n) => n.id === id)?.deep_settings
  const scanOf = (id: string) => exposureTreeRowsStore.get().scans.find((x) => x.target_id === id && ['queued', 'running'].includes(x.status))
  const openScan = async (value = '198.51.100.2') => {
    await userEvent.click(await screen.findByRole('button', { name: 'Deep scan now' }))
    return screen.findByRole('dialog', { name: `Scan ${value}` })
  }
  const base = { dos: false, logins: true, web_active: true, data_change: true, openvas: true, speed: 'normal' as const, skip_ports: [], skip_paths: [], report_email: false, updated_at: null, updated_by: null, problem: null }

  it('a target without saved settings opens with the denial-of-service checks off and everything else on; unchanged, Start scan saves nothing', async () => {
    renderApp('/exposure/xt-14')
    const drawer = await openScan()
    expect(within(drawer).getByRole('switch', { name: 'Denial-of-service checks' })).not.toBeChecked()
    for (const name of ['Password guessing and default logins', 'Active web attacks', 'Exploit checks that may change data', 'OpenVAS for this target']) expect(within(drawer).getByRole('switch', { name })).toBeChecked()
    expect(within(drawer).getByText('May slow down or crash a service or device, or keep its database busy for minutes or hours. Off unless you turn it on.')).toBeInTheDocument()
    // speed and exclusions are one click away, their summary beside it
    expect(within(drawer).getByRole('button', { name: 'Speed and exclusions' })).toHaveAttribute('aria-expanded', 'false')
    expect(within(drawer).getByText('Normal')).toBeInTheDocument()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Start scan' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(scanOf('xt-14')).toBeTruthy()
    expect(settingsOf('xt-14')).toBeUndefined() // nothing changed, nothing saved
  })

  it('an administrator\'s changes are saved first, whole, then the scan starts; the next opening starts from them', async () => {
    renderApp('/exposure/xt-14')
    const drawer = await openScan()
    await userEvent.click(within(drawer).getByRole('switch', { name: 'Active web attacks' }))
    expect(within(drawer).getByText('Its web checks also need Active web attacks, which is off.')).toBeInTheDocument()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Speed and exclusions' }))
    expect(within(drawer).getByText('Applies to every scan of this target, automatic ones too.')).toBeInTheDocument()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Gentle' }))
    await userEvent.type(within(drawer).getByRole('textbox', { name: 'Ports to skip' }), '3389, 22{Enter}')
    await userEvent.type(within(drawer).getByRole('textbox', { name: 'Web paths to skip' }), '/admin/delete') // added by Start scan
    await userEvent.click(within(drawer).getByRole('button', { name: 'Start scan' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(settingsOf('xt-14')).toMatchObject({ dos: false, logins: true, web_active: false, data_change: true, openvas: true, speed: 'gentle', skip_ports: [22, 3389], skip_paths: ['/admin/delete'] })
    expect(scanOf('xt-14')).toBeTruthy()
    await userEvent.click(screen.getByRole('button', { name: 'Stop' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Deep scan now' })).toBeEnabled())
    const again = await openScan()
    expect(within(again).getByRole('switch', { name: 'Active web attacks' })).not.toBeChecked()
    expect(within(again).getByText('Gentle · 2 ports skipped · 1 path skipped')).toBeInTheDocument()
  })

  it('saved settings and a refused scan: the drawer stays open and says both', async () => {
    server.use(http.post('*/api/v1/exposure/tree/:id/scan', () => HttpResponse.json({ error: { code: 'busy', message: 'A scan of 198.51.100.2 is already queued or running.' } }, { status: 409 })))
    renderApp('/exposure/xt-14')
    const drawer = await openScan()
    await userEvent.click(within(drawer).getByRole('switch', { name: 'OpenVAS for this target' }))
    await userEvent.click(within(drawer).getByRole('button', { name: 'Start scan' }))
    expect(await within(drawer).findByRole('alert')).toHaveTextContent('Settings saved. The scan did not start: A scan of 198.51.100.2 is already queued or running.')
    expect(settingsOf('xt-14')?.openvas).toBe(false)
    expect(screen.getByRole('dialog', { name: 'Scan 198.51.100.2' })).toBeInTheDocument()
  })

  it('the report by email is off by default and saved with the settings; it goes to the email alert channel (#1516)', async () => {
    renderApp('/exposure/xt-14')
    const drawer = await openScan()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Speed and exclusions' }))
    const sw = within(drawer).getByRole('switch', { name: 'Email the report after each scan' })
    expect(sw).not.toBeChecked()
    expect(within(drawer).getByText(/goes to the email channel's recipients/)).toBeInTheDocument()
    await waitFor(() => expect(sw).toBeEnabled()) // the sample box has its email channel on
    await userEvent.click(sw)
    await userEvent.click(within(drawer).getByRole('button', { name: 'Start scan' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(settingsOf('xt-14')).toMatchObject({ report_email: true, dos: false, speed: 'normal' })
  })

  it('turning the denial-of-service checks on needs two-step sign-in, with the way there; nothing starts until it is saved', async () => {
    usersStore.update((l) => l.map((x) => (x.id === 'u-admin' ? { ...x, twofa: false } : x)))
    renderApp('/exposure/xt-14')
    const drawer = await openScan()
    await userEvent.click(within(drawer).getByRole('switch', { name: 'Denial-of-service checks' }))
    await userEvent.click(within(drawer).getByRole('button', { name: 'Start scan' }))
    const alert = await within(drawer).findByRole('alert')
    expect(alert).toHaveTextContent('Turn on two-step sign-in for your account first')
    expect(within(alert).getByRole('link', { name: 'Turn on two-step sign-in' })).toHaveAttribute('href', '/settings/account?tab=sign-in#two-step')
    expect(settingsOf('xt-14')?.dos ?? false).toBe(false)
    expect(scanOf('xt-14')).toBeUndefined()
    usersStore.update((l) => l.map((x) => (x.id === 'u-admin' ? { ...x, twofa: true } : x)))
    await userEvent.click(within(drawer).getByRole('button', { name: 'Start scan' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(settingsOf('xt-14')?.dos).toBe(true)
  })

  it('a port or path the box would refuse is refused under its field, and nothing is saved or started', async () => {
    renderApp('/exposure/xt-14')
    const drawer = await openScan()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Speed and exclusions' }))
    await userEvent.type(within(drawer).getByRole('textbox', { name: 'Ports to skip' }), '70000{Enter}')
    expect(await within(drawer).findByText('"70000" is not a port number (1 to 65535).')).toBeInTheDocument()
    await userEvent.clear(within(drawer).getByRole('textbox', { name: 'Ports to skip' }))
    await userEvent.type(within(drawer).getByRole('textbox', { name: 'Web paths to skip' }), 'admin{Enter}')
    expect(await within(drawer).findByText('"admin" does not start with /.')).toBeInTheDocument()
    await userEvent.clear(within(drawer).getByRole('textbox', { name: 'Web paths to skip' }))
    await userEvent.type(within(drawer).getByRole('textbox', { name: 'Web paths to skip' }), '/a*')
    await userEvent.click(within(drawer).getByRole('button', { name: 'Start scan' }))
    expect(await within(drawer).findByText(/holds a character a path cannot have here/)).toBeInTheDocument()
    expect(settingsOf('xt-14')).toBeUndefined()
    expect(scanOf('xt-14')).toBeUndefined()
  })

  it('OpenVAS says the box switch is off, and its target switch is locked', async () => {
    greenboneChoiceStore.set({ enabled: false, changed_by: 'admin@acme.example', changed_at: '2026-11-01T00:00:00.000Z' }) // an administrator turned it off
    renderApp('/exposure/xt-14')
    const drawer = await openScan()
    for (const name of ['Denial-of-service checks', 'Password guessing and default logins', 'Exploit checks that may change data']) expect(within(drawer).getByRole('switch', { name })).toBeEnabled()
    expect(await within(drawer).findByText(/OpenVAS is turned off for the whole box/)).toBeInTheDocument()
    expect(within(drawer).getByRole('switch', { name: 'OpenVAS for this target' })).toBeDisabled()
  })

  it('an operator reads the settings and starts the scan with them; nothing is saved', async () => {
    exposureTreeStore.update((l) => l.map((n) => (n.id === 'xt-14' ? { ...n, deep_settings: { ...base, speed: 'gentle' as const, skip_ports: [22, 80], logins: false } } : n)))
    renderApp('/exposure/xt-14', { role: 'operator' })
    const drawer = await openScan()
    expect(within(drawer).getByRole('switch', { name: 'Active web attacks' })).toBeDisabled()
    expect(within(drawer).getByRole('switch', { name: 'Password guessing and default logins' })).not.toBeChecked()
    expect(within(drawer).getByText('Requires Admin role')).toBeInTheDocument()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Speed and exclusions' })) // reading them needs no role
    expect(within(drawer).getByText('22')).toBeInTheDocument()
    expect(within(drawer).queryByRole('textbox', { name: 'Ports to skip' })).toBeNull()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Start scan' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(scanOf('xt-14')).toBeTruthy()
    expect(settingsOf('xt-14')?.updated_by).toBeNull()
  })
})
