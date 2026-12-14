// A run's page lists every step of the scan in order, each with its state and, when it did not simply finish, why; its breadcrumb and
// the menu lead back to what the run is about (the target's Scans tab, the device), or to Scans › Runs when opened there.
import { describe, expect, it, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { getResponse, http, HttpResponse } from 'msw'
import { handlers } from '@/mocks/handlers'
import { renderApp } from '@/test/render'

vi.setConfig({ testTimeout: 20_000 })
const T = { timeout: 5000 }

const stepsOf = async (title: string) => within(await screen.findByRole('list', { name: `Steps of ${title}` }, T)).getAllByRole('listitem')
const crumbs = () => within(screen.getByRole('navigation', { name: 'Breadcrumb' })).getAllByRole('link').map((a) => [a.textContent, a.getAttribute('href')])
/** The menu entry the sidebar marks as the current place. */
const current = () => [...document.querySelectorAll('nav a.nav-current')].map((a) => a.textContent?.trim() ?? '')

describe('the steps of a run', () => {
  it('a deep scan that runs lists every step in order: what each found, and OpenVAS running with where it is', async () => {
    renderApp('/runs/run-x14-3')
    const items = await stepsOf('Scan of 198.51.100.2')
    expect(items.map((li) => li.querySelector('.text-sm')?.textContent?.replace(/^\w[\w ]*: /, ''))).toEqual([
      'Check ownership, terms and safety rules', 'Common ports, web pages and certificates', 'Find open ports (every TCP port)',
      "Identify services and run nmap's scripts", 'Templates (nuclei)', 'Passive web scan (ZAP)', 'Compare with exploited CVEs and save the results', 'OpenVAS',
    ])
    expect(within(items[0]!).getByText('Done:')).toHaveClass('sr-only') // done is a check mark, said to a screen reader
    expect(within(items[4]!).getByText(/3 ports were not scanned, over the limit of 40 jobs a scan/)).toBeInTheDocument()
    expect(within(items[7]!).getAllByText(/Running/).length).toBeGreaterThan(0)
    expect(within(items[7]!).getByText('41%')).toBeInTheDocument()
    expect(screen.getByText('7 of 8 steps')).toBeInTheDocument() // the run's own line while it runs
    // the log has a line for each start and end, not one "Started"
    expect(screen.getByText(/Log \(\d+ lines\)/).textContent).not.toBe('Log (1 line)')
  })

  it('a finished scan shows the step that failed and the one skipped, each with why, and the one that ended with a problem', async () => {
    renderApp('/runs/run-x14-2')
    const items = await stepsOf('Scan of 198.51.100.2')
    expect(within(items[4]!).getAllByText(/Partly done/).length).toBeGreaterThan(0)
    expect(within(items[4]!).getByText(/port 9443 stopped answering/)).toHaveClass('text-warn')
    expect(within(items[5]!).getAllByText(/Skipped/).length).toBeGreaterThan(0)
    expect(within(items[5]!).getByText(/its image is being downloaded/)).toBeInTheDocument()
    expect(within(items[7]!).getAllByText(/Failed/).length).toBeGreaterThan(0)
    expect(within(items[7]!).getByText(/OpenVAS did not finish within 90 minutes/)).toHaveClass('text-danger')
    // a step that did not run is never counted as finished: 7 of the 8 ran, the skipped one says why
    expect(screen.getByText('7 of 8 steps ran · 3 steps did not run · 1 failed · 1 partly done')).toBeInTheDocument()
  })

  it('a run that ended with a step that never ran is partly done, names that step once and lets the step say why', async () => {
    renderApp('/runs/run-m8')
    const items = await stepsOf('LAN sweep of 192.168.10.0/24, 192.168.20.0/24, 10.20.0.0/22')
    // the header names the step; the why is said once, on the step (its cause label and the box's sentence)
    expect(screen.getByText('2 of 3 steps ran · 1 step did not run: 10.20.0.0/22')).toBeInTheDocument()
    expect(screen.queryByText(/^Partly done: 1 step did not run/)).toBeNull()
    expect(screen.getAllByText('Partly done').find((el) => !el.classList.contains('sr-only'))).toBeDefined()
    expect(within(items[2]!).getByText('Out of time')).toBeInTheDocument()
    expect(within(items[2]!).getByText('Not finished: the time allowed for the run ran out.')).toBeInTheDocument()
    // the skipped range shows no "1,022 of 1,022": it counted nothing
    expect(within(items[2]!).queryByText(/of 1,022/)).toBeNull()
    expect(within(items[2]!).getAllByText(/Skipped/).length).toBeGreaterThan(0)
  })

  it('a domain\'s deep scan has a step per address it scanned and one for the addresses left for the next scans', async () => {
    renderApp('/runs/run-x11-2')
    const items = await stepsOf('Scan of example.com')
    expect(within(items[2]!).getByText(/Deep scan of 203.0.113.20/)).toBeInTheDocument()
    expect(within(items[3]!).getByText(/nmap did not finish on this address/)).toBeInTheDocument()
    expect(within(items[4]!).getByText(/2 addresses wait for the next scans/)).toBeInTheDocument()
    expect(within(items[9]!).getByText(/OpenVAS is off/)).toBeInTheDocument()
  })

  it('a step the run\'s settings left out names those settings and where to change them, not the box\'s "nothing to do"; the page lists it quietly', async () => {
    renderApp('/runs/run-x11-2')
    const items = await stepsOf('Scan of example.com')
    const left = items[7]!
    expect(within(left).getByText('Left out')).toBeInTheDocument()
    expect(within(left).getByText(/Turned off in this target's automatic scan settings/)).toBeInTheDocument()
    expect(within(left).queryByText(/there was nothing for this step to do/)).toBeNull()
    // an automatic run: the link goes to the Automatic scans card of the target
    expect(await within(left).findByRole('link', { name: 'Change the automatic scan settings' }, T)).toHaveAttribute('href', '/exposure/xt-11?tab=scans#auto-scan')
    // a step left out for another reason keeps the box's sentence and has no such link
    expect(within(items[9]!).queryByRole('link', { name: /scan settings/ })).toBeNull()
    // the steps line counts only what should have run; the left-out step is named in its own quiet line
    expect(screen.getByText('Left out by this scan\'s settings: Active web scan (ZAP)')).toBeInTheDocument()
    expect(screen.getByText(/^7 of 7 steps ran/)).toBeInTheDocument()
    // the report names the set the run used
    expect(await screen.findByText(/Scan ended .* · Automatic settings/, undefined, T)).toBeInTheDocument()
  })
})

describe('where a run belongs', () => {
  it('a public scan\'s run leads back to its target\'s Scans tab and keeps External exposure lit', async () => {
    renderApp('/runs/run-x14-3')
    await stepsOf('Scan of 198.51.100.2')
    expect(crumbs()).toEqual([['External exposure', '/exposure'], ['198.51.100.2', '/exposure/xt-14'], ['Scans', '/exposure/xt-14?tab=scans']])
    expect(current()).toContain('External exposure')
    expect(current()).not.toContain('Settings')
  })

  it('a device check\'s run leads back to the device', async () => {
    renderApp('/runs/run-m2')
    expect(await screen.findByRole('heading', { level: 1, name: 'Check NAS-PHOTOS' }, T)).toBeInTheDocument()
    expect(crumbs()).toEqual([['Devices', '/devices'], ['NAS-PHOTOS', '/devices/a-nas02']])
    expect(current()).toContain('Devices')
  })

  it('a run opened from Scans › Runs leads back there; a run about no one subject does too', async () => {
    const v = renderApp('/runs/run-x14-3?from=scans')
    await stepsOf('Scan of 198.51.100.2')
    expect(crumbs()).toEqual([['Scans', '/scans'], ['Runs', '/scans?tab=runs']])
    expect(current()).toContain('Scans')
    v.unmount()
    // a link made while the page was Settings › Scanning leads to the same place
    renderApp('/runs/run-x14-3?from=settings')
    await stepsOf('Scan of 198.51.100.2')
    expect(crumbs()).toEqual([['Scans', '/scans'], ['Runs', '/scans?tab=runs']])
  })

  it('a LAN sweep, about no one subject, belongs to Scans › Runs', async () => {
    renderApp('/runs/run-m1')
    expect(await screen.findByRole('heading', { level: 1, name: 'LAN sweep of 192.0.2.0/24, 10.20.0.0/16' }, T)).toBeInTheDocument()
    expect(crumbs()).toEqual([['Scans', '/scans'], ['Runs', '/scans?tab=runs']])
  })
})

describe('a target\'s Scans tab', () => {
  it('lists the scans only; a scan\'s report leads its run page, its steps fold below it (#1516)', async () => {
    renderApp('/exposure/xt-14?tab=scans')
    const table = await screen.findByRole('table', { name: /^Scans of / }, T)
    // each scan says which settings it used: the schedule's runs the automatic ones, a person's scan the manual ones
    expect(within(table).getAllByText('Manual settings').length).toBeGreaterThan(0)
    expect(within(table).getAllByText('Automatic settings').length).toBeGreaterThan(0)
    expect(screen.queryByRole('heading', { level: 3, name: /^Latest scan/ })).toBeNull()
    expect(screen.queryByRole('list', { name: /^Steps of the scan of / })).toBeNull()
    renderApp('/runs/run-x14-2')
    expect(await screen.findByRole('heading', { level: 2, name: 'Report' }, T)).toBeInTheDocument()
    // this scan ended partly done: the report says so first, with why, never as a clean result
    const note = screen.getByRole('note')
    expect(note).toHaveTextContent(/^Partly done: this scan did not check everything/)
    expect(note).toHaveTextContent('OpenVAS did not finish within 90 minutes')
    const steps = (await screen.findByText('Steps (8)', {}, T)).closest('details')!
    expect(steps).not.toHaveAttribute('open')
    await userEvent.click(within(steps).getByText('Steps (8)'))
    expect(steps).toHaveAttribute('open')
    expect(within(steps).getAllByRole('listitem').length).toBeGreaterThan(1)
  })
})

describe('a step\'s reason and note', () => {
  it('a note that only repeats the box\'s reason is shown once', async () => {
    const { server } = await import('@/test/server')
    server.use(http.get('*/api/v1/runs/run-m8', async ({ request }) => {
      const r = await (await getResponse(handlers, request.clone()))!.json()
      const steps = r.steps.map((s: { seq: number }) => s.seq === 3 ? { ...s, cause: 'not_reached', reason: 'Not reached: the run ended before this step.', note: 'Not reached: the run ended before this step.' } : s)
      return HttpResponse.json({ ...r, steps })
    }))
    renderApp('/runs/run-m8')
    expect(await screen.findAllByText('Not reached: the run ended before this step.', undefined, { timeout: 4000 })).toHaveLength(1)
  })
})
