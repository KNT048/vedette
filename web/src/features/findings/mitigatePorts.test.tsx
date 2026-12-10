// Mitigated asks which ports the measure closes (S-MIT-1): the Close dialog lists the open TCP ports the software of the findings answers
// on, all ticked; the person unticks the ones still open on purpose. The request names the ticked ones, and the result says what Vedette
// watches: "Vedette will tell you if port 22 answers again", or any scan of the software when none is ticked or known.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import type { FindingRecord } from '@/mocks/seed/findings'
import { records, unhandled } from './modelMocks'

const T = { timeout: 8000 }
const AT = '2026-12-01T08:00:00.000Z'

/** An open finding of software `name` on SW-ACCESS (the mock reads Junos OS on 22 and 443, OpenSSH on 22, Acme Agent on none). */
function finding(n: number, name: string): FindingRecord {
  return {
    id: `fv-mp-${n}`, asset_id: 'a-sw02', cve: `CVE-2026-1501${n}`, software: { id: `s-mp-${n}`, name, version: '1.0' },
    verified: 'device', basis: 'device_version', verified_by: null, verified_at: AT,
    fix: { key: `mp|${n}`, kind: 'unknown', product: name, version: null, ref: null, url: null },
    ...unhandled, layer: 5, urgency_at: AT, reasons: [], internet: null, first_seen: AT, last_seen: AT, reopened: null, events: [], other_hardware: null,
  }
}

/** The bodies of POST /findings/handle sent while it listens. */
function handleBodies() {
  const sent: Promise<Record<string, unknown>>[] = []
  const on = ({ request }: { request: Request }) => { if (request.method === 'POST' && new URL(request.url).pathname.endsWith('/findings/handle')) sent.push(request.clone().json()) }
  server.events.on('request:start', on)
  return { all: () => Promise.all(sent), stop: () => server.events.removeListener('request:start', on) }
}

async function mitigate(id: string) {
  renderApp(`/findings/${id}`)
  await userEvent.click((await screen.findAllByRole('button', { name: 'Close…' }, T))[0]!)
  const dlg = await screen.findByRole('dialog', {}, T)
  await userEvent.click(within(dlg).getByRole('radio', { name: /Mitigated/ }))
  await userEvent.type(within(dlg).getByLabelText(/What blocks the attack/), 'Web admin closed on the firewall')
  return dlg
}

describe('Mitigated: the ports the measure closes', () => {
  it('lists the open ports, all ticked; the ones kept go with the request and the result names them', async () => {
    records.update((l) => [...l, finding(1, 'Junos OS')])
    const dlg = await mitigate('fv-mp-1')
    const group = await within(dlg).findByRole('group', { name: 'Ports the measure closes' }, T)
    const p22 = within(group).getByRole('checkbox', { name: /Port 22/ }), p443 = within(group).getByRole('checkbox', { name: /Port 443/ })
    expect(p22).toBeChecked()
    expect(p443).toBeChecked()
    await userEvent.click(p22) // SSH stays open on purpose: only the web admin is closed
    const sent = handleBodies()
    try {
      await userEvent.click(within(dlg).getByRole('button', { name: /^Close finding|^Mark/ }))
      expect(await screen.findByText(/Vedette will tell you if port 443 answers again\.$/, {}, T)).toBeInTheDocument()
      expect(await sent.all()).toEqual([expect.objectContaining({ resolution: 'mitigated', ports: [443] })])
    } finally { sent.stop() }
  })

  it('none ticked: any scan that sees the software counts, and the result says so', async () => {
    records.update((l) => [...l, finding(2, 'Junos OS')])
    const dlg = await mitigate('fv-mp-2')
    const group = await within(dlg).findByRole('group', { name: 'Ports the measure closes' }, T)
    for (const c of within(group).getAllByRole('checkbox')) await userEvent.click(c)
    const sent = handleBodies()
    try {
      await userEvent.click(within(dlg).getByRole('button', { name: /^Close finding|^Mark/ }))
      expect(await screen.findByText(/Vedette will tell you if a network scan sees the software again\.$/, {}, T)).toBeInTheDocument()
      expect(await sent.all()).toEqual([expect.objectContaining({ resolution: 'mitigated', ports: [] })])
    } finally { sent.stop() }
  })

  it('no open port known: says so, sends no ports, and the result names any scan', async () => {
    records.update((l) => [...l, finding(3, 'Acme Agent')])
    const dlg = await mitigate('fv-mp-3')
    expect(await within(dlg).findByText('No open port of this software is known: Vedette tells you if any scan sees it again.', {}, T)).toBeInTheDocument()
    const sent = handleBodies()
    try {
      await userEvent.click(within(dlg).getByRole('button', { name: /^Close finding|^Mark/ }))
      expect(await screen.findByText(/Vedette will tell you if a network scan sees the software again\.$/, {}, T)).toBeInTheDocument()
      const [b] = await sent.all()
      expect(b).not.toHaveProperty('ports')
    } finally { sent.stop() }
  })
})
