import { screen, waitFor, within } from '@testing-library/react'
import { http } from 'msw'
import { describe, expect, it } from 'vitest'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'

// What arrives late never moves what the person already reads.
const hold = (path: string) => {
  let open!: () => void
  const gate = new Promise<void>((r) => { open = r })
  // no answer of its own: the request goes on to the next handler, the sample data's
  server.use(http.get(`*/api/v1${path}`, async () => { await gate; return undefined }))
  return open
}
const before = (a: Element, b: Element) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING)

describe('the search page', () => {
  it('waits a moment for the devices, which come first', async () => {
    const open = hold('/inventory/devices')
    renderApp('/lookup?q=windows')
    expect(await screen.findByText('Searching the exploited list')).toBeInTheDocument()
    expect(document.getElementById('lookup-vulns')).toBeNull()
    open()
    await waitFor(() => expect(document.getElementById('lookup-devices')).not.toBeNull())
    await waitFor(() => expect(document.getElementById('lookup-vulns')).not.toBeNull())
    expect(before(document.getElementById('lookup-devices')!, document.getElementById('lookup-vulns')!)).toBe(true)
  })

  it('devices later than that go under the answer already drawn', async () => {
    const open = hold('/inventory/devices')
    renderApp('/lookup?q=windows')
    await waitFor(() => expect(document.getElementById('lookup-vulns')).not.toBeNull(), { timeout: 5000 })
    expect(document.getElementById('lookup-devices')).toBeNull()
    open()
    await waitFor(() => expect(document.getElementById('lookup-devices')).not.toBeNull())
    expect(before(document.getElementById('lookup-vulns')!, document.getElementById('lookup-devices')!)).toBe(true)
  })
})

describe('the CVE page', () => {
  it('holds the place of your devices\' fix while it is read, and claims nothing', async () => {
    const open = hold('/findings/devices')
    renderApp('/cve/CVE-2022-27593')
    const todo = (await screen.findByRole('heading', { name: 'What to do' })).closest('section')!
    expect(await within(todo).findByRole('status')).toBeInTheDocument()
    expect(within(todo).queryByText(/Your NAS-PHOTOS/)).toBeNull()
    open()
    expect(await within(todo).findByText(/Your NAS-PHOTOS/)).toBeInTheDocument()
    expect(within(todo).queryByRole('status')).toBeNull()
  })
})

describe('the finding page', () => {
  it('is drawn without its view when that is late', async () => {
    const open = hold('/findings/f-1/view')
    renderApp('/findings/f-1')
    expect(await screen.findByRole('tab', { name: 'Summary' }, { timeout: 5000 })).toBeInTheDocument()
    open()
  })
})
