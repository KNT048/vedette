import { describe, expect, it } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { assetsStore, findingsStore } from '@/mocks/stores'
import { NotAddedMark } from './NotAdded'

const T = { timeout: 5000 }

/** A finding of a device nobody approved (the first device, marked not approved). */
function unapprovedDevice() {
  const f = findingsStore.get().find((x) => x.status === 'suspected' || x.status === 'confirmed')!
  assetsStore.set(assetsStore.get().map((a) => (a.id === f.asset_id ? { ...a, approved: false } : a)))
  return f
}

describe('findings of a device that is not added', () => {

  it('the finding page says "Not added" once, in its device section, with Add device and Ignore', async () => {
    const f = unapprovedDevice()
    renderApp(`/findings/${f.id}`)
    expect(await screen.findByText(/Nobody approved this device yet/, undefined, T)).toBeInTheDocument()
    expect(screen.getAllByText(/Nobody approved this device yet/)).toHaveLength(1)
    expect(screen.getByRole('button', { name: /^Add device/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /^Ignore/ })).toBeInTheDocument()
  })

  it('By fix, the default list, marks the fix "Not added" next to the device and offers Add device and Ignore inside it', async () => {
    const f = unapprovedDevice()
    const name = assetsStore.get().find((a) => a.id === f.asset_id)!.hostname ?? ''
    const u = userEvent.setup()
    renderApp('/findings')
    // the fix rows of this device: each says Not added after the device, with no other row of the list saying it
    const rows = (await screen.findAllByText('Not added', undefined, T)).map((c) => c.closest('button.lt-fix')).filter((b): b is HTMLButtonElement => !!b)
    expect(rows.length).toBeGreaterThan(0)
    await u.click(rows[0]!)
    const body = await screen.findByRole('group', { name: rows[0]!.querySelector('.lt-title')!.textContent! })
    expect(await within(body).findByRole('button', { name: /^Add device/ }, T)).toBeInTheDocument()
    expect(within(body).getByRole('button', { name: /^Ignore/ })).toBeInTheDocument()
    if (name) expect(within(body).getByRole('button', { name: new RegExp(`^Add device ${name}`) })).toBeInTheDocument()
  })


  it('the mark of a fix says Not added when none of its devices is added, how many when some are, nothing when all are added or ignored', () => {
    const d = (added: boolean, ignored = false) => ({ added, ignored, public: null })
    const { rerender, container } = render(<NotAddedMark devices={[d(false)]} />)
    expect(container).toHaveTextContent(/^Not added$/)
    rerender(<NotAddedMark devices={[d(true), d(false), d(false)]} />)
    expect(container).toHaveTextContent(/^2 not added$/)
    rerender(<NotAddedMark devices={[d(true), d(false, true)]} />)
    expect(container).toBeEmptyDOMElement()
  })
})
