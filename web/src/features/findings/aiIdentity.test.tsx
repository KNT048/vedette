// A finding opened through the AI's identification of its software (no standard data names the program) says "Identified by AI as
// <title>", with the AI's reason and model behind the info icon, and a person's "Not this product" closes it in one click. One its
// package metadata identified can also be confirmed for its line ("Confirm product"), and the confirmation undone. One another Vedette
// box's AI identified, shared through the signed community feed, says so.
import { describe, expect, it } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { records } from './modelMocks'
import { AiIdentityBadge } from './Possible'

const T = { timeout: 8000 }

describe('Identified by AI', () => {
  it('says which product the AI chose, why, and closes on Not this product', async () => {
    renderApp('/findings/fv-pc01-ptracer-1?tab=evidence')
    const badge = await screen.findByTestId('ai-identity', {}, T)
    expect(badge).toHaveTextContent('Identified by AI as Cisco Packet Tracer')
    await userEvent.click(within(badge).getByRole('button', { name: /How your AI identified this software/ }))
    expect((await screen.findAllByText(/cisco:packet_tracer/, {}, T)).length).toBeGreaterThan(0)
    expect(screen.getAllByText(/The AI: The publisher is Cisco/).length).toBeGreaterThan(0)
    await userEvent.keyboard('{Escape}')
    await userEvent.click(screen.getByRole('button', { name: 'Cisco Packet Tracer is not this software' }))
    await waitFor(() => expect(records.get().find((r) => r.id === 'fv-pc01-ptracer-1')?.state).toBe('handled'), T)
    expect(records.get().find((r) => r.id === 'fv-pc01-ptracer-1')?.resolved_by).not.toBe('system') // the person's close, not Vedette's
    expect(await screen.findByText(/^Noted: this software is not Cisco Packet Tracer\. Vedette never offers that product for it again\. \d+ findings? closed \(CVE-/, {}, T)).toBeInTheDocument()
  })

  it('a package its own metadata identified says so, with what it rests on, and no AI model', async () => {
    render(<AiIdentityBadge identity={{ method: 'metadata', title: 'acme widgetserver', vendor: 'acme', product: 'widgetserver',
      reason: "The package's maintainer address (acme.example) point at Acme Corp, whose CVE records name this product.", model: '', confirmed: null }} />)
    const badge = screen.getByTestId('metadata-identity')
    expect(badge).toHaveTextContent('Identified from package metadata as acme widgetserver')
    expect(screen.queryByTestId('ai-identity')).toBeNull()
    await userEvent.click(within(badge).getByRole('button', { name: /How Vedette identified this package/ }))
    expect((await screen.findAllByText(/maintainer address \(acme\.example\) point at Acme Corp/, {}, T)).length).toBeGreaterThan(0)
    expect(screen.getAllByText(/only ever opens findings, never closes one/).length).toBeGreaterThan(0)
  })

  it('another box\'s identification, shared through the signed feed, says so, with no reason or model of that box', async () => {
    render(<AiIdentityBadge identity={{ method: 'ai_shared', title: 'winscp', vendor: 'winscp', product: 'winscp', reason: '', model: '', confirmed: null }} />)
    const badge = screen.getByTestId('shared-identity')
    expect(badge).toHaveTextContent('Identified by AI on another Vedette box as winscp')
    expect(screen.queryByTestId('ai-identity')).toBeNull()
    await userEvent.click(within(badge).getByRole('button', { name: /How another box identified this software/ }))
    expect((await screen.findAllByText(/shared it through the signed community feed/, {}, T)).length).toBeGreaterThan(0)
    expect(screen.getAllByText(/Your AI's own answer replaces it/).length).toBeGreaterThan(0)
    expect(screen.queryByText(/The AI:/)).toBeNull()
  })

  it('a finding the AI did not identify has neither', async () => {
    renderApp('/findings/fv-pc01-java21-2')
    await screen.findByRole('heading', { level: 1 }, T)
    await waitFor(() => expect(screen.queryByTestId('ai-identity')).toBeNull(), T)
    expect(screen.queryByRole('button', { name: /is not this software/ })).toBeNull()
  })

  it('a person confirms the product its package metadata names for this line, and can undo it', async () => {
    const rec = () => records.get().find((r) => r.id === 'fv-web01-mongo-1')
    renderApp('/findings/fv-web01-mongo-1?tab=evidence')
    expect(await screen.findByTestId('metadata-identity', {}, T)).toHaveTextContent('Identified from package metadata as MongoDB Server')
    await userEvent.click(screen.getByRole('button', { name: 'MongoDB Server is this software on this device' }))
    await waitFor(() => expect(rec()?.identity?.confirmed?.by).toBeTruthy(), T)
    const badge = await screen.findByTestId('confirmed-identity', {}, T)
    expect(badge).toHaveTextContent(/Identified as MongoDB Server by /)
    expect(rec()?.state).toBe('open') // confirming changes how the line is read, not this finding
    expect(screen.getByRole('button', { name: 'MongoDB Server is not this software' })).toBeInTheDocument() // Not this product still wins
    await userEvent.click(screen.getByRole('button', { name: 'Undo: MongoDB Server is no longer confirmed for this software' }))
    await waitFor(() => expect(rec()?.identity?.confirmed).toBeNull(), T)
    expect(await screen.findByTestId('metadata-identity', {}, T)).toBeInTheDocument()
  })

  it('a confirmed product outlives a finding that closed: Undo and Not this product stay offered', async () => {
    records.update((all) => all.map((r) => r.id === 'fv-web01-mongo-1' ? { ...r, state: 'handled' as const, resolution: 'patched' as const, via: 'person' as const,
      resolved_by: 'it@example.com', resolved_at: '2026-11-30T10:00:00.000Z', identity: { ...r.identity!, confirmed: { by: 'it@example.com', at: '2026-11-29T10:00:00.000Z' } } } : r))
    renderApp('/findings/fv-web01-mongo-1?tab=evidence')
    expect(await screen.findByTestId('confirmed-identity', {}, T)).toHaveTextContent('Identified as MongoDB Server by it@example.com')
    expect(screen.getByRole('button', { name: 'MongoDB Server is not this software' })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Undo: MongoDB Server is no longer confirmed for this software' }))
    await waitFor(() => expect(records.get().find((r) => r.id === 'fv-web01-mongo-1')?.identity?.confirmed).toBeNull(), T)
    // not confirmed and closed: nothing left to take back on this finding
    await waitFor(() => expect(screen.queryByRole('button', { name: 'MongoDB Server is this software on this device' })).toBeNull(), T)
    expect(screen.queryByRole('button', { name: 'MongoDB Server is not this software' })).toBeNull()
  })

  it('the AI\'s identification has no Confirm product', async () => {
    renderApp('/findings/fv-pc01-ptracer-1?tab=evidence')
    await screen.findByTestId('ai-identity', {}, T)
    expect(screen.queryByRole('button', { name: /is this software on this device/ })).toBeNull()
  })
})
