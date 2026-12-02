// The system helper updates with Vedette (S-CORE-2): the mock run and what the Updates page shows for it.
// No real-clock wait: Date.now is moved past the host step instead of sleeping.
import { afterEach, describe, expect, it, vi } from 'vitest'
import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { toast } from 'sonner'
import { renderApp } from '@/test/render'
import { orgStore, sessionStore } from '@/mocks/stores'
import { collection } from '@/mocks/db'
import { hostScenario, RUN_STEP_MS, type HostOutcome } from './mocks'
import type { UpdateComponent, UpdatesState } from './types'

const realNow = Date.now
const later = () => vi.spyOn(Date, 'now').mockImplementation(() => realNow.call(Date) + RUN_STEP_MS + 1) // past the host step
afterEach(() => vi.restoreAllMocks())

const call = async (method: string, path = '', b?: unknown) => (await fetch(`${location.origin}/api/v1/core/updates${path}`, { method, headers: { 'Content-Type': 'application/json' }, body: b ? JSON.stringify(b) : undefined })).json() as Promise<UpdatesState>
const signIn = () => { orgStore.update((o) => ({ ...o, setup_complete: true })); sessionStore.set({ userId: 'u-admin' }) }
const version = (s: UpdatesState, id: string) => s.components.find((c) => c.id === id)?.version
const helperRow = () => within(screen.getByRole('table', { name: 'Versions in use' })).getByRole('row', { name: /System helper/ })

const REVERTED = 'The new system helper 1.0.1 did not start correctly, so the box went back to 1.0.0 by itself. Nothing else was changed.'
const HALF_WAY = 'The system helper update stopped half way and could not be undone. Vedette keeps running; follow the runbook section "vedette-host self-update stopped half way".'
// [code, end, the story's sentence]; the mock's helper is 1.0.1, 0.1.10 for the older one, 1.0.1-test.1 for the test build
const ENDS: [HostOutcome, 'reverted' | 'failed', string][] = [
  ['self_update_unhealthy', 'reverted', REVERTED],
  ['install_failed', 'reverted', REVERTED],
  ['signature_invalid', 'failed', 'The system helper in this update is not signed by the Vedette release key. Nothing was installed.'],
  ['checksum_mismatch', 'failed', 'The downloaded system helper does not match the signed release. Nothing was installed.'],
  ['downgrade_not_allowed', 'failed', 'System helper 0.1.10 is older than the one running (1.0.0). The helper is never taken back by an update.'],
  ['test_version_refused', 'failed', '1.0.1-test.1 is a test build. It is never installed on a real box.'],
  ['dependencies_unavailable', 'failed', "The new system helper needs operating system packages that the box's package sources do not offer. Nothing was installed."],
  ['dpkg_locked', 'failed', 'The box is installing operating system packages. Try again in a few minutes.'],
  ['rollback_failed', 'failed', HALF_WAY],
  ['self_update_interrupted', 'failed', HALF_WAY],
  ['host_too_old', 'failed', "This box's system helper (1.0.0) is too old to update itself. Run install.sh of release 1.0.1 on the box (it upgrades the helper and keeps your data), then apply again."],
  ['current_package_missing', 'failed', 'Updating the system helper to 1.0.1 failed: the box has no copy of the running helper to go back to, so it was not updated. Run install.sh of release 1.0.1 on the box (it keeps your data), then apply again.'],
  ['host_download_failed', 'failed', 'Updating the system helper to 1.0.1 failed: its package could not be downloaded. Check that the box can reach github.com over HTTPS, then apply again.'],
]

describe('core: system helper update (S-CORE-2)', () => {
  it('the release says it includes the helper; the System helper row has its version and sentence, and no Rollback', async () => {
    renderApp('/settings/updates')
    expect(await screen.findByText('Includes system helper 1.0.1.')).toBeInTheDocument()
    const row = helperRow()
    expect(row).toHaveTextContent('1.0.0')
    expect(within(row).getByText('Updated together with Vedette.')).toBeVisible()
    // The rollback detail sits behind the row's ⓘ (#824); the ⓘ is the row's only button: no Apply of its own, no Rollback.
    expect(within(row).getByRole('button', { name: 'About System helper' })).toHaveAccessibleDescription('If a new version does not start, the box goes back to the one before by itself.')
    expect(within(row).getAllByRole('button')).toHaveLength(1)
  })

  it('while the helper updates: step 1 is the helper with its sentence, Apply and Rollback are off', async () => {
    signIn()
    expect((await call('POST', '/apply', { component: 'software' })).run?.steps).toEqual(['host', 'download', 'restart', 'start'])
    renderApp('/settings/updates')
    expect(await screen.findAllByText('Step 1 of 4: update the system helper')).not.toHaveLength(0)
    expect(screen.getAllByText('Updating the system helper. Vedette keeps running; settings that need the helper cannot be changed until this step ends.')).not.toHaveLength(0)
    for (const b of screen.getAllByRole('button', { name: /^Back to .*Vedette software/ })) expect(b).toBeDisabled()
    expect(within(helperRow()).getAllByRole('button').map((b) => b.getAttribute('aria-label'))).toEqual(['About System helper']) // only the ⓘ
  })

  it('success: the helper is on the new version, history has a host row, the run goes on to the images', async () => {
    signIn()
    await call('POST', '/apply', { component: 'software' })
    later()
    const s = await call('GET')
    expect(s.run).toMatchObject({ status: 'running', step: 'download' })
    expect(version(s, 'host')).toBe('1.0.1')
    expect(s.components.find((c) => c.id === 'host')?.previous).toBeNull()
    expect(s.history[0]).toMatchObject({ component: 'host', from: '1.0.0', to: '1.0.1', action: 'update' })
    expect(s.available[0]?.host_version).toBeUndefined()
  })

  it('a software rollback never has a host step, even when a newer helper is offered', async () => {
    signIn()
    expect((await call('POST', '/rollback', { component: 'software' })).run?.steps).toEqual(['start', 'restart'])
  })

  it('no newer helper in the release: no "Includes system helper", no host step', async () => {
    hostScenario.set({ code: null, version: '1.0.0' })
    signIn()
    expect((await call('GET')).available[0]?.host_version).toBeUndefined()
    expect((await call('POST', '/apply', { component: 'software' })).run?.steps).toEqual(['download', 'restart', 'start'])
  })

  it('a container-only install (no helper row, criterion g): no System helper row, no "Includes system helper", no host step', async () => {
    signIn()
    await call('GET') // seeds the table
    collection<{ components: UpdateComponent[] }>('core_updates', () => ({ components: [] })).update((s) => ({ ...s, components: s.components.filter((c) => c.id !== 'host') }))
    expect((await call('GET')).available[0]?.host_version).toBeUndefined()
    renderApp('/settings/updates')
    await screen.findByRole('table', { name: 'Versions in use' })
    expect(screen.queryByText('System helper')).toBeNull()
    expect(screen.queryByText(/Includes system helper/)).toBeNull()
    expect((await call('POST', '/apply', { component: 'software' })).run?.steps).toEqual(['download', 'restart', 'start'])
  })

  it('host_too_old ends at once and is still announced: a toast and an alert (criterion h)', async () => {
    const error = vi.spyOn(toast, 'error')
    hostScenario.set({ code: 'host_too_old', version: null })
    renderApp('/settings/updates')
    const u = userEvent.setup()
    await u.click(await screen.findByRole('button', { name: 'Update Vedette software' }))
    await u.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /^Update to / })) // the confirm step
    const why = "This box's system helper (1.0.0) is too old to update itself. Run install.sh of release 1.0.1 on the box (it upgrades the helper and keeps your data), then apply again."
    expect(await screen.findByText(why, { selector: '[role="alert"]' })).toBeInTheDocument()
    expect(error).toHaveBeenCalledWith(why)
  })

  it.each(ENDS)('%s: the run ends %s with the story sentence; the helper and the images are unchanged', async (code, end, sentence) => {
    hostScenario.set({ code, version: null })
    signIn()
    await call('POST', '/apply', { component: 'software' })
    later()
    const s = await call('GET')
    expect(s.run).toMatchObject({ status: end, step: null, error: sentence })
    expect(s.run?.steps[0]).toBe('host')
    expect([version(s, 'host'), version(s, 'software')]).toEqual(['1.0.0', '1.0.0'])
    expect(s.history.some((h) => h.component === 'host')).toBe(false)
    renderApp('/settings/updates')
    expect(await screen.findAllByText(sentence)).not.toHaveLength(0)
  })
})
