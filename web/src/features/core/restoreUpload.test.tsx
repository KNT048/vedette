// Restore from a backup file on a new box, the decryption key kept apart, and the list read again after a restore (S-CORE-1).
import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, renderHook, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { MOCK_SETUP_CODE, mockSealed } from './mocks'
import { useRestoreRun } from './api'
import type { RestoreRun } from './types'

const user = () => userEvent.setup()
const gzip = () => new File([new Uint8Array([0x1f, 0x8b, 8, 0, 0, 0, 0, 0])], 'vedette-backup-2026-11-01.tar.gz', { type: 'application/gzip' })

/** The restore is offered on the Account step, after the terms of use were ticked on the first. */
async function openRestore(u: ReturnType<typeof user>) {
  renderApp('/setup', { role: null, setupComplete: false })
  await u.click(await screen.findByRole('checkbox', { name: 'I have read, understood and agree to the terms of use' }))
  await u.click(screen.getByRole('button', { name: 'Continue' }))
  await u.click(await screen.findByRole('button', { name: 'Restore from a backup' }))
}

async function checkBackup(u: ReturnType<typeof user>) {
  await openRestore(u)
  await u.type(screen.getByLabelText('Setup code'), MOCK_SETUP_CODE)
  await u.upload(screen.getByLabelText('Backup file'), gzip())
}

describe('first-run restore from a backup file', () => {
  it('without the key: says what is lost before Restore, which waits for "I understand", then sends to sign in', async () => {
    const u = user()
    await checkBackup(u)
    expect(screen.getByText('Without the decryption key:')).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Check the backup' }))
    const held = await screen.findByLabelText('What the backup holds')
    within(held).getByText(/Backup of Acme Manufacturing/)
    within(held).getByText('6 saved secrets will be lost and must be entered again.')
    within(held).getByText('1 users sign in with two-step and will not be able to sign in.')
    const restore = screen.getByRole('button', { name: 'Restore' })
    expect(restore).toBeDisabled()
    await u.click(within(held).getByLabelText(/I understand/))
    await u.click(restore)
    await screen.findByText(/Your data is back/)
    expect(screen.getByRole('button', { name: 'Go to sign in' })).toBeInTheDocument()
  })

  it('with the key: no loss to confirm; a file that is not a key is refused next to its field', async () => {
    const u = user()
    await checkBackup(u)
    await u.upload(screen.getByLabelText('Decryption key file (optional)'), new File([new Uint8Array(5)], 'notakey.key'))
    expect(screen.queryByText('Without the decryption key:')).toBeNull()
    await u.click(screen.getByRole('button', { name: 'Check the backup' }))
    await screen.findByText(/Backup of Acme Manufacturing/)
    expect(screen.queryByLabelText(/I understand/)).toBeNull()
    await u.click(screen.getByRole('button', { name: 'Restore' }))
    await screen.findByText(/not a Vedette decryption key file/)
    await u.upload(screen.getByLabelText('Decryption key file (optional)'), new File([new Uint8Array(32).fill(7)], 'vedette-key-2026-11-01.key'))
    await u.click(screen.getByRole('button', { name: 'Restore' }))
    await screen.findByText(/Your data is back/)
  })

  it('a backup with no saved secrets: the key file is not needed and not sent', async () => {
    const u = user()
    server.use(http.post('*/api/v1/core/setup/restore/upload', () => HttpResponse.json({ id: 'a'.repeat(32), created_at: '2026-11-01T08:30:00Z', org: 'Acme Manufacturing', users: 2, twofa_users: 0, admins_without_key: 2, secrets: 0 })))
    let sent: Record<string, unknown> = {}
    server.use(http.post('*/api/v1/core/setup/restore', async ({ request }) => { sent = await request.json() as Record<string, unknown>; return HttpResponse.json({ status: 'running', error: null }, { status: 202 }) }))
    await checkBackup(u)
    await u.upload(screen.getByLabelText('Decryption key file (optional)'), new File([new Uint8Array(32).fill(7)], 'vedette-key-2026-11-01.key'))
    await u.click(screen.getByRole('button', { name: 'Check the backup' }))
    await screen.findByText(/the key file is not needed: the box keeps its own key/)
    await u.click(screen.getByRole('button', { name: 'Restore' }))
    await waitFor(() => expect(sent.upload_id).toBe('a'.repeat(32)))
    expect(sent.key).toBeUndefined()
    expect(sent.accept_terms).toBe(true) // the box refuses a restore without it
  })

  it('a wrong setup code is said next to the code', async () => {
    const u = user()
    await openRestore(u)
    await u.type(screen.getByLabelText('Setup code'), 'nope')
    await u.upload(screen.getByLabelText('Backup file'), gzip())
    await u.click(screen.getByRole('button', { name: 'Check the backup' }))
    await screen.findByText(/The setup code is missing or wrong/)
  })
})

describe('first-run restore of a backup downloaded with a password', () => {
  const protectedFile = async (password: string) => new File([await mockSealed(password, '{}')], 'vedette-backup-2026-11-01-0830.tar.gz.age')

  it('asks for the password as soon as the file is chosen, sends it in a header (never the body or address), and a wrong one is said next to it', async () => {
    const u = user()
    const sent: { header: string | null; url: string }[] = []
    server.events.on('request:start', ({ request }) => { if (request.url.includes('/restore/upload')) sent.push({ header: request.headers.get('X-Backup-Password'), url: request.url }) })
    try {
      await openRestore(u)
      await u.type(screen.getByLabelText('Setup code'), MOCK_SETUP_CODE)
      expect(screen.queryByLabelText('Backup password')).toBeNull()
      await u.upload(screen.getByLabelText('Backup file'), await protectedFile('river lamp orbit cactus, Hà Nội'))
      const field = await screen.findByLabelText('Backup password')
      await u.click(screen.getByRole('button', { name: 'Check the backup' }))
      expect(screen.getByText('Enter the backup password.')).toBeInTheDocument()
      expect(sent).toHaveLength(0)
      await u.type(field, 'not the password')
      await u.click(screen.getByRole('button', { name: 'Check the backup' }))
      expect(await screen.findByText(/The backup password is wrong/)).toBeInTheDocument()
      expect(field).toHaveAttribute('aria-invalid', 'true')
      await u.clear(field)
      await u.type(field, 'river lamp orbit cactus, Hà Nội')
      await u.click(screen.getByRole('button', { name: 'Check the backup' }))
      await screen.findByText(/Backup of Acme Manufacturing/)
      const last = sent.at(-1)!
      expect(new TextDecoder().decode(Uint8Array.from(atob(last.header!), (c) => c.charCodeAt(0)))).toBe('river lamp orbit cactus, Hà Nội')
      expect(last.url).not.toContain('cactus')
    } finally { server.events.removeAllListeners() }
  })

  it('the key travels inside: no key file is asked for, nothing is lost, and Restore sends neither a key nor a confirmation', async () => {
    const u = user()
    let sent: Record<string, unknown> = {}
    server.use(http.post('*/api/v1/core/setup/restore', async ({ request }) => { sent = await request.json() as Record<string, unknown>; return HttpResponse.json({ status: 'running', error: null }, { status: 202 }) }))
    await openRestore(u)
    await u.type(screen.getByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.upload(screen.getByLabelText('Backup file'), await protectedFile('river lamp orbit cactus'))
    await u.type(await screen.findByLabelText('Backup password'), 'river lamp orbit cactus')
    expect(screen.queryByLabelText('Decryption key file (optional)')).toBeNull()
    expect(screen.queryByText('Without the decryption key:')).toBeNull()
    expect(screen.getByText('A backup downloaded with a password carries its decryption key, so no key file is needed.')).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Check the backup' }))
    const held = await screen.findByLabelText('What the backup holds')
    within(held).getByText('The decryption key is inside this backup: the saved secrets and two-step sign-in come back with it.')
    expect(within(held).queryByText(/will be lost/)).toBeNull()
    expect(screen.queryByLabelText(/I understand/)).toBeNull()
    await u.click(screen.getByRole('button', { name: 'Restore' }))
    await waitFor(() => expect(sent.upload_id).toMatch(/^[0-9a-f]{32}$/))
    expect(sent.key).toBeUndefined()
    expect(sent.confirm_without_key).toBeUndefined()
  })

  it('a protected file without the key inside (key_included false): the key file and what is lost come back after the check', async () => {
    const u = user()
    server.use(http.post('*/api/v1/core/setup/restore/upload', () => HttpResponse.json({ id: 'b'.repeat(32), created_at: '2026-11-01T08:30:00Z', org: 'Acme Manufacturing', users: 2, twofa_users: 1, admins_without_key: 1, secrets: 3, key_included: false })))
    await openRestore(u)
    await u.type(screen.getByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.upload(screen.getByLabelText('Backup file'), await protectedFile('river lamp orbit cactus'))
    await u.type(await screen.findByLabelText('Backup password'), 'river lamp orbit cactus')
    await u.click(screen.getByRole('button', { name: 'Check the backup' }))
    const held = await screen.findByLabelText('What the backup holds')
    within(held).getByText('3 saved secrets will be lost and must be entered again.')
    expect(screen.getByLabelText('Decryption key file (optional)')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Restore' })).toBeDisabled()
  })

  it('a plain backup asks for no password; when the box says one is needed, the field appears with its sentence', async () => {
    const u = user()
    await checkBackup(u)
    expect(screen.queryByLabelText('Backup password')).toBeNull()
    server.use(http.post('*/api/v1/core/setup/restore/upload', () => HttpResponse.json({ error: { code: 'backup_password_required', message: 'This backup is protected with a password. Enter the password that was set when it was downloaded.' } }, { status: 409 })))
    await u.click(screen.getByRole('button', { name: 'Check the backup' }))
    expect(await screen.findByLabelText('Backup password')).toHaveAccessibleDescription(/This backup is protected with a password/)
  })
})

describe('Settings → Data: the decryption key kept apart (A13-2)', () => {
  afterEach(() => vi.restoreAllMocks())
  it('says what the backup cannot restore without the key, and downloads the key behind the password', async () => {
    const u = user()
    renderApp('/settings/data')
    await screen.findByText('Keep the decryption key apart')
    expect(screen.getByText(/not the saved secrets/)).toBeInTheDocument()
    URL.createObjectURL = vi.fn(() => 'blob:x'); URL.revokeObjectURL = vi.fn()
    let saved = ''
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { saved = this.download })
    await u.click(screen.getByRole('button', { name: 'Download decryption key' }))
    const dlg = await screen.findByRole('dialog', { name: 'Download the decryption key?' })
    await u.type(within(dlg).getByLabelText('Your current password'), 'wrong')
    await u.click(within(dlg).getByRole('button', { name: 'Download' }))
    await within(dlg).findByText(/Wrong password/)
    expect(saved).toBe('')
    await u.clear(within(dlg).getByLabelText('Your current password'))
    await u.type(within(dlg).getByLabelText('Your current password'), 'vedette-demo')
    await u.click(within(dlg).getByRole('button', { name: 'Download' }))
    await waitFor(() => expect(saved).toMatch(/^vedette-key-\d{4}-\d{2}-\d{2}\.key$/))
  })
})

describe('A13-1: the list of backups is read again when a restore ends', () => {
  it('a run seen running and then ended invalidates the backups', async () => {
    const run = (status: RestoreRun['status']): RestoreRun => ({ id: 'r1', backup_id: 'b', backup_created_at: '2026-11-01T00:00:00Z', status, started_at: '2026-11-14T00:00:00Z', finished_at: null, user: 'admin@acme.example', pre_restore_backup_id: null, error: null })
    let n = 0
    server.use(http.get('*/api/v1/core/data/restore/run', () => HttpResponse.json(run(n++ === 0 ? 'running' : 'done'))))
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    const { result } = renderHook(() => useRestoreRun(), { wrapper })
    await waitFor(() => expect(result.current.data?.status).toBe('running'))
    const spy = vi.spyOn(qc, 'invalidateQueries')
    await act(async () => { await result.current.refetch() })
    await waitFor(() => expect(result.current.data?.status).toBe('done'))
    expect(spy).toHaveBeenCalledWith({ queryKey: ['core', 'backups'] })
    qc.clear()
  })
})

describe('restore from a file on a set-up box (Settings, Data)', () => {
  const protectedFile = async (password: string) => new File([await mockSealed(password, '{}')], 'vedette-backup-2026-11-01-0830.tar.gz.age')

  async function openDialog(u: ReturnType<typeof user>) {
    renderApp('/settings/data')
    await u.click(await screen.findByRole('button', { name: 'Restore from a file' }))
    return screen.findByRole('dialog', { name: 'Restore from a backup file' })
  }

  it('a protected file: asks for its password, a wrong one changes nothing, the key inside needs no key file, and the restore is followed on the page', async () => {
    const u = user()
    let restores = 0
    server.events.on('request:start', ({ request }) => { if (new URL(request.url).pathname.endsWith('/core/data/restore/file')) restores++ })
    try {
      const dlg = await openDialog(u)
      await u.upload(within(dlg).getByLabelText('Backup file'), await protectedFile('right password'))
      const pw = await within(dlg).findByLabelText('Backup password')
      await u.type(pw, 'wrong password')
      await u.click(within(dlg).getByRole('button', { name: 'Check the file' }))
      await within(dlg).findByText(/The backup password is wrong/)
      expect(within(dlg).queryByLabelText('What the backup holds')).toBeNull()
      expect(restores).toBe(0)
      await u.clear(pw)
      await u.type(pw, 'right password')
      await u.click(within(dlg).getByRole('button', { name: 'Check the file' }))
      const held = await within(dlg).findByLabelText('What the backup holds')
      within(held).getByText(/Backup of Acme Manufacturing/)
      within(held).getByText(/The decryption key is inside this backup/)
      expect(within(dlg).queryByLabelText('Decryption key file (optional)')).toBeNull()
      within(dlg).getByText(/Everything written since then is replaced/)
      within(dlg).getByText(/keeps a copy of the data it has now/)
      const restore = within(dlg).getByRole('button', { name: 'Restore' })
      await u.click(restore)
      within(dlg).getByText('Enter your current password.')
      await u.type(within(dlg).getByLabelText('Your current password'), 'wrong')
      await u.click(within(dlg).getByLabelText(/I understand that data written since this backup is replaced/))
      await u.click(restore)
      await within(dlg).findByText(/Wrong password/)
      await u.clear(within(dlg).getByLabelText('Your current password'))
      await u.type(within(dlg).getByLabelText('Your current password'), 'vedette-demo')
      await u.click(restore)
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Restore from a backup file' })).toBeNull())
      await screen.findByText(/Restored the backup from/)
      expect(restores).toBe(2)
    } finally { server.events.removeAllListeners() }
  })

  it('a plain file of another box: says what is lost; Restore waits for that tick too and then confirms restoring without the key', async () => {
    const u = user()
    let sent: Record<string, unknown> | null = null
    server.events.on('request:start', async ({ request }) => { if (new URL(request.url).pathname.endsWith('/core/data/restore/file')) sent = await request.clone().json() as Record<string, unknown> })
    try {
      const dlg = await openDialog(u)
      expect(within(dlg).queryByLabelText('Backup password')).toBeNull()
      await u.upload(within(dlg).getByLabelText('Backup file'), gzip())
      await u.click(within(dlg).getByRole('button', { name: 'Check the file' }))
      const held = await within(dlg).findByLabelText('What the backup holds')
      within(held).getByText('6 saved secrets will be lost and must be entered again.')
      within(held).getByLabelText('Decryption key file (optional)')
      await u.type(within(dlg).getByLabelText('Your current password'), 'vedette-demo')
      await u.click(within(dlg).getByLabelText(/I understand that data written since this backup is replaced/))
      const restore = within(dlg).getByRole('button', { name: 'Restore' })
      await u.click(restore)
      within(dlg).getByText('Tick the box to confirm.')
      await u.click(within(held).getByLabelText(/I understand that without the key these are lost/))
      await u.click(restore)
      await screen.findByText(/Restored the backup from/)
      expect(sent).toMatchObject({ confirm_data_loss: true, confirm_without_key: true })
      expect(sent).not.toHaveProperty('key')
    } finally { server.events.removeAllListeners() }
  })
})
