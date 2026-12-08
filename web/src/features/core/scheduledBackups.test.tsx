// Settings › Data › Scheduled backups: the schedule on the shared editor, the latest scheduled backup in one line, a failure as a
// notice with its reason and its run, and the Restore list naming the scheduled copies.
import { describe, expect, it } from 'vitest'
import { screen, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import userEvent from '@testing-library/user-event'
import { renderApp } from '@/test/render'
import { server } from '@/test/server'
import { fmtDateTime } from '@/lib/format'

const section = async () => {
  const h = await screen.findByRole('heading', { name: 'Scheduled backups' })
  return h.closest('section') as HTMLElement
}

describe('scheduled backups on the Data page', () => {
  it('shows the schedule, the latest scheduled backup and labels the scheduled copies in the Restore list', async () => {
    renderApp('/settings/data')
    const s = await section()
    expect(await within(s).findByRole('button', { name: 'Change the schedule of Backup' })).toBeInTheDocument()
    expect(within(s).queryByText(/48\.6 MB/)).toBeNull() // the newest backup is said once, as the first row of the list below
    expect(within(s).queryByRole('alert')).toBeNull()
    const restore = (await screen.findByRole('heading', { name: 'Backups on this box' })).closest('section') as HTMLElement
    expect((await within(restore).findAllByText('Scheduled')).length).toBe(3)
  })

  it('says plainly the scheduled backups stay on the box, with the why behind the info icon; one Download backup on the page', async () => {
    const u = userEvent.setup()
    renderApp('/settings/data')
    const s = await section()
    expect(within(s).getByText(/Scheduled backups stay on this box\./)).toHaveTextContent('Scheduled backups stay on this box.')
    expect(screen.getAllByRole('button', { name: 'Download backup' })).toHaveLength(1) // one Download, in the Backup row
    await u.click(within(s).getByRole('button', { name: 'About Scheduled backups stay on this box.' }))
    expect(await screen.findByRole('dialog', { name: 'About Scheduled backups stay on this box.' })).toHaveTextContent(/same disk as the data.*never leave the box.*under a password/)
  })

  it('says when and why the latest scheduled backup failed, with a link to its run', async () => {
    const at = '2026-11-30T03:00:12.000Z'
    server.use(http.get('*/api/v1/core/data/backups', () => HttpResponse.json({
      backups: [],
      scheduled: { last: null, failure: { at, reason: 'There is not enough free disk space for this. Free some space on the box and try again.', run_id: 'run-b1' } },
    })))
    renderApp('/settings/data')
    const s = await section()
    const alert = await within(s).findByRole('alert')
    expect(alert).toHaveTextContent(`The scheduled backup of ${fmtDateTime(at)} failed`)
    expect(alert).toHaveTextContent('There is not enough free disk space')
    expect(within(alert).getByRole('link', { name: 'Open the run' })).toHaveAttribute('href', '/runs/run-b1')
    expect(within(s).getByText('No scheduled backup yet.')).toBeInTheDocument()
  })
})
