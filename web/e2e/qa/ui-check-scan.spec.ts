import { expect, test } from '@playwright/test'
import { collectErrors, expectAccessible, startWithSample } from '../helpers'
import { begin, noHScroll, stepper, THEMES } from './ui-check-shared'
import { finishClean } from './clean'

// "As the IT operator I try to scan before confirming I may scan those networks; as the admin I set the weekly schedule."
// #850: Scans › Advanced (Safe checks card: schedule) / Scan policy (window). weekdays 1-7, Monday first. Server refusal: 400 commitment_required.
const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
const SHORT = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']

test('without the commitment: scanning is refused in the screen and by the server (400 commitment_required) with a clear message', async ({ page }, info) => {
  const errors = collectErrors(page)
  const shot = stepper(page, info, 'scan-commitment', 'light')
  await finishClean(page) // commitment NOT ticked
  await page.goto('/scans')
  await expect(page.getByRole('region', { name: 'Needs you' })).toContainText('No active scan leaves the box until you confirm that the networks and the devices it scans belong to your company.') // the first thing the page asks for
  await page.goto('/scans?tab=engines')
  const nuclei = page.getByRole('listitem', { name: /Safe checks \(Nuclei\)/ })
  await expect(nuclei.getByText(/The scan scope commitment is not ticked yet/)).toBeVisible()
  await expect(nuclei.getByRole('button', { name: 'Run safe checks now' })).toBeDisabled() // refused in the screen, not only by the server
  await shot('engines')
  await page.goto('/scans?tab=policy')
  await expect(page.getByText('Not confirmed yet: no active scan leaves the box until you tick it.')).toBeVisible()
  await expect(page.getByRole('checkbox', { name: /I confirm these network/ })).not.toBeChecked() // the way forward is right here
  // the user typed 192.168.10.0/24 during setup: the next screen must not claim no range was entered
  await expect(page.getByRole('list', { name: 'Network ranges' })).toContainText('192.168.10.0/24')
  await expect.soft(page.getByText(/No range yet/), 'setup asked for a range but the scan page says none was entered').toHaveCount(0)
  // the server side (mock API): same refusal, status 400, code commitment_required, plain-language message
  const res = await page.evaluate(async () => {
    const r = await fetch('/api/v1/scans/runs', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ targets: ['any'] }) })
    return { status: r.status, json: await r.json().catch(() => null) }
  })
  console.log('API RESULT', JSON.stringify(res))
  expect(res.status).toBe(400)
  expect(res.json.error.code).toBe('commitment_required')
  expect(res.json.error.message).toMatch(/does not scan until the scope commitment is ticked/)
  // Nuclei's schedule: enabling it without a commitment says nothing runs
  await page.goto('/scans?tab=engines#nuclei')
  await shot('safety-clean')
  await expect(page.getByText(/nothing runs until the scan scope commitment is ticked/)).toBeVisible()
  await noHScroll(page, 'scan clean')
  expect(errors.filter((e) => !/status of (4|5)\d\d/.test(e))).toEqual([])
})

for (const theme of THEMES) {
  test(`schedule [${theme}]: weekdays Monday-first (1-7); weekly day select Monday to Sunday saves and the next scan is on that weekday`, async ({ page }, info) => {
    const errors = collectErrors(page)
    const shot = stepper(page, info, 'scan-schedule', theme)
    await begin(page, theme)
    await page.goto('/scans?tab=policy')
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    await shot('safety')
    // window days: checkboxes in order Mon..Sun
    const legend = page.getByText('Days the window starts')
    await expect(legend).toBeVisible()
    const dayLabels = await page.locator('label[for^="day-"]').allTextContents()
    console.log('WINDOW DAYS', JSON.stringify(dayLabels))
    expect(dayLabels).toEqual(SHORT)
    // make every weekday part of the window so the next run follows the chosen weekday
    for (let d = 1; d <= 7; d++) { const cb = page.locator(`#day-${d}`); if ((await cb.getAttribute('aria-checked')) !== 'true') await cb.click() }
    await page.getByRole('button', { name: 'Save settings' }).click()
    await expect(page.getByText('Scan policy saved').first()).toBeVisible()
    // schedule: Safe checks' own, on its card, in the shared schedule editor
    await page.goto('/scans?tab=engines#nuclei')
    const card = page.getByRole('listitem', { name: /Safe checks \(Nuclei\)/ })
    const dlg = page.getByRole('dialog', { name: 'Schedule: Safe checks' })
    for (const [i, day] of DAYS.entries()) {
      await card.getByRole('button', { name: 'Change the schedule of Safe checks' }).click()
      await dlg.getByRole('switch', { name: 'Run on a schedule' }).setChecked(true)
      await dlg.getByLabel('Repeat', { exact: true }).selectOption({ label: 'Every week' })
      if (i === 0) {
        const names = await dlg.getByRole('group', { name: 'On' }).locator('label').allTextContents()
        console.log('SCHEDULE DAYS', JSON.stringify(names))
        expect(names).toEqual(DAYS) // Monday first
      }
      for (const d of DAYS) await dlg.getByRole('checkbox', { name: d, exact: true }).setChecked(d === day)
      await dlg.getByRole('button', { name: 'Save', exact: true }).click()
      await expect(dlg).toHaveCount(0)
      await page.reload()
      const next = await card.getByText(/Next start:/).innerText()
      console.log('NEXT', day, next)
      await expect(card.getByText(new RegExp(`Weekly on ${SHORT[i]} at`))).toBeVisible() // saved
      await shot(`day-${i + 1}-${day}`)
      expect(next, `next start "${next}" should be on ${day}`).toMatch(new RegExp(`Next start: ${SHORT[i]},`))
    }
    await noHScroll(page, 'scan safety')
    await expectAccessible(page, 'scan safety')
    expect(errors.filter((e) => !/status of (4|5)\d\d/.test(e))).toEqual([])
  })
}
