import { expect, test } from '@playwright/test'
import { collectErrors, expectAccessible, startWithSample } from './helpers'

// Every device says where its check stands (S-INV-1): a device Vedette cannot check never reads like a clean one, on the Devices list,
// the device page and Home. The sample's cameras know their model but not their firmware version; one access point's LLDP
// announcement names its firmware (not confirmed); another access point's check is late; a third names its firmware with a version
// under a name Vedette's data does not use; a lab switch's check is still running. On a box a match ends within a second or so, so
// "Checking" and "Check is late" are rarely seen there: the dev sample keeps one of each so both can be looked at and tested.

test('Devices list: Version unknown, Not checked, a tick for a checked device, and the Can\'t check filter', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices')
  // the table on a desktop, a card per device on a phone: the same markers
  const table = page.getByRole('main')
  await expect(table.locator('a[href="/devices/a-cam03"][aria-label^="Version unknown: "]')).toBeVisible()
  // a firmware read with its version that the data does not name: "Can't match yet" in the list as on its page (one reason, from the box)
  await expect(table.locator('a[href="/devices/a-ap03"][aria-label^="Can\'t match yet: "]')).toBeVisible()
  await expect(table.locator('a[href="/devices/a-ap03"][aria-label^="Version unknown: "]')).toHaveCount(0)
  await expect(table.locator('[data-risk="checked"]').first()).toBeVisible()
  // the late access point says so (no endless spinner); the lab switch is still checking
  await expect(table.locator('a[href="/devices/a-ap02"] [data-detail="late"]')).toHaveText('Check is late')
  const running = table.locator('a[href="/devices/a-sw04"] [data-status="checking"]')
  await expect(running).toHaveText('Checking')
  await expect(running).not.toHaveAttribute('data-detail')
  await expectAccessible(page, 'devices with check states')
  await page.screenshot({ path: `test-results/check-devices-${test.info().project.name}.png`, fullPage: true })
  await page.getByRole('button', { name: /^Filters/ }).click()
  await page.getByRole('menuitemcheckbox', { name: /^Can't check/ }).click()
  await page.keyboard.press('Escape')
  await expect(page).toHaveURL(/check%3Acannot_check|check:cannot_check/)
  await expect(table.locator('[data-risk="checked"]')).toHaveCount(0)
  expect(errors).toEqual([])
})

test('Device page: type the firmware version, see Checking, then Checked, without a reload', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices/a-cam03')
  const card = page.getByTestId('check-card')
  await expect(card).toContainText('Vedette can\'t check this device yet')
  await expect(card).toContainText('Hikvision DS-2CD1043G0')
  await expectAccessible(page, 'check card')
  await page.screenshot({ path: `test-results/check-card-${test.info().project.name}.png`, fullPage: true })
  await card.getByRole('button', { name: 'Type the version' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('textbox', { name: /^Version/ }).fill('5.7.3')
  await dialog.getByRole('button', { name: 'Save version' }).click()
  await dialog.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByTestId('check-progress')).toBeVisible()
  await page.screenshot({ path: `test-results/check-running-${test.info().project.name}.png`, fullPage: true })
  await expect(page.getByTestId('checked-when')).toBeVisible({ timeout: 15_000 })
  await expect(card).toHaveCount(0)
  expect(errors).toEqual([])
})

test('Device page: a firmware read from the device is offered to confirm, with its source; Don\'t ask hides the marker', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices/a-ap01')
  const card = page.getByTestId('check-card')
  await expect(card.getByTestId('check-reading')).toContainText('UniFi AP firmware 6.6.77 from its LLDP announcement, not confirmed')
  await card.getByRole('button', { name: 'Confirm the version' }).click()
  await expect(page.getByRole('dialog').getByRole('textbox').first()).toHaveValue('UniFi AP firmware 6.6.77')
  await page.keyboard.press('Escape')
  await card.getByRole('button', { name: 'Don\'t ask' }).click()
  await expect(card).toContainText('Not checked: you chose not to be asked')
  await page.screenshot({ path: `test-results/check-muted-${test.info().project.name}.png`, fullPage: true })
  await card.getByRole('button', { name: 'Show again' }).click()
  await expect(card).toContainText('Vedette can\'t check this device yet')
  expect(errors).toEqual([])
})

test('Device page: a check that runs, and one that is late, each say so', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices/a-sw04')
  await expect(page.getByTestId('check-progress')).toContainText('Checking against exploited CVEs')
  await page.screenshot({ path: `test-results/check-running-sample-${test.info().project.name}.png`, fullPage: true })
  await page.goto('/devices/a-ap02')
  await expect(page.getByTestId('check-card')).toContainText('Vedette keeps trying to check this device')
  await expect(page.locator('main [data-detail="late"]').first()).toHaveText('Check is late')
  expect(errors).toEqual([])
})

test('Device page: a firmware read with its version that Vedette cannot match never reads "version missing"; the form opens filled in', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices/a-ap03')
  const card = page.getByTestId('check-card')
  await expect(card).toContainText('Known: Ubiquiti firmware 6.7.57.15670. Vedette can\'t match that product yet.')
  await expect(card).not.toContainText('Missing')
  await expect(page.locator('main [data-detail="not_matched"]').first()).toHaveText('Can\'t match yet')
  await expectAccessible(page, 'cannot match card')
  await page.screenshot({ path: `test-results/check-notmatched-${test.info().project.name}.png`, fullPage: true })
  await card.getByRole('button', { name: 'Pick its product' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('textbox', { name: /^Version/ })).toHaveValue('6.7.57.15670')
  await expect(dialog.getByRole('combobox')).toHaveValue('Ubiquiti')
  await page.screenshot({ path: `test-results/check-pickproduct-${test.info().project.name}.png`, fullPage: true })
  expect(errors).toEqual([])
})

test('Home: how many devices are checked, and the way to the ones Vedette can\'t check', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  const line = page.getByTestId('home-coverage')
  // one line of the check states, no second total under the tile's "of N devices"
  await expect(line).toHaveText(/^\d+ checked( · \d+ checking)? · \d+ can't check yet( · \d+ not asked)?$/)
  await page.screenshot({ path: `test-results/check-home-${test.info().project.name}.png`, fullPage: true })
  await line.getByRole('link').click()
  await expect(page).toHaveURL(/\/devices\?q=check%3Acannot_check/)
  expect(errors).toEqual([])
})
