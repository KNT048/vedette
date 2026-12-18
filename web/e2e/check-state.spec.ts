import { expect, test } from '@playwright/test'
import { collectErrors, expectAccessible, startWithSample } from './helpers'

// Every device says where its check stands (S-INV-1): a device Vedette cannot check never reads like a clean one, on the Devices list,
// the device page and Home. The sample's cameras know their model but not their firmware version; one access point's LLDP
// announcement names its firmware (not confirmed); another access point's check is late.

test('Devices list: Version unknown, Not checked, a tick for a checked device, and the Can\'t check filter', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices')
  // the table on a desktop, a card per device on a phone: the same markers
  const table = page.getByRole('main')
  await expect(table.locator('a[href="/devices/a-cam03"][aria-label^="Version unknown: "]')).toBeVisible()
  await expect(table.locator('[data-risk="checked"]').first()).toBeVisible()
  await expect(table.locator('[data-status="checking"]').first()).toBeVisible() // the late access point
  await expectAccessible(page, 'devices with check states')
  await page.screenshot({ path: `test-results/check-devices-${test.info().project.name}.png`, fullPage: true })
  await page.getByRole('button', { name: /^Filters/ }).click()
  await page.getByRole('menuitemcheckbox', { name: /^Can't check/ }).click()
  await page.keyboard.press('Escape')
  await expect(page).toHaveURL(/risk%3Acannot_check|risk:cannot_check/)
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
  await expect(page.getByText('Checking against exploited CVEs…')).toBeVisible()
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

test('Home: how many devices are checked, and the way to the ones Vedette can\'t check', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  const line = page.getByTestId('home-coverage')
  await expect(line).toHaveText(/^\d+ of \d+ devices checked$/)
  await page.screenshot({ path: `test-results/check-home-${test.info().project.name}.png`, fullPage: true })
  await line.click()
  await expect(page).toHaveURL(/\/devices\?q=risk%3Acannot_check/)
  expect(errors).toEqual([])
})
