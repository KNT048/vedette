import { expect, test } from '@playwright/test'
import { collectErrors, expectAccessible, startWithSample } from './helpers'

// The sample unknown device answers over SNMP with a Cisco IOS description: the page offers what it reads as a suggestion (INV-65).
// Nothing about the device changes until a person confirms; Confirm is the OS and type editors' own save; Not this hides it.

test('a suggestion from what a device says: shown with its source, confirmed in one click', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices/a-unk02')
  const card = page.getByTestId('suggestion-sysdescr')
  await expect(card).toContainText('Possibly')
  await expect(card).toContainText(/From its SNMP description, heard 2 days ago\./)
  await expect(card.getByTestId('suggestion-os')).toContainText('Cisco IOS 15.0(2)SE11')
  await expect(page.getByTestId('device-kind')).toHaveText('Unknown')
  await expectAccessible(page, 'device suggestion')
  await card.getByRole('button', { name: 'Confirm suggestion' }).click()
  await expect(card).toHaveCount(0)
  await expect(page.getByTestId('device-kind')).toHaveText('Unknown') // no type was offered: an OS fingerprint's device word is no hint
  await expect(page.getByTestId('result-os')).toContainText('Confirmed: operating system Cisco IOS 15.0(2)SE11.')
  expect(errors).toEqual([])
})

test('Not this hides a suggestion for the device and keeps it hidden', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices/a-unk02')
  await page.getByTestId('suggestion-sysdescr').getByRole('button', { name: 'Not this' }).click()
  await expect(page.getByTestId('suggestion-sysdescr')).toHaveCount(0)
  await page.reload()
  await expect(page.getByTestId('device-kind')).toHaveText('Unknown')
  await expect(page.getByTestId('suggestion-sysdescr')).toHaveCount(0)
  expect(errors).toEqual([])
})
