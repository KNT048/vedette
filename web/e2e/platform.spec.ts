import { expect, test } from '@playwright/test'
import { collectErrors, expectAccessible, startWithSample } from './helpers'

// The sample Junos switch (SW-ACCESS): a scan reads OpenSSH 6.9 in its SSH banner, CVE-2026-123158 affects OpenSSH only on Alpine
// Linux, and the switch states JUNOS 15.1R7.9 over SNMP (a person once set its OS to "FreeBSD" by hand). The platform question offers
// each answer with what it decides, "Another system" suggested with what the box read; one click saves it on the software line (never
// the device's OS) and the dialog says what came of it. The device's OS is corrected apart, on the device page, from a list.

test('a platform question: the suggested answer with its evidence, one click, the result, and a way back on the software line', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices/a-sw02?tab=possible')
  const section = page.locator('#possible')
  await section.getByRole('button', { name: /OpenSSH 6\.9/, expanded: false }).click()
  await section.getByRole('button', { name: 'Answer which system OpenSSH 6.9 runs on, on SW-ACCESS' }).click()
  const dialog = page.getByRole('dialog', { name: 'Which system does OpenSSH 6.9 run on?' })
  await expect(dialog.getByRole('radio', { name: /^Another system/ })).toBeChecked()
  await expect(dialog.getByTestId('platform-evidence')).toHaveText('The device states JUNOS 15.1R7.9 over SNMP.')
  await expect(dialog.getByTestId('platform-choice').filter({ hasText: 'Another system' })).toContainText('and the question closes')
  await expect(dialog.locator('[data-testid="platform-choice"][data-outcome="affected"]')).toContainText(/^Alpine LinuxAffected: Vedette opens a finding/)
  // axe reads colours as drawn: once the dialog's opening animation has ended
  await dialog.evaluate((el) => Promise.all(el.getAnimations({ subtree: true }).map((a) => a.finished)))
  await expectAccessible(page, 'platform question')
  await dialog.getByRole('button', { name: 'Save answer' }).click()
  await expect(dialog.getByTestId('dialog-result')).toHaveText(/^Saved: OpenSSH 6\.9 on SW-ACCESS runs on none of Alpine Linux\./)
  await dialog.getByRole('button', { name: 'Done' }).click()
  await expect(dialog).toBeHidden()
  await expect(section.getByRole('button', { name: 'Answer which system OpenSSH 6.9 runs on, on SW-ACCESS' })).toHaveCount(0)

  // the software line keeps the answer; clearing it asks again, and says so from the box's answer
  await page.goto('/devices/a-sw02?tab=software')
  await expect(page.getByTestId('software-platform').first()).toContainText('Runs on none of Alpine Linux')
  await page.getByRole('button', { name: 'Actions for OpenSSH' }).first().click()
  await page.getByRole('menuitem', { name: 'Clear the system answer' }).click()
  await expect(page.getByText(/^System answer cleared for OpenSSH: Vedette asks again which system it runs on\./)).toBeVisible()
  await expect(page.getByTestId('software-platform')).toHaveCount(0)
  expect(errors).toEqual([])
})

test('the device OS from the list: the system the device states, its release typed, and the result', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices/a-sw02')
  await page.getByRole('button', { name: 'Edit OS or firmware' }).click()
  const dialog = page.getByRole('dialog', { name: 'OS or firmware' })
  await expect(dialog.getByTestId('os-now')).toContainText(/In use: FreeBSD · Set by hand on/)
  await dialog.getByRole('radio', { name: 'Choose from the list' }).click()
  await dialog.getByRole('combobox', { name: 'System' }).selectOption({ label: 'Juniper Junos OS' })
  await dialog.getByRole('textbox', { name: 'Release' }).fill('21.4R3')
  await expect(dialog.getByTestId('os-will-be')).toHaveText('Vedette stores it as JUNOS 21.4R3.')
  await expect(dialog.getByTestId('os-overrides')).toHaveCount(0) // the system the device itself states: no conflict
  await dialog.getByRole('combobox', { name: 'System' }).selectOption({ label: 'FreeBSD' })
  await expect(dialog.getByRole('combobox', { name: 'Release' })).toHaveValue('') // another family: the release is picked, never defaulted
  await dialog.getByRole('combobox', { name: 'Release' }).selectOption('14.3')
  await expect(dialog.getByTestId('os-overrides')).toHaveText('The device states JUNOS 15.1R7.9 over SNMP; your choice overrides that on every page and for every finding of this device.')
  // the OS the device states, from the list: no person's OS is pinned, Save goes back to the sources
  await dialog.getByRole('combobox', { name: 'System' }).selectOption({ label: 'Juniper Junos OS' })
  await dialog.getByRole('textbox', { name: 'Release' }).fill('15.1R7.9')
  await expect(dialog.getByTestId('os-will-be')).toHaveText('JUNOS 15.1R7.9 is what Vedette detects: Save goes back to following its sources.')
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog.getByTestId('dialog-result')).toHaveText(/^Saved\. 1 new finding \(CVE-2015-5477\)\./)
  await dialog.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByTestId('device-os')).toContainText('JUNOS 15.1R7.9')
  await expect(page.getByTestId('os-conflict')).toHaveCount(0)
  expect(errors).toEqual([])
})
