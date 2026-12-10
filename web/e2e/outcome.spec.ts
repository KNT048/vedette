import { expect, test } from '@playwright/test'
import { collectErrors, startWithSample } from './helpers'

// A person's change of what findings reads of a device ends with what came of it, from the box's answer: the dialog stays open on the
// result (the findings it closed, or why nothing changed) with Done, on a desktop and on a phone.

test('a version changed on the device page: the dialog says what the match did, then Done', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices/a-fw01?tab=software')
  await page.getByRole('button', { name: 'Actions for nginx' }).first().click()
  await page.getByRole('menuitem', { name: 'Change version…' }).click()
  const dialog = page.getByRole('dialog', { name: 'Change the version of nginx' })
  await dialog.getByLabel(/^Version/).fill('1.25.3')
  await dialog.getByRole('button', { name: 'Save version' }).click()
  const result = dialog.getByTestId('dialog-result')
  await expect(result).toHaveText(/^nginx is now version 1\.25\.3\. .+/)
  await expect(result).toHaveAttribute('role', 'status')
  await dialog.getByRole('button', { name: 'Done' }).click()
  await expect(dialog).toBeHidden()
  await expect(page.getByText('1.25.3').first()).toBeVisible()
  expect(errors).toEqual([])
})

test('a reported row marked not installed: the dialog says what closed and why a finding stays open', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices/a-nas02?tab=software')
  await page.getByRole('button', { name: 'Actions for QNAP Photo Station' }).first().click()
  await page.getByRole('menuitem', { name: 'Mark not installed…' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('button', { name: 'Not installed' }).click()
  // the sample's finding on it was confirmed by a scan: nothing closes, and the dialog says why it stays
  await expect(dialog.getByTestId('dialog-result')).toHaveText(/^QNAP Photo Station 6\.0\.20 is marked not installed on NAS-PHOTOS\. .*1 stays open: a scan confirmed it\.$/)
  await dialog.getByRole('button', { name: 'Done' }).click()
  await expect(dialog).toBeHidden()
  await expect(page.getByText(/^Not installed \(you said, .+\)$/).first()).toBeVisible()
  expect(errors).toEqual([])
})

test('the device OS edited: the dialog says what the match opened, and the line under the OS keeps it', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  // the sample Junos switch has "FreeBSD" set by hand; its SNMP answer states JUNOS, whose BIND flaw opens when it is the OS in use
  await page.goto('/devices/a-sw02')
  await page.getByRole('button', { name: 'Edit OS or firmware' }).click()
  const dialog = page.getByRole('dialog', { name: 'OS or firmware' })
  await dialog.getByRole('radio', { name: 'What Vedette detects' }).click()
  await dialog.getByRole('button', { name: 'Save' }).click()
  await expect(dialog.getByTestId('dialog-result')).toHaveText(/^Saved\. 1 new finding \(CVE-2015-5477\)\. See findings$/)
  await expect(dialog.getByRole('link', { name: 'CVE-2015-5477' })).toHaveAttribute('href', '/cve/CVE-2015-5477')
  await dialog.getByRole('button', { name: 'Done' }).click()
  await expect(dialog).toBeHidden()
  await expect(page.getByTestId('result-os')).toHaveText(/^Saved\. 1 new finding \(CVE-2015-5477\)\./)
  expect(errors).toEqual([])
})
