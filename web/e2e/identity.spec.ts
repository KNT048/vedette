import { expect, test } from '@playwright/test'
import { collectErrors, expectAccessible, startWithSample } from './helpers'

// The sample printer heard on the network (a-unk01) has its maker, model and type from its mDNS announcement, applied by Recog and not
// confirmed (INV-67): one line per field with Not this and Edit; Not this hides it with a toast that offers Undo.

test('an applied identity: one line per field, Not this with Undo', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/devices/a-unk01')
  const model = page.getByTestId('applied-model')
  await expect(model).toContainText('DCP-T720DW · from its mDNS announcement, not confirmed')
  await expect(page.getByTestId('applied-vendor')).toContainText('Brother · from its mDNS announcement, not confirmed')
  await expect(page.getByTestId('applied-kind')).toContainText('Printer · from its mDNS announcement, not confirmed')
  await expectAccessible(page, 'applied identity')
  await model.getByRole('button', { name: 'Not this: DCP-T720DW' }).click()
  await expect(page.getByText('Hidden guess: DCP-T720DW.')).toBeVisible()
  await expect(model).toHaveCount(0)
  await page.getByRole('button', { name: 'Undo' }).click()
  await expect(page.getByText('Guess back: DCP-T720DW.')).toBeVisible()
  await expect(page.getByTestId('applied-model')).toContainText('DCP-T720DW')
  await page.screenshot({ path: 'test-results/identity-applied-desktop.png', fullPage: true })
  expect(errors).toEqual([])
})
