import { expect, test } from '@playwright/test'
import { collectErrors, expectAccessible, startWithSample } from './helpers'

test('activity: a row opens its stored line, and saying it was not us leads to the incident', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/logs?view=activity')
  await expect(page.getByRole('table', { name: 'What people and devices did' })).toBeVisible()
  await expectAccessible(page, 'activity')
  await page.getByRole('button', { name: /details of anna signed in to the VPN/ }).first().click()
  const drawer = page.getByRole('dialog', { name: 'What happened' })
  await expect(drawer.getByTestId('stored-line')).toContainText('anna')
  await expectAccessible(page, 'activity row')
  await drawer.getByRole('button', { name: 'This was not us' }).click()
  await page.getByRole('dialog', { name: 'Was this somebody else?' }).getByRole('button', { name: 'Yes, it was not us' }).click()
  await expect(page).toHaveURL(/\/incidents\/st-0a0b0c0d-a1$/)
  expect(errors).toEqual([])
})

test('log sources: what is read from each, and how to test it', async ({ page }) => {
  const errors = collectErrors(page)
  await startWithSample(page)
  await page.goto('/logs?tab=sources')
  await page.getByRole('button', { name: /details for FW-HQ$/ }).click()
  const drawer = page.getByRole('dialog', { name: 'What Vedette reads: FW-HQ' })
  await expectAccessible(page, 'what is read')
  await drawer.getByRole('button', { name: 'Test it' }).click()
  await expect(drawer).toContainText('wrong password')
  expect(errors).toEqual([])
})
