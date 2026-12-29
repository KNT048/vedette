import { expect, type Page } from '@playwright/test'
import { PREVIEW_NAMES, turnOnModules, finishSetup } from '../helpers'

/** Open the app as a new user who picks the sample data. */
export async function sampleStart(page: Page) {
  await page.goto('/')
  await page.evaluate(() => localStorage.clear())
  await page.goto('/')
  await expect(page).toHaveURL(/\/setup/)
  await page.getByRole('checkbox', { name: 'I have read, understood and agree to the terms of use' }).click() // The terms of use come first
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('button', { name: 'Use sample data' }).click()
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()
}

/** Finish the first-run setup as a real user (no sample data), bundle "Mid-size business" (has external surface and traps). */
export async function finishClean(page: Page) {
  await page.goto('/')
  await page.evaluate(() => localStorage.clear())
  await page.goto('/setup')
  await page.getByRole('checkbox', { name: 'I have read, understood and agree to the terms of use' }).click() // The terms of use come first
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel('Setup code', { exact: true }).fill('setup-code-demo') // The code the mock accepts
  await page.getByLabel('Organization name', { exact: true }).fill('Test Company')
  await page.getByLabel('Admin name', { exact: true }).fill('Alex Admin')
  await page.getByLabel('Sign-in email', { exact: true }).fill('admin@testco.example')
  await page.getByLabel('Password', { exact: true }).fill('a-very-long-password-123')
  await page.getByLabel('Repeat password', { exact: true }).fill('a-very-long-password-123')
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('textbox', { name: 'Range 1' }).fill('192.168.10.0/24')
  await page.getByRole('checkbox', { name: 'Scan these networks and the devices I add later' }).uncheck()
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('radio', { name: /Mid-size business/ }).click()
  await finishSetup(page)
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()
  // A bundle turns on v1 modules only; the specs that start here use the preview modules, so turn them on from their rows
  await turnOnModules(page, PREVIEW_NAMES)
  await page.goto('/')
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()
}

/** The IP the box currently egresses through (mock-only control, see features/exposure/README.md). */
export const setEgress = (page: Page, ip: string | null) =>
  page.evaluate((v) => { if (v) localStorage.setItem('vedette-mock-egress', v); else localStorage.removeItem('vedette-mock-egress') }, ip)

export const DIACRITICS = /[ăâđêôơưàáạảãèéẹẻẽìíịỉĩòóọỏõùúụủũỳýỵỷỹ]/i
