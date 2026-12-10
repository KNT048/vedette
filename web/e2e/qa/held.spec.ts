// QA as a real user: a finding Vedette keeps open after the device was updated past the fix the CVE record states for one release line.
// Its page says what the device runs now, the fix and the line, and offers Confirm patched for that one finding; the person confirms it
// and the finding closes as patched, on desktop and on a phone.
// Independent spec that builds its own data; run: pnpm exec playwright test -c playwright.qa.config.ts e2e/qa/held.spec.ts
import { expect, test, type Page } from '@playwright/test'
import { collectErrors, expectAccessible } from '../helpers'

/** First-time setup with sample data. */
async function sample(page: Page) {
  await page.goto('/setup')
  await page.evaluate(() => localStorage.clear())
  await page.goto('/setup')
  await page.getByRole('checkbox', { name: 'I have read, understood and agree to the terms of use' }).click() // The terms of use come first
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('button', { name: 'Use sample data' }).click()
  await expect(page).not.toHaveURL(/\/setup/)
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()
}
const noHScroll = async (page: Page, where: string) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), `${where}: horizontal scroll`).toBeLessThanOrEqual(1)

test.describe('held after an update: the page says why and the person confirms it patched', () => {
  test.beforeEach(async ({ page }) => { await sample(page) })

  test('the finding page says what the device runs now and the vendor\'s line, and Confirm patched closes it', async ({ page }) => {
    const errors = collectErrors(page)
    await page.goto('/findings/fv-rt02-ros-1')
    const notice = page.getByTestId('held-notice')
    await expect(notice).toContainText('Kept open after the update to 7.14')
    await expect(notice).toContainText('past 7.13.5, the release the CVE record states fixes the 7.13 line')
    await noHScroll(page, 'held finding page')
    await expectAccessible(page, 'held finding page')
    await notice.getByRole('button', { name: /^Confirm patched: CVE-2026-124310/ }).click()
    const dlg = page.getByRole('dialog', { name: 'Confirm CVE-2026-124310 patched' })
    await expect(dlg).toBeVisible()
    await expect(dlg).toHaveCSS('opacity', '1')
    await expect(dlg.getByRole('radio', { name: /Patched/ })).toBeChecked()
    await noHScroll(page, 'confirm patched dialog')
    await expectAccessible(page, 'confirm patched dialog')
    await dlg.getByRole('button', { name: 'Close as patched' }).click()
    await expect(dlg).toBeHidden()
    await expect(notice).toBeHidden()
    expect(errors).toEqual([])
  })
})
