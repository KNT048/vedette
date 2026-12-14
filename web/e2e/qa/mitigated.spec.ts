// QA as a real user: "Mitigated" as an answer of its own for an exploited CVE whose device cannot be updated (the way in blocked, the flaw
// still there), on desktop and on a phone. The admin answers a software line that waits on the system the device runs; the CVE is
// recorded as affected and mitigated, never closed; a mitigation a scan still reached and whose review day came is listed on Home and
// renewed from its page.
// Independent spec that builds its own data; run: pnpm exec playwright test -c playwright.qa.config.ts e2e/qa/mitigated.spec.ts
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

test.describe('mitigated: the attack path blocked is an answer, checked and never closed', () => {
  test.beforeEach(async ({ page }) => { await sample(page) })

  test('a line nobody can decide: Mitigated… needs the measure, says what came of it, and the finding stays affected', async ({ page }) => {
    const errors = collectErrors(page)
    await page.goto('/devices/a-bn340?tab=possible')
    const s = page.getByRole('region', { name: 'Maybe affected' })
    await s.getByRole('radio', { name: /^Needs you/ }).click()
    // open the device's lines
    for (const b of await s.getByRole('button', { expanded: false }).all()) if (await b.isVisible() && !(await b.getAttribute('aria-haspopup'))) await b.click()
    await s.getByRole('button', { name: /^Mark the CVEs of OpenSSH.* on BN340 mitigated$/ }).click()
    const dlg = page.getByRole('dialog', { name: /^Mitigated: OpenSSH.* on BN340$/ })
    await expect(dlg).toContainText('It stays affected, not closed.')
    await noHScroll(page, 'mitigate dialog')
    await expectAccessible(page, 'mitigate dialog')
    // the measure is required: the error says what to write and the field takes the focus
    await dlg.getByRole('button', { name: 'Mark mitigated' }).click()
    await expect(dlg.getByText('Write the measure that blocks the attack (at least 3 characters).')).toBeVisible()
    await expect(dlg.getByLabel('What blocks the attack (required)')).toBeFocused()
    await dlg.getByLabel('What blocks the attack (required)').fill('SSH turned off, managed from the console only')
    await dlg.getByRole('button', { name: '30 days' }).click()
    await dlg.getByRole('button', { name: 'Mark mitigated' }).click()
    await expect(dlg).toBeHidden()
    // what came of it, from the box's answer
    await expect(page.getByText(/^Marked mitigated: \d+ findings? on BN340, still affected\. Review on \d{1,2} [A-Z][a-z]{2} \d{4}\.$/)).toBeVisible()
    // it is listed with the closed findings' resolutions as mitigated, saying when to review it; never "closed as"
    await page.goto('/findings?tab=closed&resolution=mitigated')
    await expect(page.getByText('SSH turned off, managed from the console only').first()).toBeVisible()
    await expect(page.getByTestId('mitigation-review').first()).toBeVisible()
    await noHScroll(page, 'closed: mitigated')
    expect(errors).toEqual([])
  })

  test('a mitigation a scan still reached: Home lists it, its page says so, Still mitigated renews it', async ({ page }) => {
    const errors = collectErrors(page)
    await page.goto('/')
    const item = page.getByTestId('home-mitigations')
    await expect(item).toContainText('1 mitigation to check')
    await item.getByRole('link').first().click()
    await expect(page).toHaveURL(/tab=closed&resolution=mitigated/)
    await expect(page.getByTestId('mitigation-not-seen').first()).toContainText('after it was marked, a network scan still saw Microsoft SQL Server 2019 answering on port 1433')
    await page.goto('/findings/fv-srvacc-sql-1')
    const notice = page.getByTestId('closed-notice')
    await expect(notice).toContainText('still affected, not closed.')
    await expect(notice.getByTestId('mitigation-not-seen')).toBeVisible()
    await expect(notice.getByTestId('mitigation-review')).toContainText('Review due since')
    await noHScroll(page, 'mitigated finding page')
    await expectAccessible(page, 'mitigated finding page')
    await page.getByRole('button', { name: 'Still mitigated…' }).click()
    const dlg = page.getByRole('dialog', { name: 'Check the mitigation of CVE-2024-49112' })
    await expect(dlg.getByLabel('What blocks the attack (required)')).toHaveValue('Port 1433 closed at the firewall until the update window')
    await dlg.getByLabel('What blocks the attack (required)').fill('Port 1433 blocked on the host firewall too')
    // the ports the measure closes: the open ports of the software, ticked; the result says which one Vedette watches
    await expect(dlg.getByRole('group', { name: 'Ports the measure closes' }).getByRole('checkbox', { name: /Port 1433/ })).toBeChecked()
    await noHScroll(page, 'still mitigated dialog')
    await expect(dlg).toHaveCSS('opacity', '1') // read once it has faded in
    await expectAccessible(page, 'still mitigated dialog')
    await dlg.getByRole('button', { name: 'Still mitigated' }).click()
    await expect(page.getByText(/^Marked 1 finding mitigated, still affected\. Review on .*\. Vedette will tell you if port 1433 answers again\.$/)).toBeVisible()
    await expect(notice.getByTestId('mitigation-not-seen')).toBeHidden()
    await expect(notice).toContainText('Port 1433 blocked on the host firewall too')
    // nothing left to check: Home no longer lists it
    await page.goto('/')
    await expect(page.getByRole('heading', { name: 'Needs review' })).toBeVisible()
    await expect(page.getByTestId('home-mitigations')).toHaveCount(0)
    expect(errors).toEqual([])
  })
})
