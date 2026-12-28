import { expect, test, type Page } from '@playwright/test'
import { collectErrors, expectAccessible, shot } from '../helpers'
import { finishClean, sampleStart } from './clean'
import { POST_V1_IN_UI } from '../../src/lib/postV1'

// QA as a real user for the notify module: Incidents (S-ALERT-3), Alert channels with per-channel approvers and Zalo personal (S-NOT-1) and the History section.
// The UI is English only. Every test builds its own data and does not depend on the order. No multi-site or MSP digests (owner decision).
// The shared dev machine runs HMR for other agents, which can reload the page mid-test: retry once.
test.describe.configure({ retries: 1 })
const VI = /[àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđ]/i
const TOKEN = '123456789:EXAMPLE_not_a_real_token_0000000000'

/** Switch the mock session to another account (u-view = read only, u-op = operator). */
async function asUser(page: Page, userId: string) {
  await page.addInitScript((u) => {
    try {
      const k = 'vedette-mock-db-v4'
      const raw = localStorage.getItem(k)
      if (raw) { const db = JSON.parse(raw); db.core_session = { userId: u }; localStorage.setItem(k, JSON.stringify(db)) }
    } catch { /* ignore */ }
  }, userId)
  await page.reload()
}
const startWithSample = sampleStart
const noHorizontalScroll = async (page: Page) => expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1)
const visible = (l: ReturnType<Page['locator']>) => l.locator('visible=true').first()
const APPROVE = 'Approve actions from this channel'

test.describe('notify: incidents (S-ALERT-3)', () => {
  test('sign-ins and changes: what needs you comes first, the question is answered, the page is accessible', async ({ page }) => {
    const errors = collectErrors(page)
    await startWithSample(page)
    await page.goto('/incidents')
    await expect(visible(page.getByText(/^Needs you now/))).toBeVisible()
    await visible(page.getByRole('link', { name: /it-admin signed in to FW-HQ/ })).click()
    await expect(page.getByRole('dialog').getByRole('heading', { name: 'Was this you or your IT provider?' })).toBeVisible()
    await page.goto('/incidents/in-acc-admin')
    await expect(page.getByRole('list', { name: 'Steps' }).getByRole('listitem')).toHaveCount(2)
    await expectAccessible(page, 'a question')
    await noHorizontalScroll(page)
    await page.getByRole('button', { name: 'No, it was not us' }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'No, it was not us' }).click()
    await expect(page.getByRole('region', { name: 'Do this now' })).toBeVisible()
    await expect(page.getByText(/answered that it was not you/)).toBeVisible()
    await expectAccessible(page, 'answered no')
    expect(errors).toEqual([])
  })

  test('list, filter by kind and status, open the detail, come back with Back', async ({ page }) => {
    const errors = collectErrors(page)
    await startWithSample(page)
    await page.goto('/incidents')
    await expect(page.locator('header:has(h1)').first()).toContainText(/\d+ new incidents?/)
    await expect(page.locator('main')).not.toContainText('QNAP Photo Station') // vulnerabilities live in Findings, not here
    await page.getByRole('button', { name: 'Resolved', exact: true }).click()
    await expect(visible(page.getByText('192.168.10.157 touched the RDP trap on FILESRV-OLD'))).toBeVisible()
    await page.getByRole('button', { name: /^Open \d+$/ }).click()
    await page.getByRole('radio', { name: /^Trap touches/ }).click()
    await expect(visible(page.getByRole('link', { name: 'PC-HR-01 touched the SMB trap on FILESRV-OLD' }))).toBeVisible()
    await expect(page.getByText('185.220.101.47')).toHaveCount(0)
    await page.getByRole('radio', { name: /^Bad addresses/ }).click()
    await expect(visible(page.getByRole('link', { name: /185\.220\.101\.47/ }))).toBeVisible()
    await page.getByRole('radio', { name: /^All kinds/ }).click()
    await visible(page.getByRole('link', { name: 'PC-HR-01 touched the SMB trap on FILESRV-OLD' })).click()
    await expect(page).toHaveURL(/\/incidents\?.*incident=al-4/) // the incident opens beside the list
    await expect(page.getByRole('dialog')).toContainText('PC-HR-01 touched the SMB trap on FILESRV-OLD')
    await page.goBack()
    await expect(page).toHaveURL(/\/incidents(\?tab=open)?$/)
    await expect(page.locator('header:has(h1)').first()).toContainText('new incidents')
    await noHorizontalScroll(page)
    expect(errors).toEqual([])
  })

  test('detail: what happened, who responded, the text sent per channel, the delivery log, Respond and source links', async ({ page }) => {
    await startWithSample(page)
    await page.goto('/incidents/al-4')
    // Respond opens AI response, which this build does not offer: no link, also on a box that has it on
    if (POST_V1_IN_UI) await expect(page.getByRole('link', { name: 'Respond' })).toHaveAttribute('href', '/response?incident=al-4')
    else await expect(page.getByRole('link', { name: 'Respond' })).toHaveCount(0)
    await expect(page.getByRole('link', { name: 'Open trap touch' })).toHaveAttribute('href', '/honeypot/hits/hit-seed-1')
    // the delivery log is a list under Alert; the text sent per channel opens under it
    await expect(page.getByRole('list', { name: 'Delivery log' })).toBeVisible()
    await page.getByRole('button', { name: /^Show the (message|\d+ messages) sent$/ }).click()
    const tg = page.getByRole('figure', { name: 'Telegram' })
    await expect(tg).toContainText('Critical: PC-HR-01 touched the SMB trap on FILESRV-OLD')
    await expect(tg).toContainText('What to do first')
    await page.goto('/incidents/al-6')
    await expect(page.getByRole('link', { name: 'Open related logs' })).toHaveAttribute('href', '/logs?view=bad&bad.q=185.220.101.47')
    await expect(page.getByRole('list', { name: 'Delivery log' })).toContainText('The SMTP server rejected the login')
    await page.getByRole('button', { name: /^Show the (message|\d+ messages) sent$/ }).click()
    await expect(page.getByRole('figure', { name: 'Email' })).toContainText('Subject: [Vedette] High: PC-SALES-02 connected to 185.220.101.47')
  })

  test('acknowledge, resolve with a note, still resolved after reload, reopen', async ({ page }) => {
    await startWithSample(page)
    await page.goto('/incidents/al-4')
    await page.getByRole('button', { name: 'Acknowledge' }).click()
    await page.getByRole('dialog', { name: 'Acknowledge this incident' }).getByRole('button', { name: 'Acknowledge' }).click()
    await expect(page.getByText(/Acknowledged by admin@acme\.example/)).toBeVisible()
    await page.getByRole('button', { name: 'Resolve' }).click()
    const resolve = page.getByRole('dialog', { name: 'Resolve this incident' })
    await resolve.getByLabel('Note (optional)', { exact: true }).fill('Machine is clean')
    await resolve.getByRole('button', { name: 'Resolve' }).click()
    await expect(page.getByText(/Resolved by admin@acme\.example/)).toBeVisible()
    await page.reload()
    await expect(page.getByText(/Resolved by admin@acme\.example/)).toBeVisible()
    await expect(page.getByText(/Note: Machine is clean/)).toBeVisible()
    await page.getByRole('button', { name: 'Reopen' }).click()
    await expect(page.getByRole('button', { name: 'Acknowledge' })).toBeVisible()
    await page.goto('/incidents')
    await expect(page.locator('header:has(h1)').first()).toContainText(/\d+ new incidents?/)
  })

  test('a viewer reads but cannot acknowledge or resolve; the buttons say why', async ({ page }) => {
    await startWithSample(page)
    await asUser(page, 'u-view')
    await page.goto('/incidents/al-4')
    await expect(page.getByRole('button', { name: 'Acknowledge' })).toBeDisabled()
    await expect(page.getByRole('button', { name: 'Resolve' })).toBeDisabled()
  })

  test('old /alerts links still work and an unknown incident says so', async ({ page }) => {
    await startWithSample(page)
    await page.goto('/alerts')
    await expect(page).toHaveURL(/\/incidents/)
    await page.goto('/alerts/al-4')
    await expect(page).toHaveURL(/\/incidents\/al-4/)
    await page.goto('/incidents/al-zzz')
    await expect(page.getByText(/No such incident/)).toBeVisible()
  })

  test('History: every message of every kind, and Send again on a failed email adds a row', async ({ page }) => {
    await startWithSample(page)
    await page.goto('/settings/channels')
    await page.getByRole('link', { name: 'Delivery history' }).click()
    await expect(page).toHaveURL(/\/settings\/channels\/history$/)
    // under 768 px the history is a list of cards, not a table (DataTable mobileRow)
    const narrow = (page.viewportSize()?.width ?? 1366) < 768
    const table = page.getByRole(narrow ? 'list' : 'table', { name: 'Sent messages' })
    const rowsOf = () => table.getByRole(narrow ? 'listitem' : 'row')
    await expect(table).toBeVisible()
    await expect(table.getByText('Incident').first()).toBeVisible()
    await expect(table.getByText('Vulnerability').first()).toBeVisible()
    await expect(table.getByText('Approval request').first()).toBeVisible()
    await expect(page.getByRole('button', { name: 'About Delivery history' })).toHaveAccessibleDescription(/Vedette only alerts for products you own/) // #824: the rule is behind the page's ⓘ
    const rows = await rowsOf().count()
    await table.getByRole('button', { name: /^Send again via Email: / }).first().click()
    await expect(page.getByText('Sent again via Email.').first()).toBeVisible()
    await expect(rowsOf()).toHaveCount(rows + 1)
  })
})

test.describe('notify: alert channels (S-NOT-1)', () => {
  test('Telegram: wrong input points at the right field, right input saves and tests, still there after reload, none of the secret is shown', async ({ page }) => {
    const errors = collectErrors(page)
    await startWithSample(page)
    await page.goto('/settings/channels')
    await page.getByRole('button', { name: 'Edit Telegram' }).click()
    const d = page.getByRole('dialog')
    await expect(d.getByText('Saved. Leave empty to keep it.')).toBeVisible()
    await expect(d.getByRole('button', { name: 'About Chat ID' })).toHaveAccessibleDescription(/getUpdates/) // #824: the how-to is behind the field's ⓘ
    await d.getByLabel('Chat ID', { exact: true }).fill('abc')
    await d.getByLabel('Chat ID', { exact: true }).press('Enter')
    await expect(d.getByLabel('Chat ID', { exact: true })).toHaveAccessibleDescription(/Chat ID is a number/)
    await expect(d.getByLabel('Chat ID', { exact: true })).toHaveValue('abc')
    await d.getByLabel('Chat ID', { exact: true }).fill('-1001234567890')
    await d.getByLabel('Bot token', { exact: true }).fill('not-a-token')
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(d.getByLabel('Bot token', { exact: true })).toHaveAccessibleDescription(/A bot token looks like/)
    await d.getByLabel('Bot token', { exact: true }).fill(TOKEN)
    await d.getByRole('button', { name: 'Save and send test' }).click()
    await expect(page.getByText(/Telegram received the test message \(chat -1001234567890\)/).first()).toBeVisible()
    await page.reload()
    await expect(visible(page.getByText('Chat -1001234567890'))).toBeVisible()
    await expect(page.locator('body')).not.toContainText(TOKEN)
    expect(errors).toEqual([])
  })

  test('Telegram: approvals need the numeric chat ID; a public @name is refused at the field with the reason, and is fine for alerts only', async ({ page }) => {
    test.skip(!POST_V1_IN_UI, 'post-v1 hidden: channel approvals belong to AI response, which v1 does not offer')
    const errors = collectErrors(page)
    await startWithSample(page)
    await page.goto('/settings/channels')
    await page.getByRole('button', { name: 'Edit Telegram' }).click()
    const d = page.getByRole('dialog')
    await d.getByLabel('Chat ID', { exact: true }).fill('@vedette_alerts')
    await d.getByRole('switch', { name: APPROVE }).click()
    await d.getByRole('button', { name: 'Add', exact: true }).click()
    await d.getByLabel('Telegram user ID', { exact: true }).fill('123456789')
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(d.getByLabel('Chat ID', { exact: true })).toHaveAccessibleDescription(/not a public @channel_name: anyone can join a public channel/)
    await expect(d.getByLabel('Chat ID', { exact: true })).toHaveValue('@vedette_alerts')
    await d.getByLabel('Chat ID', { exact: true }).fill('-1001234567890')
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(page.getByText('Channel Telegram saved.').first()).toBeVisible()
    await page.getByRole('button', { name: 'Edit Telegram' }).click()
    await page.getByRole('dialog').getByRole('switch', { name: APPROVE }).click()
    await page.getByRole('dialog').getByLabel('Chat ID', { exact: true }).fill('@vedette_alerts')
    await page.getByRole('dialog').getByRole('button', { name: 'Save', exact: true }).click()
    await expect(page.getByText('Channel Telegram saved.').first()).toBeVisible()
    expect(errors).toEqual([])
  })

  test('Telegram: a rejected token makes the test fail with advice', async ({ page }) => {
    await startWithSample(page)
    await page.goto('/settings/channels')
    await page.getByRole('button', { name: 'Edit Telegram' }).click()
    const d = page.getByRole('dialog')
    await d.getByLabel('Bot token', { exact: true }).fill('123456789:invalid_EXAMPLE_not_a_real_token')
    await d.getByRole('button', { name: 'Save and send test' }).click()
    await expect(page.getByText(/401 Unauthorized: the bot token is wrong/).first()).toBeVisible()
    // the last test and its reason head the channel's drawer
    if (await page.getByRole('dialog').count() === 0) await page.getByRole('button', { name: 'Edit Telegram' }).click()
    await expect(page.getByRole('dialog').getByText(/Tested .*: failed/)).toBeVisible()
  })

  test('Zalo OA: needs OA ID, recipient and a refresh token with its Secret key and App ID; each missing piece is reported at its field', async ({ page }) => {
    test.skip(true, "Zalo OA is hidden from Alert channels on purpose since #1344 (useChannels filters 'zalo' and 'zalo-personal')")
    await startWithSample(page)
    await page.goto('/settings/channels')
    await page.getByRole('button', { name: 'Set up Zalo OA' }).click()
    const d = page.getByRole('dialog')
    await d.getByLabel('OA ID', { exact: true }).fill('12345')
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(d.getByLabel('OA ID', { exact: true })).toHaveAccessibleDescription(/OA ID is a string of digits/)
    await d.getByLabel('OA ID', { exact: true }).fill('1234567890')
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(d.getByLabel('Recipient ID (user_id)', { exact: true })).toHaveAccessibleDescription(/user_id/)
    await d.getByLabel('Recipient ID (user_id)', { exact: true }).fill('2468013579')
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(d.getByLabel('Refresh token', { exact: true })).toHaveAccessibleDescription(/Enter the refresh token, or an access token/)
    await d.getByLabel('Refresh token', { exact: true }).fill('zalo-refresh-token-0123456789abcdef')
    await d.getByLabel('Secret key', { exact: true }).fill('app-secret-key-123')
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(d.getByLabel('App ID', { exact: true })).toHaveAccessibleDescription(/App ID is the number of your Zalo app/)
    await d.getByLabel('App ID', { exact: true }).fill('4318650137000000000')
    await d.getByRole('button', { name: 'Save and send test' }).click()
    await expect(page.getByText(/Zalo OA 1234567890 sent the test message to recipient 2468013579/).first()).toBeVisible()
  })

  test('Email: encryption changes the port, a wrong port/encryption pair is refused, an unreachable server fails the test', async ({ page }) => {
    await startWithSample(page)
    await page.goto('/settings/channels')
    await page.getByRole('button', { name: 'Edit Email' }).click()
    const d = page.getByRole('dialog')
    await d.getByLabel('Encryption', { exact: true }).selectOption('ssl')
    await expect(d.getByLabel('Port', { exact: true })).toHaveValue('465')
    await d.getByLabel('Encryption', { exact: true }).selectOption('starttls')
    await expect(d.getByLabel('Port', { exact: true })).toHaveValue('587')
    await d.getByLabel('Port', { exact: true }).fill('465')
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(d.getByLabel('Port', { exact: true })).toHaveAccessibleDescription(/Port 465 uses SSL\/TLS/)
    await d.getByLabel('Port', { exact: true }).fill('587')
    await d.getByLabel('Send to', { exact: true }).fill('it@acme.example, not-an-email')
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(d.getByLabel('Send to', { exact: true })).toHaveAccessibleDescription(/not-an-email is not a valid email address/)
    await d.getByLabel('Send to', { exact: true }).fill('it@acme.example; director@acme.example')
    await d.getByLabel('SMTP server', { exact: true }).fill('smtp.no-such-host.invalid')
    // a saved password stays only with the server it was saved for: the new server needs it typed again
    await d.getByLabel('SMTP password', { exact: true }).fill('app-password-1234')
    await d.getByRole('button', { name: 'Save and send test' }).click()
    await expect(page.getByText(/Could not connect to smtp\.no-such-host\.invalid/).first()).toBeVisible()
    await expect(page.getByText(/it@acme\.example, director@acme\.example/).first()).toBeVisible()
  })

  test('Webhook: a new channel needs a signing key, a bad URL is refused, random key works', async ({ page }) => {
    await startWithSample(page)
    await page.goto('/settings/channels')
    await page.getByRole('button', { name: 'Set up Webhook' }).click()
    const d = page.getByRole('dialog')
    await d.getByLabel('Webhook URL', { exact: true }).fill('not a url')
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(d.getByLabel('Webhook URL', { exact: true })).toHaveAccessibleDescription(/The webhook URL must start with https:\/\//)
    await d.getByLabel('Webhook URL', { exact: true }).fill('https://hooks.company.com/vedette')
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(d.getByLabel('Signing key', { exact: true })).toHaveAccessibleDescription(/webhook signing key/)
    await d.getByRole('button', { name: 'Generate random' }).click()
    await d.getByRole('button', { name: 'Save and send test' }).click()
    await expect(page.getByText('The webhook returned HTTP 200.').first()).toBeVisible()
  })

  test('removing a channel asks first and names the consequence; Cancel keeps it', async ({ page }) => {
    await startWithSample(page)
    await page.goto('/settings/channels')
    // Remove channel is in the channel's row menu
    const remove = async () => { await page.getByRole('button', { name: 'More actions for Telegram' }).click(); await page.getByRole('menuitem', { name: 'Remove channel' }).click() }
    await remove()
    await expect(page.getByRole('dialog')).toContainText('Future alerts will not be sent through it')
    await page.getByRole('dialog').getByRole('button', { name: 'Cancel' }).click()
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Edit Telegram' })).toBeVisible() // still there
    await remove()
    await page.getByRole('dialog').getByRole('button', { name: 'Delete' }).click()
    await expect(page.getByText('Channel Telegram and its saved key were removed.').first()).toBeVisible()
    await expect(page.getByRole('button', { name: 'Set up Telegram' })).toBeVisible()
  })

  test('quiet hours across midnight: summary is right, equal times are refused, saved values survive reload', async ({ page }) => {
    const errors = collectErrors(page)
    await startWithSample(page)
    await page.goto('/settings/channels#quiet-hours') // quiet hours sit under the channels, saved with the page's one save bar
    await expect(page.getByText('Quiet from 22:00 this evening until 06:30 the next morning.')).toBeVisible()
    await page.getByLabel('From', { exact: true }).fill('08:00')
    await page.getByLabel('Until', { exact: true }).fill('17:30')
    await expect(page.getByText('Quiet from 08:00 to 17:30 on the same day.')).toBeVisible()
    await page.getByLabel('Until', { exact: true }).fill('08:00')
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page.getByRole('alert')).toContainText('must not be the same')
    await page.getByLabel('Until', { exact: true }).fill('23:15')
    await page.getByLabel('From', { exact: true }).fill('23:00')
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page.getByText('Quiet hours saved.').first()).toBeVisible()
    await page.reload()
    await expect(page.getByLabel('From', { exact: true })).toHaveValue('23:00')
    await expect(page.getByLabel('Group messages for the same product', { exact: true })).toHaveCount(0) // grouping is gone: findings that alert are critical
    expect(errors).toEqual([])
  })

  test('an operator cannot manage channels', async ({ page }) => {
    await startWithSample(page)
    await asUser(page, 'u-op')
    await page.goto('/settings/channels')
    await expect(page.getByText('Alert channels needs a higher role')).toBeVisible()
    await expect(page.getByText(/Only the Admin role can open this section/)).toBeVisible()
    await expect(page.getByRole('button', { name: 'Edit Telegram' })).toHaveCount(0)
  })
})


test.describe('notify: approvers per channel and Zalo personal', () => {
  test('each channel type shows its own fields; Zalo OA and webhook say they only send a link', async ({ page }) => {
    test.skip(true, "Zalo OA is hidden from Alert channels on purpose since #1344 (useChannels filters 'zalo' and 'zalo-personal')")
    // V1 does not offer AI response, so a channel without approvals has no Approvals section at all; Slack (approvals on
    // in the sample data) can still turn them off
    const noApprovals = (d: ReturnType<Page['getByRole']>) => POST_V1_IN_UI ? expect(d.getByText(/This channel cannot take approvals/)).toBeVisible() : expect(d.getByText('Approvals', { exact: true })).toHaveCount(0)
    await startWithSample(page)
    await page.goto('/settings/channels')
    await page.getByRole('button', { name: 'Set up Zalo OA' }).click()
    let d = page.getByRole('dialog')
    await noApprovals(d)
    await expect(d.getByRole('switch', { name: APPROVE })).toHaveCount(0)
    await expect(d.getByLabel('SMTP server', { exact: true })).toHaveCount(0)
    await d.getByRole('button', { name: 'Cancel' }).click()
    await page.getByRole('button', { name: 'Set up Webhook' }).click()
    d = page.getByRole('dialog')
    await noApprovals(d)
    await expect(d.getByLabel('Chat ID', { exact: true })).toHaveCount(0)
    await d.getByRole('button', { name: 'Cancel' }).click()
    await page.getByRole('button', { name: 'Edit Slack' }).click()
    d = page.getByRole('dialog')
    await expect(d.getByLabel('Channel ID', { exact: true })).toBeVisible()
    await d.getByRole('switch', { name: APPROVE }).click()
    await expect(d.getByLabel('Channel ID', { exact: true })).toHaveCount(0) // Slack's channel ID and tokens belong to approvals only
    await expect(d.getByLabel('App-level token (xapp-…)', { exact: true })).toHaveCount(0)
  })

  test('Zalo personal: warning, sign in by QR, approvals on, two approvers with their own Zalo IDs, a bad ID is refused at the field', async ({ page }) => {
    test.skip(!POST_V1_IN_UI, 'post-v1 hidden: channel approvals belong to AI response, which v1 does not offer')
    const errors = collectErrors(page)
    await startWithSample(page)
    await page.goto('/settings/channels')
    await page.getByRole('button', { name: 'Set up Zalo personal' }).click()
    const d = page.getByRole('dialog')
    await expect(d.getByText(/Unofficial/)).toBeVisible()
    await expect(d.getByText(/^Not signed in\./)).toBeVisible()
    await expect(d.getByText(/Sign in to pick from the account's groups/)).toBeVisible()
    await d.getByRole('button', { name: 'Sign in with a QR code' }).click()
    await expect(d.getByRole('img', { name: /QR code/ })).toBeVisible()
    await expect(d.getByText(/Signed in as Vedette Box/)).toBeVisible({ timeout: 15_000 }) // the sample account scans by itself
    await d.getByLabel('Group or friend', { exact: true }).selectOption('8000000002')
    await expect(d.getByText('Alerts go to the group Night shift (ID 8000000002).')).toBeVisible()
    // a bad recipient is refused at the field that took it
    const find = d.getByLabel('Or find by invite link, phone number or ID', { exact: true })
    await find.fill('hello')
    await d.getByRole('button', { name: 'Find' }).first().click()
    await expect(find).toHaveAttribute('aria-invalid', 'true')
    await expect(d.getByText(/Enter a group invite link/)).toBeVisible()
    await d.getByRole('switch', { name: APPROVE }).click()
    await d.getByRole('button', { name: 'Add', exact: true }).click()
    await d.getByRole('button', { name: 'Add', exact: true }).click()
    const friends = d.getByLabel('Zalo friend', { exact: true })
    await expect(friends).toHaveCount(2)
    await friends.nth(0).selectOption('2938475610293847561')
    await d.getByLabel('Or find by phone number', { exact: true }).nth(1).fill('0912 345 678')
    await d.getByRole('button', { name: 'Find' }).nth(2).click()
    await expect(d.getByText('Zalo: Hoa Le (ID 4756102938475610293)')).toBeVisible()
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    // the dialog stays open: each approver is sent a confirm link and waits for them to open it
    await expect(d.getByText(/Waiting for (Minh Tran|Hoa Le) to open the link/)).toHaveCount(2)
    await page.reload()
    await page.getByRole('button', { name: 'Edit Zalo personal' }).click()
    await expect(page.getByRole('dialog').getByLabel('Or find by phone number', { exact: true })).toHaveCount(2)
    expect(errors).toEqual([])
  })

  test('Slack: approvals need at least one approver, and a viewer cannot be added', async ({ page }) => {
    test.skip(!POST_V1_IN_UI, 'post-v1 hidden: channel approvals belong to AI response, which v1 does not offer')
    await startWithSample(page)
    await page.goto('/settings/channels')
    await page.getByRole('button', { name: 'Edit Slack' }).click()
    const d = page.getByRole('dialog')
    await expect(d.getByLabel('Slack member ID', { exact: true })).toHaveCount(2)
    await d.getByRole('button', { name: /^Remove / }).first().click()
    await d.getByRole('button', { name: /^Remove / }).first().click()
    await expect(d.getByLabel('Slack member ID', { exact: true })).toHaveCount(0)
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(d.getByRole('alert')).toContainText('Add at least one approver')
    const options = await d.getByLabel('Add approver', { exact: true }).locator('option').allTextContents()
    expect(options.join(' ')).not.toMatch(/viewer/i)
  })
})

test.describe('notify: clean install', () => {
  test('incidents, channels and history say what to do first, with no sample data', async ({ page }) => {
    const errors = collectErrors(page)
    await finishClean(page)
    await page.goto('/incidents')
    await expect(page.getByText('No open incidents', { exact: true })).toBeVisible()
    await expect(page.getByRole('button', { name: 'Set up alert channels' }).first()).toBeVisible() // docs/UI.md §0: set up right here
    await expect(page.locator('main')).not.toContainText(/QNAP|FILESRV-OLD|185\.220|NAS-PHOTOS/)
    await shot(page, 'notify', 'clean-incidents')
    await expectAccessible(page, 'incidents clean')
    await page.getByRole('button', { name: 'Set up alert channels' }).first().click()
    await expect(page.getByRole('dialog')).toBeVisible()
    await page.keyboard.press('Escape')
    await page.goto('/settings/channels')
    await expect(page.getByRole('button', { name: /^Set up (Telegram|Slack|Email|Webhook)$/ })).toHaveCount(4)
    await expect(page.locator('main')).not.toContainText(/acme\.example|-1002145678901/)
    await shot(page, 'notify', 'clean-channels')
    await expectAccessible(page, 'channels clean')
    await page.getByRole('button', { name: 'Set up Telegram' }).click()
    const d = page.getByRole('dialog')
    // Channel approvals belong to AI response, which v1 does not offer
    if (POST_V1_IN_UI) {
      await d.getByRole('switch', { name: APPROVE }).click()
      await expect(d.getByText(/Add at least one approver|Who can approve/).first()).toBeVisible()
    }
    await d.getByLabel('Chat ID', { exact: true }).fill('-1001234567890')
    await d.getByLabel('Bot token', { exact: true }).fill(TOKEN)
    if (POST_V1_IN_UI) await d.getByRole('switch', { name: APPROVE }).click() // back off: no approver needed
    await d.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(page.getByText('Channel Telegram saved.').first()).toBeVisible()
    expect(errors).toEqual([])
  })
})

test.describe('notify: look and feel', () => {
  for (const scheme of ['light', 'dark'] as const) {
    test(`incidents, details and channels ${scheme}: no errors, no horizontal scroll, accessible, English only`, async ({ page }, info) => {
      const errors = collectErrors(page)
      await page.emulateMedia({ colorScheme: scheme })
      await startWithSample(page)
      for (const [name, path] of [['incidents', '/incidents'], ['detail-trap', '/incidents/al-4'], ['detail-ioc', '/incidents/al-6'], ['channels', '/settings/channels']] as const) {
        await page.goto(path)
        await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()
        await expect(page.getByRole('status').filter({ hasText: /^Loading$/ })).toHaveCount(0)
        await noHorizontalScroll(page)
        await shot(page, 'notify', `${name}-${info.project.name}-${scheme}`)
        const text = await page.locator('main').innerText()
        expect(text, `${name}: raw i18n key`).not.toMatch(/\b(notify|common|logs):[a-zA-Z.]+/)
        expect(text, `${name}: Vietnamese text`).not.toMatch(VI)
        await expectAccessible(page, `${name} ${scheme}`)
      }
      expect(errors).toEqual([])
    })
  }

  test('phone: channel dialogs fit the screen and buttons are at least 30px tall', async ({ page, isMobile }) => {
    test.skip(!isMobile, 'phone only')
    await startWithSample(page)
    await page.goto('/settings/channels')
    for (const name of ['Edit Email', 'Edit Slack']) {
      await page.getByRole('button', { name }).click()
      // the sheet slides in from the right: it fits once the slide has ended
      const edges = async () => { const b = (await page.getByRole('dialog').boundingBox())!; return { left: b.x, right: b.x + b.width } }
      await expect.poll(async () => (await edges()).right).toBeLessThanOrEqual(page.viewportSize()!.width + 1)
      expect((await edges()).left).toBeGreaterThanOrEqual(0)
      await noHorizontalScroll(page)
      for (const b of await page.getByRole('dialog').locator('button:not([role=switch]):not([role=combobox]):not([role=checkbox])').all()) { // switches and checkboxes have a larger invisible tap area
        if (!(await b.isVisible())) continue
        const bb = await b.boundingBox()
        if (bb) expect(bb.height, await b.innerText()).toBeGreaterThanOrEqual(30)
      }
      await shot(page, 'notify', `dialog-${name.slice(5).toLowerCase()}-mobile`)
      await page.keyboard.press('Escape')
    }
  })
})
