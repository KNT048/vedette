// QA as a real user for the scan module (English-only UI), the Scans page (#850): IT operator watches and stops scans,
// admin turns engines on and off (Advanced) and sets the scan policy, director (viewer), clean install. Scan now sits where the person
// is: Scan network now is the page's action and in the Devices page header; Scan selected in the Devices list's toolbar; Check this device now and the
// safe check button under Last checks on the device page.
// Run: pnpm exec playwright test -c playwright.qa.config.ts e2e/qa/scan.spec.ts
import { expect, test, type Page } from '@playwright/test'
import { collectErrors, expectAccessible, shot, turnOnModules, finishSetup } from '../helpers'

const DB = 'vedette-mock-db-v4'
const DIACRITICS = /[àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđ]/i

async function sample(page: Page) {
  await page.goto('/setup')
  await page.evaluate(() => localStorage.clear())
  await page.goto('/setup')
  await expect(page).toHaveURL(/\/setup/)
  await page.getByRole('checkbox', { name: 'I have read, understood and agree to the terms of use' }).click() // The terms of use come first
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('button', { name: 'Use sample data' }).click()
  await expect(page).not.toHaveURL(/\/setup/)
  await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()
  await turnOnModules(page, ['Safe checks']) // A Preview module, off by default
}
/** Clean install; `commit` = mark the scan commitment at the network step (as a real user who chooses to scan right away). */
async function clean(page: Page, commit = false) {
  await page.goto('/setup')
  await page.evaluate(() => localStorage.clear())
  await page.goto('/setup')
  await page.getByRole('checkbox', { name: 'I have read, understood and agree to the terms of use' }).click() // The terms of use come first
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel('Setup code', { exact: true }).fill('setup-code-demo') // The code the mock accepts
  await page.getByLabel('Organization name', { exact: true }).fill('Test Company')
  await page.getByLabel('Admin name', { exact: true }).fill('Test Admin')
  await page.getByLabel('Sign-in email', { exact: true }).fill('admin@test.example')
  await page.getByLabel('Password', { exact: true }).fill('a-long-test-password-123')
  await page.getByLabel('Repeat password', { exact: true }).fill('a-long-test-password-123')
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel(/^Range 1/).fill('10.20.0.0/24')
  if (commit) await page.getByRole('checkbox', { name: /I confirm the networks above/ }).check()
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByRole('radio', { name: /Mid-size business/ }).click()
  await finishSetup(page)
  await expect(page).not.toHaveURL(/\/setup/)
  await turnOnModules(page, ['Safe checks']) // No bundle turns on the scan module, a preview one
}
async function patchDb(page: Page, patch: Record<string, unknown>) {
  await page.evaluate(([k, p]) => {
    const db = JSON.parse(localStorage.getItem(k as string) ?? '{}')
    Object.assign(db, p)
    localStorage.setItem(k as string, JSON.stringify(db))
  }, [DB, patch] as const)
  await page.reload()
}
const loginAs = (page: Page, userId: 'u-admin' | 'u-op' | 'u-view') => patchDb(page, { core_session: { userId } })
async function theme(page: Page, t: 'light' | 'dark') {
  await page.evaluate((v) => localStorage.setItem('vedette-theme', v), t)
  await page.reload()
}
const noHScroll = async (page: Page, where: string) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), `${where}: horizontal scroll`).toBeLessThanOrEqual(1)
const english = async (page: Page, where: string) => {
  const text = await page.evaluate(() => document.body.innerText)
  expect(text.match(DIACRITICS)?.[0] ?? null, `${where}: Vietnamese text left in the UI`).toBeNull()
}
/** Turn on the scan-credentialed module (off by default) the way an admin does in Settings, Modules. */
async function enableCred(page: Page) {
  await page.evaluate((k) => {
    const db = JSON.parse(localStorage.getItem(k) ?? '{}')
    db.core_modules = (db.core_modules ?? []).map((m: { id: string }) => (m.id === 'scan-credentialed' ? { ...m, enabled: true, enabled_at: new Date().toISOString() } : m))
    localStorage.setItem(k, JSON.stringify(db))
  }, DB)
  await page.reload()
}
const KEY = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACBXAMPLEKEYAMPLEKEYAMPLEKEYAMPLEKEYWXYZ\n-----END OPENSSH PRIVATE KEY-----'

/** Every run: a table on desktop, a list of cards on a phone (same name). */
const runsList = (page: Page) => page.getByRole('table', { name: 'Runs of every engine' }).or(page.getByRole('list', { name: 'Runs of every engine' }))

/** Start a LAN vulnerability check (Nuclei, POST /scans/runs) as its schedule or a KEV rescan would: its history, progress and Stop. */
async function startChecks(page: Page, targets: string[]) {
  await page.goto('/scans?tab=runs') // the app (and its mock API) is up before the request
  await expect(page.getByRole('heading', { level: 1, name: 'Scans' })).toBeVisible()
  return page.evaluate(async (ids) => (await fetch('/api/v1/scans/runs', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ targets: ids }) })).status, targets)
}
const engine = (page: Page, name: RegExp) => page.getByRole('listitem', { name })
/** No request answers 404. */
function notFound(page: Page) {
  const seen: string[] = []
  page.on('response', (r) => { if (r.status() === 404) seen.push(new URL(r.url()).pathname) })
  return () => seen
}
const no404 = (errors: string[], unexpected: () => string[]) => { expect(unexpected()).toEqual([]); return errors.filter((e) => !/status of 404/.test(e)) }

test.describe('scan: IT operator', () => {
  test.beforeEach(async ({ page }) => { await sample(page); await loginAs(page, 'u-op') })

  test('Scans › Advanced: every engine by group, its memory and runs, Preview labels; the menu has no Vulnerability scans', async ({ page }) => {
    const errors = collectErrors(page)
    const nf = notFound(page)
    await page.goto('/scans?tab=engines') // the engines are on Scans › Advanced
    await expect(page.getByRole('heading', { level: 1, name: 'Scans' })).toBeVisible()
    for (const g of ['Discover', 'Identify', 'Check vulnerabilities', 'Traps']) await expect(page.getByRole('heading', { level: 2, name: g })).toBeVisible()
    const nuclei = engine(page, /Safe checks \(Nuclei\)/)
    await expect(nuclei.getByText('Preview')).toBeVisible()
    await expect(nuclei.getByText(/up to 1\.1 GB while on \(shared scan container\)/)).toBeVisible()
    await expect(nuclei.getByText(/devices checked/)).toBeVisible() // the last run, in words
    await expect(engine(page, /Service versions \(nmap\)/).getByText('Follows Network discovery (nmap)')).toBeVisible()
    await expect(nuclei.getByRole('switch')).toBeDisabled() // turning engines on or off is an administrator's
    await expect(page.getByText('Only an admin can turn engines on or off.')).toBeVisible()
    await expect(page.getByRole('link', { name: /Vulnerability scans/ })).toHaveCount(0)
    await english(page, 'scans')
    expect(no404(errors, nf)).toEqual([])
  })

  test('old links land on their new place; ?tab= opens the tab; reload keeps it; an unknown tab falls back', async ({ page }) => {
    await page.goto('/scans')
    await expect(page.getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true')
    await page.goto('/scans?tab=safety') // Safety became Scan policy
    await expect(page).toHaveURL(/\/scans\?tab=policy$/)
    await expect(page.getByRole('tab', { name: 'Scan policy' })).toHaveAttribute('aria-selected', 'true')
    await page.goto('/scans?target=a-web01') // an old link: the device page, with its check buttons
    await expect(page).toHaveURL(/\/devices\/a-web01\?tab=checks$/)
    await expect(page.getByRole('button', { name: 'Check this device now', exact: true })).toBeVisible()
    await page.goto('/settings/scanning?tab=probes') // the old Settings page lands on Scans; the probe log is a part of Advanced
    await expect(page).toHaveURL(/\/scans\?tab=engines#probes$/)
    await expect(page.getByRole('tab', { name: 'Advanced' })).toHaveAttribute('aria-selected', 'true')
    await page.reload()
    await expect(page.getByRole('tab', { name: 'Advanced' })).toHaveAttribute('aria-selected', 'true')
    await page.getByRole('tab', { name: 'Runs' }).click()
    await expect(page).toHaveURL(/tab=runs/)
    await page.goto('/scans?tab=nonsense')
    await expect(page.getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true')
  })

  test('the Devices list: "Scan selected" checks the ticked devices and shows the run; the device page has "Check this device now" and the vulnerability check named by its count', async ({ page }) => {
    await loginAs(page, 'u-admin') // the discovery run is an administrator's (contract)
    await page.goto('/devices')
    await page.getByRole('checkbox', { name: 'Select FW-HQ' }).click()
    await page.getByRole('checkbox', { name: 'Select WEB01' }).click()
    await page.getByRole('button', { name: 'Scan selected (2)' }).click()
    // the run shows in its button, in place in the toolbar; its progress opens from it
    await page.getByRole('button', { name: 'Scanning…' }).click()
    const run = page.getByRole('dialog', { name: 'Check 2 devices' })
    await expect(run.getByRole('progressbar')).toBeVisible()
    await page.goto('/devices/a-nas02?tab=checks') // a device with a finding a vulnerability check can run on
    const check = page.getByRole('button', { name: 'Check this device now', exact: true })
    await expect(check).toBeEnabled() // one nmap run at a time: this check waits its turn
    await expect(check).toHaveAccessibleDescription(/Queued behind “Check 2 devices”; it starts in about (a minute|\d+ minutes)$/)
    await page.getByRole('button', { name: /^Check \d+ (suspected|confirmed) findings?/ }).click()
    await page.getByRole('button', { name: 'Checking…' }).click()
    await expect(page.getByRole('dialog').getByRole('link', { name: 'Open the run' })).toBeVisible()
  })

  test('a vulnerability check to the end: progress on the Safe checks card, the shell indicator, per-device results on the run page', async ({ page }) => {
    expect(await startChecks(page, ['a-nas02'])).toBe(201) // fragile: only a person's own pick scans it
    await page.goto('/scans?tab=engines')
    const nuclei = engine(page, /Safe checks \(Nuclei\)/)
    await expect(nuclei.getByText('Running', { exact: true })).toBeVisible()
    await expect(nuclei.getByRole('progressbar').first()).toBeVisible()
    await expect(page.getByRole('link', { name: '1 scan running' }).first()).toBeVisible()
    await nuclei.getByRole('link', { name: 'Open the run' }).first().click()
    await expect(page.getByRole('heading', { level: 1, name: 'Vulnerability checks of 1 device' })).toBeVisible()
    await expect(page.getByRole('progressbar', { name: /^Progress of / })).toBeVisible()
    await expect(page.getByText('Done: 1 of 1 devices')).toBeVisible({ timeout: 40_000 }) // the dev mock scans a device in 15 s, read every 5 s (#830)
    const dev = page.getByRole('region', { name: '1 device or address' })
    await expect(dev.getByRole('listitem')).toContainText(/CVE-2022-27593: the scan template matches/)
    await expect(dev.getByRole('link', { name: 'NAS-PHOTOS' })).toHaveAttribute('href', '/devices/a-nas02')
    await expect(dev.getByRole('link', { name: 'Open finding' })).toHaveAttribute('href', /^\/findings\/f-/) // the finding the check confirmed
    await page.goto('/scans?tab=engines#probes')
    await expect(page.getByText(/\d+ lines now/)).toBeVisible()
  })

  /** Stop the running check from the Safe checks card: the card asks first, then stops. */
  async function stopFromCard(page: Page) {
    await engine(page, /Safe checks \(Nuclei\)/).getByRole('button', { name: 'Stop now' }).first().click() // the running one comes first, a queued one after it
    await page.getByRole('dialog', { name: 'Stop this scan now?' }).getByRole('button', { name: 'Stop the scan' }).click()
  }

  test('a second check waits its turn behind the running one and says so', async ({ page }) => {
    expect(await startChecks(page, ['a-web01', 'a-nas02'])).toBe(201)
    expect(await startChecks(page, ['a-nas02'])).toBe(201) // one scan at a time on the box: the second one is queued, not refused
    await page.goto('/scans?tab=runs')
    await expect(runsList(page).getByText(/^Queued behind /).first()).toBeVisible()
  })

  test('"Stop now": the box stops within 5 seconds, devices not reached are untouched', async ({ page }) => {
    expect(await startChecks(page, ['a-web01', 'a-nas02'])).toBe(201)
    await page.goto('/scans?tab=engines')
    const nuclei = engine(page, /Safe checks \(Nuclei\)/)
    await expect(nuclei.getByRole('progressbar').first()).toBeVisible() // the first device has started, so "untouched" is about the second one
    const states = () => page.evaluate(async () => ((await (await fetch('/api/v1/scans/runs')).json()).items as { status: string }[]).map((r) => r.status))
    expect(await states()).toContain('running')
    await stopFromCard(page)
    const t0 = Date.now()
    await expect.poll(states, { timeout: 5000, message: 'the box stops the scan within 5 seconds' }).not.toContain('running')
    expect(Date.now() - t0, 'stopping must finish in 5 seconds or less').toBeLessThanOrEqual(5000)
    await expect(nuclei.getByText(/, stopped\.$/)).toBeVisible({ timeout: 10_000 }) // the card reads the box every 5 seconds; its Last run line ends with the word stopped
    await page.goto('/scans?tab=runs')
    await runsList(page).getByRole('row').or(runsList(page).getByRole('listitem')).filter({ has: page.getByText('Stopped', { exact: true }) }).first().getByRole('link').first().click()
    await expect(page).toHaveURL(/\/runs\/run-/) // the list's own cards say "You pressed Stop now" too: wait for the run page first
    await expect(page.getByText(/You pressed Stop now/).first()).toBeVisible()
    await page.reload()
    await expect(page.getByText(/You pressed Stop now/).first()).toBeVisible()
    await expect(page.getByText(/This device was not touched/).first()).toBeVisible()
  })

  test('reload in the middle of a scan still shows progress and Stop now', async ({ page }) => {
    expect(await startChecks(page, ['a-web01', 'a-nas02'])).toBe(201)
    await page.goto('/scans?tab=engines')
    const nuclei = engine(page, /Safe checks \(Nuclei\)/)
    await expect(nuclei.getByRole('button', { name: 'Stop now' })).toBeVisible()
    await page.reload()
    await expect(nuclei.getByRole('progressbar').first()).toBeVisible()
    await stopFromCard(page)
    await expect(nuclei.getByText(/, stopped\.$/)).toBeVisible({ timeout: 6000 })
  })

  test('probe log: filter, CSV download; the auto rescan switch is admin only', async ({ page }) => {
    await page.goto('/scans?tab=engines#probes') // the probe log is a part of Scans › Advanced
    const [dl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download CSV' }).click()])
    expect(dl.suggestedFilename()).toBe('vedette-probe-log.csv')
    await page.getByLabel('Filter by target, check, result', { exact: true }).fill('nothing-matches-this')
    await expect(page.getByText('No request matches.').first()).toBeVisible()
    await page.goto('/scans?tab=engines#nuclei')
    await expect(page.getByRole('switch', { name: /Check again automatically when a new KEV/ })).toBeDisabled()
    await expect(page.getByText(/Requires Admin role/).first()).toBeVisible()
  })

  test('keyboard: the stop dialog returns focus to its button on close', async ({ page }) => {
    expect(await startChecks(page, ['a-web01', 'a-nas02'])).toBe(201)
    await page.goto('/scans?tab=engines')
    const btn = engine(page, /Safe checks \(Nuclei\)/).getByRole('button', { name: 'Stop now' })
    await btn.focus()
    await page.keyboard.press('Enter')
    await expect(page.getByRole('dialog', { name: 'Stop this scan now?' })).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(btn).toBeFocused()
  })
})

test.describe('scan: admin sets engines and the shared safety block', () => {
  test.beforeEach(async ({ page }) => { await sample(page); await loginAs(page, 'u-admin') })

  test('turning off Network discovery names what stops with it; on again from the same switch', async ({ page }) => {
    await page.goto('/scans?tab=engines') // the engines are on Scans › Advanced
    const disc = engine(page, /Network discovery \(nmap\)/)
    await disc.getByRole('switch').click()
    const dlg = page.getByRole('dialog', { name: 'Turn off Network discovery (nmap)?' })
    await expect(dlg).toContainText('This also stops: Service versions (nmap), SNMP reading.')
    await dlg.getByRole('button', { name: 'Turn off' }).click()
    await expect(disc.getByRole('switch')).not.toBeChecked()
    await page.reload()
    await expect(disc.getByRole('switch')).not.toBeChecked()
    await disc.getByRole('switch').click()
    await expect(disc.getByRole('switch')).toBeChecked()
  })

  test('Scan network now from the page header; one at a time: another check is locked with the reason and a link', async ({ page }) => {
    await page.goto('/scans')
    await page.getByRole('button', { name: 'Scan network now' }).click()
    await expect(page.getByRole('progressbar').first()).toBeVisible()
    await page.goto('/devices/a-nas02?tab=checks') // a device with a finding a vulnerability check can run on
    const check = page.getByRole('button', { name: 'Check this device now', exact: true })
    await expect(check).toBeEnabled() // not refused: it waits behind the sweep
    await expect(check).toHaveAccessibleDescription(/Queued behind “LAN sweep .*”; it starts in about (a minute|\d+ minutes)$/)
  })

  test('the box itself is never part of a scan, and says so where its check button would be', async ({ page }) => {
    await page.goto('/devices/a-box?tab=checks')
    await expect(page.getByText('The Vedette box itself is never part of a network scan.').first()).toBeVisible()
    await expect(page.getByRole('button', { name: 'Check this device now', exact: true })).toHaveCount(0)
  })

  test('a deep link opens the engine\'s own card: the devices with SNMP, OpenVAS needs; OpenVAS also on External exposure', async ({ page }) => {
    await page.goto('/scans?tab=engines#snmp')
    // SNMP is set up on each device's page: the card lists the devices that have it, each a link to its SNMP section
    await expect(engine(page, /SNMP reading/).getByRole('list', { name: 'Devices with SNMP set up' }).getByRole('link', { name: 'FW-HQ' })).toHaveAttribute('href', '/devices/a-fw01#device-snmp')
    await page.goto('/scans?tab=engines#openvas')
    await expect(engine(page, /OpenVAS deep scan/).getByText(/Memory of this box/)).toBeVisible()
    await page.goto('/exposure?tab=settings') // OpenVAS is on by default: its panel on External exposure says so
    await expect(page.getByRole('region', { name: 'Optional deep scan: OpenVAS' })).toBeVisible()
  })

  test('scan policy: scope and commitment, fragile types; bad input shows the error, typed data kept; good input saves and persists', async ({ page }) => {
    await page.goto('/scans?tab=policy')
    await expect(page.getByRole('list', { name: 'Network ranges' })).toContainText('192.168.10.0/24')
    await expect(page.getByText(/^Confirmed on .* by admin@acme\.example\.$/)).toBeVisible()
    await expect(page.getByRole('button', { name: 'About Networks' })).toHaveAccessibleDescription(/Scans of your public targets follow their own testing terms and are not covered here yet/)
    await expect(page.getByRole('link', { name: /fragile devices? today/ })).toHaveAttribute('href', '/devices?show=fragile')
    const excl = page.getByRole('list', { name: 'Exclusions' })
    const save = page.getByRole('button', { name: 'Save settings' })
    const add = async (value: string) => {
      await page.getByRole('button', { name: 'Add exclusion' }).click()
      const dlg = page.getByRole('dialog', { name: 'Add an exclusion' })
      await dlg.getByLabel('IP address or network', { exact: true }).fill(value)
      await dlg.getByRole('button', { name: 'Add exclusion' }).click()
      return dlg
    }
    const bad = await add('abc')
    await expect(bad).toContainText('Enter one IP (192.168.10.10) or a network')
    await expect(bad.getByLabel('IP address or network', { exact: true })).toHaveValue('abc') // what was typed stays
    await bad.getByLabel('IP address or network', { exact: true }).fill('192.168.10.250')
    await bad.getByRole('button', { name: 'Add exclusion' }).click()
    await expect(bad).toHaveCount(0)
    await add('192.168.20.0/28')
    await expect(excl).toContainText('192.168.10.250')
    await expect(excl).toContainText('192.168.20.0/28')
    await page.getByLabel('From', { exact: true }).fill('05:00')
    await page.getByLabel('Until', { exact: true }).fill('05:00')
    await save.click()
    await expect(page.getByRole('alert')).toContainText('cannot be the same')
    await expect(excl).toContainText('192.168.20.0/28') // the unsaved list is still there
    await page.getByLabel('From', { exact: true }).fill('22:00')
    for (const d of [1, 2, 3, 4, 5, 6, 7]) await page.locator(`#day-${d}`).click()
    await save.click()
    await expect(page.getByRole('alert')).toContainText('at least one day')
    for (const d of [1, 2, 3, 4, 5, 6, 7]) await page.locator(`#day-${d}`).click()
    await page.locator('#speed-rps').selectOption('10')
    await save.click()
    await expect(page.getByText('Scan policy saved').first()).toBeVisible()
    await page.reload()
    await expect(page.getByRole('list', { name: 'Exclusions' })).toContainText('192.168.10.250')
    await expect(page.getByRole('list', { name: 'Exclusions' })).toContainText('192.168.20.0/28')
    await expect(page.locator('#speed-rps')).toHaveValue('10')
    await expect(page.getByText('No changes, no denial of service')).toBeVisible()
  })

  test('Nuclei schedule: a time outside the shared window is moved into it and says so; a time inside it is kept', async ({ page }) => {
    await page.goto('/scans?tab=engines#nuclei')
    await page.getByRole('button', { name: 'Change the schedule of Safe checks' }).click()
    const dlg = page.getByRole('dialog', { name: 'Schedule: Safe checks' })
    await dlg.getByLabel('At', { exact: true }).fill('12:00')
    await dlg.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(dlg).toHaveCount(0)
    const card = engine(page, /Safe checks \(Nuclei\)/)
    await expect(card.getByText(/at 12:00, in the scan window/)).toBeVisible()
    await expect(card.getByText(/Next start: .*22:00/)).toBeVisible() // the window opens at 22:00: that is when it starts
    await page.getByRole('button', { name: 'Change the schedule of Safe checks' }).click()
    await dlg.getByLabel('At', { exact: true }).fill('23:00')
    await dlg.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(dlg).toHaveCount(0)
    await expect(card.getByText(/Next start: .*23:00/)).toBeVisible()
  })

  // V1 does not offer the credentialed scan (no backend yet); the GUI is kept for post-v1, so the test is kept, skipped.
  test.skip('credentialed scan: module-off message; then wrong key/port/account show errors in place; the private key never comes back', async ({ page }) => {
    await page.goto('/settings/scanning?tab=credentialed')
    await expect(page.getByText('Credentialed scan module is off')).toBeVisible()
    await enableCred(page)
    await page.goto('/settings/scanning?tab=credentialed')
    const save = page.getByRole('button', { name: 'Save key' })
    await save.click()
    await expect(page.getByRole('alert')).toContainText('Choose the target server')
    // only servers are offered, not cameras, printers or PCs
    const options = await page.getByLabel('Target server', { exact: true }).locator('option').allTextContents()
    expect(options.some((o) => /CAM-|HP-M404|CANON|PC-/.test(o)), options.join(' | ')).toBe(false)
    await page.getByLabel('Target server', { exact: true }).selectOption({ index: 1 })
    await page.getByLabel('SSH port', { exact: true }).fill('99999')
    await save.click()
    await expect(page.getByRole('alert')).toContainText('SSH port')
    await page.getByLabel('SSH port', { exact: true }).fill('22')
    await page.getByRole('textbox', { name: 'Account', exact: true }).fill('Root User')
    await save.click()
    await expect(page.getByRole('alert')).toContainText('account name')
    await page.getByRole('textbox', { name: 'Account', exact: true }).fill('vedette-scan')
    await page.getByLabel('SSH private key', { exact: true }).fill('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample vedette')
    await save.click()
    await expect(page.getByRole('alert')).toContainText('public key')
    await page.getByLabel('SSH private key', { exact: true }).fill('-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----')
    await save.click()
    await expect(page.getByRole('alert')).toContainText('too short')
    await page.getByLabel('SSH private key', { exact: true }).fill(KEY)
    await save.click()
    await expect(page.getByText(/ends with ••••WXYZ/).first()).toBeVisible()
    expect(await page.evaluate((k) => localStorage.getItem(k) ?? '', DB)).not.toContain('EAMPLEKEY')
    expect(await page.content()).not.toContain('AMPLEKEYAMPLEKEY')
    await page.reload()
    await expect(page.getByText(/••••WXYZ/)).toBeVisible()
    await page.getByRole('button', { name: /^Check connection to/ }).click()
    await expect(page.getByText(/Connected|Cannot connect/).first()).toBeVisible()
    await page.getByRole('button', { name: /^Remove the scan account of/ }).click()
    await page.keyboard.press('Escape')
    await expect(page.getByText(/••••WXYZ/)).toBeVisible()
    await page.getByRole('button', { name: /^Remove the scan account of/ }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Remove', exact: true }).click()
    await expect(page.getByText(/••••WXYZ/)).toHaveCount(0)
    await english(page, 'credentialed')
  })
})

test.describe('scan: director (viewer)', () => {
  test('can read engines, the policy and the runs; switches and edits are locked with a reason', async ({ page }) => {
    await sample(page)
    await loginAs(page, 'u-view')
    await page.goto('/scans?tab=engines')
    await expect(engine(page, /Network discovery \(nmap\)/).getByRole('switch')).toBeDisabled()
    await expect(page.getByText('Only an admin can turn engines on or off.')).toBeVisible()
    await page.goto('/scans?tab=policy')
    await expect(page.getByText('Only an admin can change these settings')).toBeVisible()
    await expect(page.getByRole('button', { name: 'Save settings' })).toHaveCount(0) // the save is an administrator's: the page says so in one line
    await expect(page.getByRole('button', { name: 'Add range' })).toBeDisabled()
    await page.goto('/scans?tab=runs')
    await expect(runsList(page)).toBeVisible()
  })
})

test.describe('scan: clean install', () => {
  test('no history or sample numbers; what is missing is fixed where it is: the ranges and the commitment in a dialog', async ({ page }) => {
    const errors = collectErrors(page)
    const nf = notFound(page)
    await clean(page)
    await page.goto('/scans?tab=policy')
    await expect(page.getByText('Not confirmed yet: no active scan leaves the box until you tick it.')).toBeVisible()
    await page.getByRole('button', { name: 'About What Vedette never does' }).click()
    await expect(page.getByRole('dialog', { name: 'About What Vedette never does' }).getByText(/Never plants a file/)).toBeVisible() // the never-do list is there before anything runs
    await page.goto('/scans?tab=runs')
    await expect(page.getByText(/^No run yet\./).first()).toBeVisible()
    for (const tab of ['overview', 'policy', 'runs', 'engines']) {
      await page.goto(`/scans?tab=${tab}`)
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
      for (const sample of ['NAS-PHOTOS', 'FW-HQ', 'CVE-2022-27593', '192.168.10.250', '192.168.10.21']) await expect(page.locator('main'), `${tab}: ${sample}`).not.toContainText(sample)
    }
    await page.goto('/scans?tab=engines#nuclei')
    await expect(page.getByText(/nothing runs until the scan scope commitment is ticked/)).toBeVisible()
    await page.goto('/devices')
    await expect(page.getByText('The scan commitment is not given yet.')).toBeVisible()
    await page.getByRole('button', { name: 'Confirm the scope' }).click()
    const dlg = page.getByRole('dialog', { name: 'Confirm what Vedette may scan' })
    await expect(dlg.getByRole('list', { name: 'Ranges now' })).toContainText('10.20.0.0/24')
    await dlg.getByRole('checkbox', { name: /I confirm these network/ }).click()
    await dlg.getByRole('button', { name: 'Confirm the scope' }).click()
    await expect(page.getByText('Network ranges saved and confirmed').first()).toBeVisible()
    await english(page, 'clean scanning')
    expect(no404(errors, nf)).toEqual([])
  })

  test('when the scanner is not available, the Nuclei schedule says why nothing runs', async ({ page }) => {
    await clean(page, true)
    // Set before the app loads: a clean install keeps writing its store (public IP detection), which can overwrite a patch made while it runs.
    await page.addInitScript((k) => {
      const db = JSON.parse(localStorage.getItem(k) ?? '{}')
      db.scan_scanner = { available: false }
      localStorage.setItem(k, JSON.stringify(db))
    }, DB)
    await page.goto('/scans?tab=engines#nuclei')
    await expect(page.getByText(/nothing runs while the vulnerability scanner is not available/)).toBeVisible()
  })
})

test.describe('scan: screenshots and accessibility', () => {
  for (const t of ['light', 'dark'] as const) {
    test(`screens in ${t}`, async ({ page }, info) => {
      test.setTimeout(150_000)
      const errors = collectErrors(page)
      const nf = notFound(page)
      await sample(page)
      await loginAs(page, 'u-admin')
      await theme(page, t)
      const tag = `${info.project.name}-${t}`
      for (const tab of ['overview', 'policy', 'runs', 'engines']) {
        await page.goto(`/scans?tab=${tab}`)
        await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()
        await expect(page.getByRole('status').filter({ hasText: /^Loading$/ })).toHaveCount(0)
        await shot(page, 'scan', `${tab}-${tag}`)
        await noHScroll(page, `${tab} ${tag}`)
        await english(page, `${tab} ${tag}`)
        await expectAccessible(page, `${tab} ${tag}`)
      }
      // No Credentialed scan tab in v1, so no shot of it.
      expect(no404(errors, nf)).toEqual([])
    })
  }
})
