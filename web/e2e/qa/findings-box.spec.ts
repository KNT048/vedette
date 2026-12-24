// QA as a real user for findings and mitigation (S-MIT-1, S-MIT-3, S-SCAN-3, S-AI-2): the Findings list, the finding page with its
// "What to do" part, the status dialog, "Applied", the device panel, roles, empty and error states.
// Runs on the dev server (playwright.qa.config.ts, http://localhost:5173). Two ways to run it, with the same steps:
//   make dev                                                      every module is the mock (sample data);
//   make dev-api REAL=core,inventory,feeds,findings,mitigation    the real Go backend: prepare the box once with web/e2e/qa/real-box.mjs
//                                                                 (real /setup, accounts admin@qa.test, op@qa.test, view@qa.test with the password in
//                                                                 FINDINGS_QA_PASSWORD, KEV, three devices) and seed the recommendation pack
//                                                                 (VEDETTE_SEED_PACKS_DB=.dev/vedette.db go test ./modules/mitigation -run TestGUIReal_Seed).
//                                                                 Run with FINDINGS_REAL=1. The box has no AI wired yet: the AI buttons are locked there.
// The spec changes findings (status, "Applied") on the box it runs against and puts the status back to open.
import { expect, test, type Page } from '@playwright/test'
import { collectErrors, expectAccessible, shot, startWithSample } from '../helpers'

test.describe.configure({ retries: 1 })
const REAL = !!process.env.FINDINGS_REAL
const USER = { admin: 'u-admin', operator: 'u-op', viewer: 'u-view' } as const
type Role = keyof typeof USER
const EMAIL: Record<Role, string> = { admin: 'admin@qa.test', operator: 'op@qa.test', viewer: 'view@qa.test' }
const PACK_CVE = 'CVE-2022-27593'
const NAS_IP = '192.168.10.21' // the device the pack finding is on, on the mock and on the box (real-box.mjs)
// The sample's CVE on an exploited list without a confirmed pack (WordPress). On the box any CVE without a pack will do.
const NOPACK_CVE = REAL ? null : 'CVE-2026-119977'

async function asMockRole(page: Page, role: Role) {
  await startWithSample(page)
  // before every page load (as reports.spec.ts): a late write of the page already open cannot put the old session back
  await page.addInitScript((u) => {
    try {
      const k = 'vedette-mock-db-v4'
      const raw = localStorage.getItem(k)
      if (raw) { const db = JSON.parse(raw); db.core_session = { userId: u }; localStorage.setItem(k, JSON.stringify(db)) }
    } catch { /* no storage: the page keeps its session */ }
  }, USER[role])
}
async function login(page: Page, role: Role) {
  await page.goto('/login')
  for (let attempt = 0; attempt < 10; attempt++) { // the box checks one password at a time: busy answers 503
    const r = await page.request.post('/api/v1/auth/login', { data: { email: EMAIL[role], password: process.env.FINDINGS_QA_PASSWORD } })
    if (r.status() !== 503) { expect(r.ok(), `login as ${role}: ${r.status()}`).toBe(true); return }
    await page.waitForTimeout(500)
  }
  throw new Error('the box stayed busy')
}
const start = async (page: Page, role: Role = 'operator', path = '/findings') => {
  if (REAL) await login(page, role)
  else await asMockRole(page, role)
  await page.goto(path)
}
const h1 = (page: Page) => page.getByRole('heading', { level: 1 }).first()
const toast = (page: Page, re: RegExp) => expect(page.locator('[data-sonner-toast]').filter({ hasText: re }).first()).toBeVisible()
const noHScroll = async (page: Page, where: string) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), `${where}: horizontal scroll`).toBeLessThanOrEqual(1)
/** The cards of the Open list: one per fix (By fix) or one per software line inside a device (By device). */
const fixCards = (page: Page) => page.getByRole('region', { name: /^Open findings by (fix|device)$/ }).getByRole('button', { name: / \d+( CVEs?)?$/ })
const search = (page: Page) => page.getByRole('searchbox', { name: 'Search the open findings' })
/** The number of open findings: the All urgency chip of the Open list ("All 20"). */
const openCount = async (page: Page) => {
  const all = page.getByRole('radio', { name: /^All \d+$/ })
  await expect(all).toBeVisible()
  return Number((await all.innerText()).match(/\d+$/)![0])
}

/** The id of the first finding of a CVE (pack) or of any other CVE (no pack), read from the lists' own API (the same on the mock and on the box). */
async function findingId(page: Page, which: 'pack' | 'nopack'): Promise<string> {
  const cve = which === 'pack' ? PACK_CVE : NOPACK_CVE
  await page.goto('/findings')
  await expect(page.getByRole('radio', { name: /^All \d+$/ })).toBeVisible()
  const rows = await page.evaluate(async (q) => {
    const r = await fetch(`/api/v1/findings/devices?limit=100${q ? `&q=${q}` : ''}`)
    const body = (await r.json()) as { items: { blocks: { findings: { id: string; cve: string }[] }[] }[] }
    return body.items.flatMap((d) => d.blocks.flatMap((b) => b.findings))
  }, cve)
  const found = rows.find((f) => (which === 'pack') === (f.cve === PACK_CVE))
  if (!found) throw new Error(`no ${which} finding on the box`)
  return found.id
}
/** Put the finding back to open when a test left it closed. */
async function reopen(page: Page, id: string) {
  await page.goto(`/findings/${id}`)
  const b = page.getByRole('button', { name: 'Reopen finding' })
  if (await b.isVisible()) { await b.click(); await expect(page.getByRole('button', { name: 'Close…' })).toBeVisible() }
}

test.describe('findings: list (S-MIT-1)', () => {
  test('headline, status filter, Closed, an older CVE link, search, open a row, Back, reload', async ({ page }, info) => {
    const errors = collectErrors(page)
    await start(page, 'operator')
    const open = await openCount(page)
    const all = page.getByRole('radio', { name: /^All \d+$/ })
    await all.click()
    await expect(all).toBeChecked()
    await expect(fixCards(page).first()).toBeVisible()
    const headline = (await page.locator('header:has(h1)').first().innerText()).match(/(\d+) fixes? clear everything open on (\d+) devices?/)
    expect(headline, 'the headline says how many fixes clear the open findings').not.toBeNull()
    await shot(page, 'findings-box', `${info.project.name}-list`)
    const exploited = page.getByRole('radio', { name: /^Exploited \d+$/ })
    const n = Number((await exploited.innerText()).match(/\d+$/)![0])
    await exploited.click()
    await expect(exploited).toBeChecked()
    await expect(page).toHaveURL(/status=exploited/)
    expect(n).toBeLessThanOrEqual(open)
    await all.click()
    await expect(all).toBeChecked()
    expect(await openCount(page)).toBe(open) // the chip does not change with the filter
    await page.getByRole('tab', { name: 'Closed' }).click()
    await expect(page.getByRole('tabpanel', { name: 'Closed' })).toBeVisible()
    await page.goto(`/findings?cve=${PACK_CVE.toLowerCase()}`) // an older link, lower case in the address bar: the Open list searched for it
    await expect(search(page)).toHaveValue(PACK_CVE)
    await expect(fixCards(page).first()).toBeVisible()
    await search(page).fill('CVE-1999-0001')
    await expect(page.getByText('No findings match')).toBeVisible()
    await page.goto(`/findings?tab=open&q=${PACK_CVE}`) // the full list can be long on the box: open the one that matters through the search
    await fixCards(page).first().click()
    await page.getByRole('button', { name: new RegExp(`^\\S+ ${PACK_CVE}`) }).click()
    await page.getByRole('dialog', { name: PACK_CVE }).getByRole('link', { name: 'Open the full page' }).first().click()
    await expect(page).toHaveURL(/\/findings\/[^/]+$/)
    await expect(h1(page)).toContainText(PACK_CVE)
    await page.goBack() // back to the list with the finding still open beside it
    await expect(page).toHaveURL(/q=CVE-2022-27593/i)
    await expect(page.getByRole('dialog', { name: PACK_CVE })).toBeVisible()
    await page.reload()
    await expect(page.getByRole('dialog', { name: PACK_CVE })).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(search(page)).toHaveValue(PACK_CVE)
    expect(errors, errors.join('\n')).toEqual([])
  })

  test('a viewer reads the list', async ({ page }) => {
    await start(page, 'viewer')
    const deviceFix = fixCards(page).first()
    await expect(deviceFix).toBeVisible()
    await deviceFix.click()
    const closers = page.getByRole('button', { name: /^Close .+ on .+/ })
    await expect(closers.first()).toBeVisible()
    for (const b of await closers.all()) await expect(b).toBeDisabled()
  })

  test('phone: no sideways scroll on the list and on a finding', async ({ page, isMobile }) => {
    test.skip(!isMobile, 'phone only')
    await start(page, 'operator')
    await expect(fixCards(page).first()).toBeVisible()
    await noHScroll(page, 'list')
    const id = await findingId(page, 'pack')
    await page.goto(`/findings/${id}`)
    await expect(h1(page)).toContainText(PACK_CVE)
    await noHScroll(page, 'finding with a pack')
    await page.goto(`/findings/${await findingId(page, 'nopack')}`)
    await expect(h1(page)).toBeVisible()
    await noHScroll(page, 'finding without a pack')
  })
})

test.describe('findings: What to do with a confirmed pack (S-MIT-1)', () => {
  test('the pack names who confirmed it, shows the device IP, switches vendor, logs "Applied" and keeps it after a reload', async ({ page }, info) => {
    const errors = collectErrors(page)
    await start(page, 'operator')
    const id = await findingId(page, 'pack')
    await page.goto(`/findings/${id}?tab=fix`) // the steps are in the Fix tab
    await expect(page.getByText('Vedette-reviewed', { exact: true }).first()).toBeVisible()
    await expect(page.getByText(/Photo Station 6\.1\.2/).first()).toBeVisible()
    await expect(page.locator('body')).not.toContainText('{IP}')
    await expect(page.locator('body')).not.toContainText('{HOST}')
    await expect(page.locator('body')).not.toContainText('<IP-NAS>')
    await page.getByRole('tab', { name: 'Compromise' }).click()
    await expect(page.getByText('Have I been hit?')).toBeVisible()
    await expect(page.getByText(/deadbolt/i).first()).toBeVisible()
    await page.getByRole('tab', { name: 'Fix' }).click()
    await shot(page, 'findings-box', `${info.project.name}-pack`)
    const heading = await h1(page).innerText()
    // form matrix: the firewall vendor changes the commands shown
    const vendors = [
      { name: /FortiGate/, code: `show firewall vip | grep -f ${NAS_IP}`, other: ['dst-address='] },
      { name: /MikroTik/, code: new RegExp(`(to-addresses|dst-address)=${NAS_IP.replaceAll('.', '[.]')}`), other: ['show firewall vip'] },
      { name: /Other device/, code: '', other: ['show firewall vip', 'dst-address='] },
    ]
    for (const v of vendors) {
      await page.getByRole('button', { name: v.name }).click()
      await expect(page.getByRole('button', { name: v.name })).toHaveAttribute('aria-pressed', 'true')
      if (v.code) await expect(page.getByText(v.code).first()).toBeVisible()
      for (const o of v.other) await expect(page.getByText(o, { exact: false }).first()).toBeHidden()
      await expect(page.locator('body')).not.toContainText('{IP}')
    }
    // "Applied" only writes a log entry
    await page.getByRole('button', { name: /MikroTik/ }).click()
    const applied = page.getByRole('button', { name: 'Applied', exact: true })
    const before = await applied.count()
    if (before > 0) {
      await applied.last().click()
      await toast(page, /Logged\. Rescan to confirm/)
    }
    await expect(page.getByText(/Recorded as applied by \S+@\S+/).first()).toBeVisible()
    await page.reload()
    await page.getByRole('button', { name: /MikroTik/ }).click() // the page opens on the declared vendor
    await expect(page.getByText(/Recorded as applied by \S+@\S+/).first()).toBeVisible()
    await expect(h1(page)).toHaveText(heading) // the status did not change
    await expect(page.getByText(/^Applied: /).first()).toBeVisible() // and the history has it
    expect(errors, errors.join('\n')).toEqual([])
  })

  test('phone: every firewall vendor button is on screen without scrolling, and long commands wrap', async ({ page, isMobile }) => {
    test.skip(!isMobile, 'phone only')
    await start(page, 'operator')
    await page.goto(`/findings/${await findingId(page, 'pack')}?tab=fix`)
    await expect(page.getByText('Vedette-reviewed', { exact: true }).first()).toBeVisible()
    const group = page.getByRole('group', { name: 'Firewall vendor' })
    await group.scrollIntoViewIfNeeded() // the page may scroll down to the group, never sideways inside it
    const width = page.viewportSize()!.width
    const buttons = await group.getByRole('button').all()
    expect(buttons.length).toBeGreaterThanOrEqual(3)
    for (const b of buttons) { // no click first: a click would scroll the button into view and hide the defect
      const box = (await b.boundingBox())!
      expect(box.x, `${await b.innerText()} starts left of the screen`).toBeGreaterThanOrEqual(0)
      expect(box.x + box.width, `${await b.innerText()} runs past the right edge`).toBeLessThanOrEqual(width)
    }
    await page.getByRole('button', { name: /MikroTik/ }).click()
    for (const pre of await page.locator('section[aria-labelledby="rec-firewall"] pre').all()) {
      const o = await pre.evaluate((e) => e.scrollWidth - e.clientWidth)
      expect(o, `a command box scrolls sideways by ${o}px`).toBeLessThanOrEqual(1)
    }
  })

  test('a viewer reads the pack; every "Applied" button is locked and says who may use it', async ({ page }) => {
    await start(page, 'viewer')
    await page.goto(`/findings/${await findingId(page, 'pack')}?tab=fix`)
    await expect(page.getByText('Vedette-reviewed', { exact: true }).first()).toBeVisible()
    const mark = page.getByRole('button', { name: /^(Close…|Reopen finding)$/ })
    await expect(mark).toBeDisabled()
    await expect(mark).toHaveAttribute('title', /Operator/)
    for (const b of await page.getByRole('button', { name: 'Applied', exact: true }).all()) { await expect(b).toBeDisabled(); await expect(b).toHaveAttribute('title', /Operator/) }
  })

  test('links: the device, the CVE page, "Rescan this device"', async ({ page }) => {
    await start(page, 'operator')
    await page.goto(`/findings/${await findingId(page, 'pack')}`)
    await expect(page.getByRole('button', { name: 'Check this device now' })).toBeVisible() // the rescan is a button now (what it does is the Scans work)
    await expect(page.getByRole('complementary', { name: 'Device and history' }).getByRole('link').first()).toHaveAttribute('href', /^\/devices\/[^/?]+$/)
    await page.getByRole('link', { name: new RegExp(`Everything about ${PACK_CVE}`) }).click()
    await expect(page).toHaveURL(new RegExp(`/cve/${PACK_CVE}`))
    await expect(h1(page)).toContainText(PACK_CVE)
  })
})

test.describe('findings: no pack yet, and the AI (S-MIT-1, S-AI-2)', () => {
  test('says there is no confirmed recommendation, shows the CISA source, and the AI buttons say whether they can be used', async ({ page }, info) => {
    const errors = collectErrors(page)
    await start(page, 'operator')
    await page.goto(`/findings/${await findingId(page, 'nopack')}?tab=fix`)
    await expect(page.getByText('No Vedette-reviewed recommendation yet')).toBeVisible()
    await expect(page.getByText(/What CISA asks/)).toBeVisible()
    await expect(page.locator('blockquote').first()).not.toBeEmpty()
    await expect(page.locator('main a[target="_blank"]').first()).toBeVisible()
    // mitigation INV-8: the general checks, labelled as not a recommendation for the CVE; no generated firewall config
    await page.getByRole('tab', { name: 'Compromise' }).click() // the general checks are under Have I been hit?
    await expect(page.getByRole('region', { name: 'General hardening' })).toHaveCount(0)
    await expect(page.getByTestId('general-checks')).toBeVisible()
    await shot(page, 'findings-box', `${info.project.name}-nopack`)
    await page.getByRole('tab', { name: 'Ask AI' }).click()
    const ask = page.getByRole('button', { name: 'Ask AI', exact: true })
    if (REAL) { // no AI is wired to the box yet (mitigation's AI port answers "unavailable")
      await expect(ask).toBeDisabled()
      await expect(page.getByText('AI is off, or no AI model is set for this task.').first()).toBeVisible()
      await expect(page.getByRole('link', { name: 'Open AI settings' }).first()).toHaveAttribute('href', '/settings/ai#ai-profiles')
    } else {
      await ask.click()
      await expect(page.getByText(/AI-generated/).locator('visible=true').first()).toBeVisible() // the no-pack note's "AI-generated" mention is behind its ⓘ; the label on the answer must show
      await page.reload()
      await expect(page.getByRole('button', { name: 'Ask AI again' })).toHaveCount(1)
    }
    expect(errors, errors.join('\n')).toEqual([])
  })

  test('a viewer cannot ask the AI', async ({ page }) => {
    await start(page, 'viewer')
    await page.goto(`/findings/${await findingId(page, 'nopack')}?tab=ai`)
    await expect(page.getByRole('button', { name: 'Ask AI', exact: true })).toBeDisabled()
  })
})

test.describe('findings: status dialog (S-MIT-1)', () => {
  // The form matrix: the chosen status decides whether a note is needed; each is saved, shown, kept after a reload, and reopened.
  const ACTIONS = [
    { radio: /^Patched/, headline: /: CVE-\d{4}-\d+ is patched$/, note: false },
    { radio: /^Mitigated/, headline: /: CVE-\d{4}-\d+ is mitigated/, note: false },
    { radio: /^False positive/, headline: /marked as false positive/, note: true },
    { radio: /^Not relevant/, headline: /marked as not relevant/, note: true },
  ]
  for (const a of ACTIONS) {
    test(`mark as handled: ${a.radio.source}`, async ({ page }) => {
      const errors = collectErrors(page)
      await start(page, 'operator')
      const id = await findingId(page, 'nopack')
      await reopen(page, id)
      await page.goto(`/findings/${id}`)
      const open = page.getByRole('button', { name: 'Close…' })
      await open.click()
      const dlg = page.getByRole('dialog')
      await expect(dlg.getByRole('textbox', { name: 'Note (optional)' })).toBeVisible() // no reason is chosen for the person
      await dlg.getByRole('radio', { name: a.radio }).click()
      const field = dlg.getByRole('textbox', { name: a.note ? 'Reason (required)' : 'Note (optional)' })
      await expect(field).toBeVisible()
      if (a.note) {
        await dlg.getByRole('button', { name: 'Close finding' }).click()
        await expect(dlg.getByText(/at least 3 characters/)).toBeVisible()
        await field.fill('ab')
        await dlg.getByRole('button', { name: 'Close finding' }).click()
        await expect(dlg.getByText(/at least 3 characters/)).toBeVisible()
      }
      const note = `checked by hand, ${a.radio.source}`
      await field.fill(note)
      await dlg.getByRole('button', { name: 'Close finding' }).click()
      await toast(page, /Closed 1 finding/)
      await expect(dlg).toHaveCount(0)
      await expect(h1(page)).toHaveText(a.headline)
      await expect(page.getByText(note).first()).toBeVisible()
      await page.reload()
      await expect(h1(page)).toHaveText(a.headline)
      await expect(page.getByText(note).first()).toBeVisible()
      await expect(page.getByRole('button', { name: 'Close…' })).toHaveCount(0)
      await page.getByRole('button', { name: 'Reopen finding' }).click()
      await toast(page, /Finding reopened/)
      await expect(h1(page)).toHaveText(/ on .* (is exploited|has a public exploit|is critical on an edge device|has no known exploit|is under attack)| may affect /)
      await expect(page.getByText('Reopened').first()).toBeVisible()
      expect(errors, errors.join('\n')).toEqual([])
    })
  }

  test('Esc and Cancel close it without a change; a long note stops at 500 characters; the opener gets focus back', async ({ page }) => {
    await start(page, 'operator')
    const id = await findingId(page, 'nopack')
    await reopen(page, id)
    await page.goto(`/findings/${id}`)
    await expect(h1(page)).toContainText(NOPACK_CVE ?? /CVE-/)
    await page.waitForLoadState('networkidle') // the page has settled: a late re-render cannot take the focus from the button
    const heading = await h1(page).innerText()
    const btn = page.getByRole('button', { name: 'Close…' })
    await btn.focus()
    await expect(btn).toBeFocused()
    await page.keyboard.press('Enter')
    const dlg = page.getByRole('dialog')
    await expect(dlg).toBeVisible()
    for (let i = 0; i < 12; i++) await page.keyboard.press('Tab')
    expect(await page.evaluate(() => !!document.activeElement?.closest('[role="dialog"]')), 'focus left the dialog').toBe(true)
    await page.keyboard.press('Escape')
    await expect(dlg).toHaveCount(0)
    await expect(btn).toBeFocused()
    await btn.click()
    await dlg.getByRole('textbox').fill('x'.repeat(600))
    expect((await dlg.getByRole('textbox').inputValue()).length).toBe(500)
    await dlg.getByRole('button', { name: 'Cancel' }).click()
    await page.getByRole('alertdialog').getByRole('button', { name: 'Discard' }).click()
    await expect(dlg).toHaveCount(0)
    await expect(h1(page)).toHaveText(heading)
  })

  test('a viewer cannot change the status', async ({ page }) => {
    await start(page, 'viewer')
    await page.goto(`/findings/${await findingId(page, 'nopack')}`)
    const mark = page.getByRole('button', { name: /^(Close…|Reopen finding)$/ })
    await expect(mark).toBeDisabled()
    await expect(mark).toHaveAttribute('title', /Operator/)
  })
})

test.describe('findings: device panel, missing finding, signed out', () => {
  test('the device page lists the findings of that device and links to them', async ({ page }) => {
    await start(page, 'operator')
    await page.goto(`/findings/${await findingId(page, 'pack')}`)
    await page.getByRole('complementary', { name: 'Device and history' }).getByRole('link').first().click()
    await expect(page).toHaveURL(/\/devices\/[^/]+$/)
    await page.getByRole('tab', { name: /^Findings/ }).click()
    await expect(page.getByRole('tab', { name: /^Findings/ })).toHaveAttribute('aria-selected', 'true') // the device page opens on its findings
    const panel = page.getByRole('region', { name: 'Findings on this device' })
    await expect(panel).toBeVisible()
    await panel.getByRole('button', { name: / \d+( CVEs?)?$/ }).first().click()
    await page.getByRole('button', { name: new RegExp(`^\\S+ ${PACK_CVE}`) }).click()
    await page.getByRole('dialog', { name: PACK_CVE }).getByRole('link', { name: 'Open the full page' }).first().click()
    await expect(page).toHaveURL(/\/findings\/[^/]+$/)
    await expect(h1(page)).toContainText(PACK_CVE)
  })

  test('a finding that does not exist says so and offers the way back', async ({ page }) => {
    await start(page, 'operator', '/findings/does-not-exist')
    await expect(page.getByText(/No such finding/).first()).toBeVisible()
    await expect(page.getByRole('navigation', { name: 'Breadcrumb' }).getByRole('link', { name: 'Findings' })).toBeVisible() // the parent in the breadcrumb
    await page.goto(`/findings/${'f'.repeat(80)}`) // longer than any id
    await expect(page.getByText(/No such finding|not valid|invalid/i).first()).toBeVisible()
  })

  test('signed out, the list asks for the sign-in', async ({ page }) => {
    test.skip(!REAL, 'the mock has no real sign-in')
    await page.goto('/login')
    await page.context().clearCookies()
    await page.goto('/findings')
    await expect(page).toHaveURL(/\/login/)
  })

  test('Mitigation turned off: the "What to do" part says so; the finding, its status and the list stay', async ({ page }) => {
    test.skip(!REAL, 'turning a module off is checked on the box; the mock test does it in findings.test.tsx')
    await start(page, 'admin')
    const id = await findingId(page, 'pack')
    // the CSRF header is the value of the CSRF cookie
    const csrf = (await page.context().cookies()).find((c) => c.name === '__Host-vedette_csrf')?.value ?? ''
    const toggle = (on: boolean) => page.request.patch('/api/v1/modules/mitigation', { data: { enabled: on }, headers: { 'X-CSRF-Token': csrf } })
    try {
      expect((await toggle(false)).status()).toBe(200)
      await page.goto(`/findings/${id}?tab=fix`)
      await expect(h1(page)).toContainText(PACK_CVE)
      await expect(page.getByText(/is off/i).first()).toBeVisible()
      await expect(page.getByText('Vedette-reviewed', { exact: true })).toHaveCount(0)
      await expect(page.getByRole('button', { name: 'Close…' }).or(page.getByRole('button', { name: 'Reopen finding' }))).toBeVisible()
      await page.goto('/findings')
      await expect(page.locator('header:has(h1)').first()).toContainText(/^\d+ open findings?$/)
    } finally {
      expect((await toggle(true)).status()).toBe(200)
    }
    await page.goto(`/findings/${id}?tab=fix`)
    await expect(page.getByText('Vedette-reviewed', { exact: true }).first()).toBeVisible()
  })
})

test.describe('findings: screenshots and accessibility', () => {
  test('list, finding with a pack, finding without a pack, dialog: no serious axe violations, English only', async ({ page }, info) => {
    test.setTimeout(120_000)
    const errors = collectErrors(page)
    await start(page, 'operator')
    const pack = await findingId(page, 'pack')
    const nopack = await findingId(page, 'nopack')
    const tag = info.project.name
    for (const [path, name] of [['/findings', 'list'], [`/findings/${pack}`, 'pack'], [`/findings/${nopack}`, 'nopack']] as const) {
      await page.goto(path)
      await expect(h1(page)).toBeVisible()
      await expect(page.getByRole('status').filter({ hasText: /^Loading$/ })).toHaveCount(0)
      await shot(page, 'findings-box', `${name}-${tag}`)
      await noHScroll(page, path)
      await expectAccessible(page, `${path} ${tag}`)
      expect(await page.evaluate(() => document.body.innerText.match(/[àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđ]/i)?.[0] ?? null), `${path}: Vietnamese text in the UI`).toBeNull()
    }
    await page.goto(`/findings/${nopack}`)
    await reopen(page, nopack)
    await page.getByRole('button', { name: 'Close…' }).click()
    await shot(page, 'findings-box', `dialog-${tag}`)
    await expectAccessible(page, `dialog ${tag}`)
    expect(errors, errors.join('\n')).toEqual([])
  })
})
