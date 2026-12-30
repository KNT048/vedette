// The cookbook's shots, one entry per image in docs/cookbook/images/. `name` is the file name (it starts with the recipe
// number); `fresh` starts a new visitor (the setup wizard); `run` opens the screen, marks the callouts and saves the image.
// The callout numbers here are the numbers the recipe's text explains: change both together.

const main = (page) => page.locator('main')
const dialog = (page) => page.getByRole('dialog')
/** A form field: its label, control and hint. */
const field = (control) => control.locator('xpath=ancestor::div[.//label][1]')
/** The Email channel set to Microsoft 365 (sign in as the user), signed in with the sample's device code, with its addresses. */
async function m365Form(page) {
  await page.goto('/settings/channels')
  await page.getByRole('button', { name: 'Edit Email' }).click()
  const d = dialog(page)
  await d.getByRole('combobox', { name: 'Provider' }).selectOption('microsoft365-user')
  await d.getByRole('textbox', { name: 'Tenant ID' }).fill('00000000-0000-0000-0000-000000000000')
  await d.getByRole('textbox', { name: 'Client ID' }).fill('11111111-1111-1111-1111-111111111111')
  await d.getByRole('button', { name: 'Sign in with Microsoft' }).click()
  await d.getByRole('button', { name: /^I have signed in/ }).click()
  await expectValue(d.getByRole('textbox', { name: 'Mailbox' }), /@/)
  await d.getByRole('textbox', { name: 'Send from' }).fill('alerts@acme.example')
  await d.getByRole('textbox', { name: 'Send to' }).fill('it@acme.example')
  return d
}
/** Waits until a text box holds a value that matches `re` (the sample answers after a short delay). */
async function expectValue(box, re, ms = 10_000) {
  const end = Date.now() + ms
  while (Date.now() < end) { if (re.test(await box.inputValue())) return; await new Promise((r) => setTimeout(r, 200)) }
  throw new Error(`no value matching ${re} within ${ms / 1000} s`)
}
const TERMS = 'I have read, understood and agree to the terms of use'
/** The setup wizard up to its Account step, filled with example values. */
async function setupAccount(page) {
  await page.goto('/setup')
  await page.getByRole('checkbox', { name: TERMS }).click()
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.getByLabel('Setup code', { exact: true }).fill('setup-code-demo')
  await page.getByLabel('Organization name', { exact: true }).fill('Example Company')
  await page.getByLabel('Admin name', { exact: true }).fill('Alex Admin')
  await page.getByLabel('Sign-in email', { exact: true }).fill('admin@example.com')
  await page.getByLabel('Password', { exact: true }).fill('a-long-password-123')
  await page.getByLabel('Repeat password', { exact: true }).fill('a-long-password-123')
}
/** The Devices page, with the one-off "Vedette changed an SNMP setting" notice of the sample data dismissed. */
async function gotoDevices(page, url) {
  await page.goto(url)
  const dismiss = page.getByRole('note').getByRole('button', { name: 'Dismiss' })
  if (await dismiss.count()) await dismiss.click()
}
/** Agents is a module the sample data starts with off: turned on the way the Add a device dialog offers it. */
async function ensureAgentIntake(page) {
  await gotoDevices(page, '/devices')
  await page.getByRole('button', { name: 'Add a device' }).click()
  const d = dialog(page)
  await d.getByRole('radio', { name: /osquery/ }).click()
  const on = d.getByRole('button', { name: 'Turn on Agents' })
  if (await on.count()) { await on.click(); await d.getByText('Linux', { exact: true }).waitFor() }
  await page.keyboard.press('Escape')
}
/** The box around a heading's panel: the nearest ancestor that also holds the panel's own button (not the heading's info button). */
const panelOf = (page, heading, button) => page.getByRole('heading', { name: heading }).locator(`xpath=ancestor::*[.//button[normalize-space()="${button}"]][1]`)
const SHARE = /^Share what my AI researches/

export const SHOTS = [
  // 01 Install and setup
  {
    name: '01-setup-terms', fresh: true,
    async run({ page, mark, shoot }) {
      await page.goto('/setup')
      await page.getByRole('checkbox', { name: TERMS }).click()
      await mark(page.getByRole('list', { name: 'Setup steps' }), 1)
      await mark(page.getByRole('checkbox', { name: TERMS }).locator('..'), 2)
      await mark(page.getByRole('button', { name: 'Continue' }), 3)
      await shoot({ area: 'full' })
    },
  },
  {
    name: '01-setup-account', fresh: true,
    async run({ page, mark, shoot }) {
      await setupAccount(page)
      await mark(panelOf(page, 'Just want a look?', 'Use sample data'), 1)
      await mark(panelOf(page, 'Moving to a new box?', 'Restore from a backup'), 2)
      await mark(page.getByLabel('Setup code', { exact: true }), 3)
      await mark(page.getByLabel('Time zone', { exact: true }), 4)
      await mark(page.getByLabel('Password', { exact: true }), 5)
      await shoot({ area: 'full' })
    },
  },
  {
    name: '01-setup-network', fresh: true,
    async run({ page, mark, shoot }) {
      await setupAccount(page)
      await page.getByRole('button', { name: 'Continue' }).click()
      await mark(page.getByLabel('Range 1'), 1)
      await mark(page.getByRole('button', { name: 'Add range' }), 2)
      await mark(page.getByRole('checkbox', { name: 'Scan these networks and the devices I add later' }).locator('xpath=ancestor::*[contains(., "A first pass over")][1]'), 3)
      await shoot({ area: 'full' })
    },
  },
  {
    name: '01-setup-modules', fresh: true,
    async run({ page, mark, shoot }) {
      await setupAccount(page)
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.getByRole('button', { name: 'Continue' }).click()
      await mark(page.getByRole('radiogroup', { name: 'Choose a module bundle' }), 1)
      await mark(page.getByRole('checkbox', { name: SHARE }).locator('xpath=ancestor::*[contains(., "Example of what is sent")][1]'), 2)
      await mark(page.getByRole('button', { name: 'Finish setup' }), 3)
      await shoot({ area: 'full' })
    },
  },
  {
    name: '01-setup-extras', fresh: true,
    async run({ page, mark, shoot }) {
      await setupAccount(page)
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.getByRole('button', { name: 'Continue' }).click()
      await page.getByRole('button', { name: 'Finish setup' }).click()
      await page.getByRole('heading', { name: 'Connect what you already have' }).waitFor()
      await mark(page.getByRole('button', { name: 'Add VulnCheck key' }).locator('xpath=ancestor::li[1]'), 1)
      await mark(page.getByRole('button', { name: 'Add alert channel' }).locator('xpath=ancestor::li[1]'), 2)
      await mark(page.getByRole('button', { name: /^(Skip for now|Go to Home)$/ }), 3)
      await shoot({ area: 'full' })
    },
  },
  {
    name: '01-home',
    async run({ page, mark, shoot }) {
      await page.goto('/')
      await mark(page.getByRole('link', { name: /^Open the (fix|issue)$/ }).locator('xpath=ancestor::*[.//h1][1]'), 1)
      await mark(page.getByRole('region', { name: 'Your posture' }), 2)
      await mark(page.getByRole('region', { name: 'After that' }), 3)
      await mark(page.getByRole('region', { name: 'Needs review' }), 4)
      await mark(page.getByRole('region', { name: 'On your devices' }), 5)
      await shoot({ area: main(page), margin: 0, maxHeight: 1560 })
    },
  },

  // 02 Add devices
  {
    name: '02-devices-list',
    async run({ page, mark, shoot }) {
      await gotoDevices(page, '/devices')
      await mark(page.getByRole('tab', { name: /Not added/ }), 1)
      await mark(page.getByRole('link', { name: 'Sensor and agents' }), 2)
      await mark(page.getByRole('button', { name: 'Add a device' }), 3)
      await mark(page.getByRole('button', { name: 'Scan network now' }), 4)
      await mark(page.getByRole('columnheader', { name: 'Sources' }), 5)
      await shoot()
    },
  },
  {
    name: '02-to-review',
    async run({ page, mark, shoot }) {
      await gotoDevices(page, '/devices?tab=review')
      await mark(page.getByRole('button', { name: /^Add all/ }), 1)
      const row = main(page).getByRole('button', { name: 'Ignore' }).first().locator('xpath=ancestor::*[.//button[normalize-space()="Add device"]][1]')
      await mark(row, 2)
      await mark(page.getByText('Notify me about new devices', { exact: true }), 3)
      await shoot({ area: main(page), margin: 0 })
    },
  },
  {
    name: '02-add-manual', height: 900,
    async run({ page, mark, shoot }) {
      await gotoDevices(page, '/devices')
      await page.getByRole('button', { name: 'Add a device' }).click()
      const d = dialog(page)
      await d.getByLabel('IP address').fill('192.0.2.10')
      await d.getByLabel('Version (optional)').fill('7.4.5')
      await mark(d.getByRole('radiogroup').first(), 1)
      await mark(d.getByRole('combobox').first(), 2)
      await mark(d.getByLabel('Version (optional)'), 3)
      await mark(d.getByRole('button', { name: 'Add', exact: true }), 4)
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '02-add-snmp', height: 1450,
    async run({ page, mark, shoot }) {
      await gotoDevices(page, '/devices')
      await page.getByRole('button', { name: 'Add a device' }).click()
      const d = dialog(page)
      await d.getByRole('radio', { name: /SNMP/ }).click()
      await mark(d.getByText('Copy from another device', { exact: true }).locator('..'), 1)
      await mark(d.getByText('SNMP version').locator('xpath=ancestor::*[contains(., "clear text")][1]'), 2)
      await mark(d.getByText(/^Saving turns SNMP on/), 3)
      await mark(d.getByRole('button', { name: 'Add device and turn SNMP on' }), 4)
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '02-add-osquery', height: 1100,
    async run({ page, mark, shoot }) {
      await gotoDevices(page, '/devices')
      await page.getByRole('button', { name: 'Add a device' }).click()
      const d = dialog(page)
      await d.getByRole('radio', { name: /osquery/ }).click()
      const on = d.getByRole('button', { name: 'Turn on Agents' })
      if (await on.count()) await on.click()
      await d.getByText('Linux', { exact: true }).click()
      await d.getByRole('button', { name: 'Create install command' }).click()
      await mark(d.getByText('Operating system', { exact: true }).locator('..'), 1)
      await mark(d.getByText('Token', { exact: true }).locator('xpath=ancestor::*[contains(., "vdt_")][1]'), 2)
      await mark(d.getByText(/^Install commands use/).locator('..'), 3)
      await mark(d.getByText('Linux shell', { exact: true }).locator('xpath=ancestor::*[contains(., "sha256sum")][1]'), 4)
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '02-agents',
    async run({ page, mark, shoot }) {
      await ensureAgentIntake(page)
      await page.goto('/devices/setup?tab=agents')
      await mark(page.getByRole('tab', { name: /^Agents/ }), 1)
      await mark(page.getByText('Waiting for a machine', { exact: true }).locator('xpath=following::table[1]'), 2)
      await mark(page.getByRole('button', { name: 'Remove unused tokens' }), 3)
      await mark(page.getByText('Machines with an agent', { exact: true }).locator('xpath=following::table[1]'), 4)
      await shoot({ area: main(page), margin: 0 })
    },
  },

  // 03 Read and fix a finding
  {
    name: '03-home-fix-first', height: 800,
    async run({ page, mark, shoot }) {
      await page.goto('/')
      await mark(page.getByRole('heading', { level: 1 }).locator('xpath=ancestor::*[.//a[normalize-space()="Open the fix" or normalize-space()="Open the issue"]][1]'), 1)
      await mark(page.getByRole('link', { name: /^Open the (fix|issue)$/ }), 2)
      await mark(page.getByRole('region', { name: 'Your posture' }).getByRole('list').first(), 3)
      await mark(page.getByRole('region', { name: 'After that' }), 4)
      await shoot()
    },
  },
  {
    name: '03-findings-list', height: 1000,
    async run({ page, mark, shoot }) {
      await page.goto('/findings')
      await page.getByRole('button', { name: /Update FortiOS to 7.2.7/ }).click()
      await mark(page.getByRole('group', { name: 'Group the open findings' }), 1)
      await mark(page.getByRole('tablist', { name: 'Findings lists' }), 2)
      await mark(page.getByRole('radiogroup', { name: 'Filter by urgency' }), 3)
      await mark(main(page).getByRole('button', { name: /Update FortiOS to 7.2.7/ }), 4)
      await mark(main(page).getByRole('button', { name: 'Close on' }), 5)
      await shoot()
    },
  },
  {
    name: '03-finding-top', height: 2000,
    async run({ page, mark, shoot }) {
      await page.goto('/findings/fv-fw01-fos-1')
      await mark(page.getByRole('heading', { level: 1 }), 1, { tight: true })
      await mark(page.getByRole('button', { name: 'Close…' }), 2)
      await mark(page.getByRole('tablist', { name: 'Finding sections' }), 3)
      await shoot({ area: main(page), margin: 0, maxHeight: 1950 })
    },
  },
  {
    name: '03-finding-what-to-do', height: 1300,
    async run({ page, mark, shoot }) {
      await page.goto('/findings/fv-fw01-fos-1')
      await page.getByRole('tab', { name: 'Fix' }).click()
      const sec = page.getByRole('heading', { name: 'What to do' }).locator('xpath=ancestor::section[1]')
      await mark(sec.getByText('1. Install the patch'), 1, { tight: true })
      await mark(sec.getByText(/^2\. Temporary workaround/), 2, { tight: true })
      await mark(sec.getByText(/^3\. Firewall configuration/), 3, { tight: true })
      await mark(sec.getByText(/^4\. Check that it is fixed/), 4, { tight: true })
      await shoot({ area: sec })
    },
  },
  {
    name: '03-mark-handled', height: 900,
    async run({ page, mark, shoot }) {
      await page.goto('/findings/fv-fw01-fos-1')
      await page.getByRole('button', { name: 'Close…' }).click()
      const d = dialog(page)
      await mark(d.getByRole('radiogroup'), 1)
      await mark(d.getByLabel(/^Note/), 2)
      await mark(d.getByRole('button', { name: 'Close finding' }), 3)
      await shoot({ area: d, fixed: true })
    },
  },

  // 04 Alerts
  {
    name: '04-channels', height: 1000,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/channels')
      await mark(page.getByRole('button', { name: 'Set up Webhook' }), 1)
      await mark(page.getByRole('button', { name: 'Edit Email' }), 2)
      await mark(page.getByRole('button', { name: 'More actions for Email' }), 3)
      await mark(main(page).getByText(/^Last send failed/), 4)
      await mark(page.getByRole('heading', { name: 'When alerts go out', level: 2 }), 5, { tight: true })
      await mark(main(page).getByRole('link', { name: 'Delivery history' }), 6)
      await shoot()
    },
  },
  {
    name: '04-email-form', height: 1500,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/channels')
      await page.getByRole('button', { name: 'Edit Email' }).click()
      const d = dialog(page)
      await mark(d.getByRole('combobox', { name: 'Provider' }), 1)
      await mark(d.getByRole('textbox', { name: 'Send to' }), 2)
      await mark(d.getByText('Minimum level for incidents and system notices', { exact: true }).locator('xpath=ancestor::*[.//*[@role="radiogroup"] or .//select][1]'), 3)
      await mark(d.getByRole('button', { name: 'Save and send test' }), 4)
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '04-m365-form-provider', height: 1800,
    async run({ page, mark, shoot }) {
      const d = await m365Form(page)
      await mark(d.getByRole('combobox', { name: 'Provider' }), 1)
      await mark(d.getByText('Sign in once as the mailbox user with a code', { exact: false }).locator('xpath=ancestor::*[.//a][1]'), 2)
      await mark(field(d.getByRole('textbox', { name: 'Mailbox' })), 3)
      await shoot({ area: field(d.getByRole('combobox', { name: 'Provider' })), fixed: true })
    },
  },
  {
    name: '04-m365-form-ids', height: 1800,
    async run({ page, mark, shoot }) {
      const d = await m365Form(page)
      await mark(field(d.getByRole('textbox', { name: 'Tenant ID' })), 1)
      await mark(field(d.getByRole('textbox', { name: 'Client ID' })), 2)
      await mark(field(d.getByRole('textbox', { name: 'Send from' })), 3)
      await mark(field(d.getByRole('textbox', { name: 'Send to' })), 4)
      await shoot({ area: field(d.getByRole('textbox', { name: 'Mailbox' })), fixed: true })
    },
  },
  {
    name: '04-telegram-form', height: 1000,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/channels')
      await page.getByRole('button', { name: 'Edit Telegram' }).click()
      const d = dialog(page)
      await mark(d.getByRole('textbox', { name: 'Bot token' }), 1)
      await mark(d.getByRole('button', { name: 'Find my chat' }), 2)
      await mark(d.getByRole('textbox', { name: 'Chat ID' }), 3)
      await mark(d.getByRole('button', { name: 'Save and send test' }), 4)
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '04-history', height: 1000,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/channels/history')
      const m = main(page)
      await mark(m.getByRole('heading', { name: 'Not sent' }), 1, { tight: true })
      await mark(m.getByRole('combobox', { name: 'Result' }), 2)
      await mark(m.getByRole('cell').getByText('Failed', { exact: true }).first(), 3)
      await mark(m.getByRole('button', { name: /^Send again/ }).first(), 4)
      await shoot({ area: m, margin: 0, maxHeight: 900 })
    },
  },

  // 05 External exposure
  {
    name: '05-exposure',
    async run({ page, mark, shoot }) {
      await page.goto('/exposure')
      await mark(page.getByRole('row', { name: /198\.51\.100\.2/ }), 1)
      await mark(page.getByRole('row', { name: /198\.51\.100\.3/ }), 2)
      await mark(main(page).getByRole('button', { name: 'Add target' }).first(), 3)
      await mark(page.getByRole('tab', { name: 'Settings' }), 4)
      await shoot()
    },
  },
  {
    name: '05-add-target',
    async run({ page, mark, shoot }) {
      await page.goto('/exposure')
      await main(page).getByRole('button', { name: 'Add target' }).first().click()
      const d = dialog(page)
      await mark(d.getByText('What to add', { exact: true }).locator('..'), 1)
      await mark(d.getByText('What to scan', { exact: true }).locator('..'), 2)
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '05-target', height: 1000,
    async run({ page, mark, shoot }) {
      await page.goto('/exposure/xt-14')
      await mark(main(page).getByRole('button', { name: 'Deep scan now' }), 1)
      await mark(main(page).getByText(/^Last scan /).locator('..'), 2)
      await mark(main(page).getByTestId('auto-line'), 3)
      await mark(page.getByRole('tab', { name: /^Issues/ }).locator('..'), 4)
      await shoot()
    },
  },
  {
    name: '05-prove-ownership', height: 1000,
    async run({ page, mark, shoot }) {
      await page.goto('/exposure/xt-13?tab=ownership')
      await mark(page.getByRole('tab', { name: /^Ownership/ }), 1)
      await mark(main(page).getByText(/^Prove the domain is yours/), 2)
      await mark(main(page).getByText('TXT record value', { exact: true }).locator('xpath=ancestor::*[contains(., "vedette-verify=")][1]'), 3)
      await mark(main(page).getByRole('button', { name: 'Check', exact: true }), 4)
      await shoot()
    },
  },
  {
    name: '05-deep-settings', height: 1500,
    async run({ page, mark, shoot }) {
      await page.goto('/exposure/xt-14')
      await main(page).getByRole('button', { name: 'Deep scan now' }).click()
      const d = dialog(page)
      await d.getByRole('button', { name: 'Speed and exclusions' }).click()
      await mark(d.getByText('Denial-of-service checks', { exact: true }).locator('xpath=ancestor::*[contains(., "Off unless you turn it on")][1]'), 1)
      await mark(d.getByRole('button', { name: 'Speed and exclusions' }), 2)
      await mark(d.getByText('Ports to skip', { exact: true }).locator('xpath=ancestor::*[.//input][1]'), 3)
      await mark(d.getByText('Email the report after each scan', { exact: true }).locator('..'), 4)
      await mark(d.getByRole('button', { name: 'Start scan' }), 5)
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '05-testing-terms', height: 1200,
    async run({ page, mark, shoot }) {
      await page.goto('/exposure/xt-14?tab=ownership')
      const terms = page.getByRole('heading', { name: 'Testing terms (deep scan)' }).locator('xpath=ancestor::section[1]')
      await mark(terms.getByText(/^Accepted by default\. Every scan/), 1)
      await mark(terms.getByRole('button', { name: 'Withdraw' }), 2)
      await shoot({ area: terms })
    },
  },

  // 06 Honeypot
  {
    name: '06-honeypot', height: 1330,
    async run({ page, mark, shoot }) {
      await page.goto('/honeypot')
      await mark(main(page).getByText(/Trap IPs listening/), 1)
      await mark(page.getByRole('tablist', { name: 'Traps sections' }), 2)
      await mark(page.getByRole('region', { name: 'Services' }), 3)
      await shoot()
    },
  },
  {
    name: '06-trap-ips', height: 900,
    async run({ page, mark, shoot }) {
      await page.goto('/honeypot')
      await mark(main(page).getByText(/^Suggested from your inventory/).locator('..'), 1)
      await mark(main(page).getByRole('button', { name: 'Add a Trap IP' }), 2)
      await shoot({ area: page.getByRole('region', { name: 'Trap IPs' }), margin: 8 })
    },
  },
  {
    name: '06-add-trap', height: 1500,
    async run({ page, mark, shoot }) {
      await page.goto('/honeypot')
      await main(page).getByRole('button', { name: 'Add a Trap IP' }).click()
      const d = dialog(page)
      await mark(d.getByLabel('Looks like'), 1)
      await mark(d.getByLabel('Name', { exact: true }), 2)
      await mark(d.getByRole('textbox', { name: 'Address' }), 3)
      await mark(d.getByLabel('Vendor (MAC prefix)'), 4)
      await mark(d.getByRole('checkbox', { name: /^SMB/ }).locator('xpath=ancestor::*[count(.//*[@role="checkbox"] | .//input[@type="checkbox"]) > 5][1]'), 5)
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '06-add-token', height: 1550,
    async run({ page, mark, shoot }) {
      await page.goto('/honeypot?tab=tokens')
      await main(page).getByRole('button', { name: 'Add a bait token' }).click()
      const d = dialog(page)
      await mark(d.getByRole('switch', { name: 'Password list (.xlsx)' }).locator('xpath=ancestor::article[1]'), 1)
      await mark(d.getByRole('switch', { name: 'Old admin account (decoy)' }).locator('xpath=ancestor::article[1]'), 2)
      await mark(d.getByRole('button', { name: 'Create custom token' }), 3)
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '06-test-trap', height: 1330,
    async run({ page, mark, shoot }) {
      await page.goto('/honeypot')
      const smb = page.getByRole('row', { name: /SMB \(file sharing\)/ })
      await smb.getByRole('button', { name: /Test trap/ }).click()
      await page.getByText(/test hit/i).first().waitFor()
      await mark(smb.getByRole('button', { name: /Test trap/ }), 1)
      await mark(page.locator('[data-sonner-toast]').first(), 2)
      await shoot({ toasts: true })
    },
  },
  {
    name: '06-hits', height: 800,
    async run({ page, mark, shoot }) {
      await page.goto('/honeypot?tab=hits')
      await mark(page.getByRole('table').getByRole('row').nth(1), 1)
      await shoot({ area: main(page), margin: 0 })
    },
  },

  // 07 Reports
  {
    name: '07-report', height: 1100,
    async run({ page, mark, shoot }) {
      await page.goto('/reports')
      await mark(main(page).getByText('Not sent automatically').locator('..'), 1)
      await mark(page.getByRole('button', { name: /Print/ }), 2)
      await mark(page.getByRole('button', { name: 'Send now' }), 3)
      await mark(main(page).getByText('Full report', { exact: true }).locator('xpath=ancestor::*[contains(., "Management page")][1]'), 4)
      await mark(main(page).getByText('Decisions needed from you', { exact: true }), 5, { tight: true })
      await shoot()
    },
  },
  {
    name: '07-report-settings', height: 1200,
    async run({ page, mark, shoot }) {
      await page.goto('/reports?tab=settings')
      await mark(main(page).getByRole('button', { name: 'Change' }).first(), 1)
      await mark(main(page).getByLabel('Add a recipient'), 2)
      await mark(main(page).getByRole('combobox').first(), 3)
      await mark(main(page).getByLabel('Period'), 4)
      await mark(main(page).getByText(/^Sections/).first().locator('..'), 5)
      await shoot({ area: main(page), margin: 0 })
    },
  },
  {
    name: '07-schedule', height: 900,
    async run({ page, mark, shoot }) {
      await page.goto('/reports?tab=settings')
      await main(page).getByRole('button', { name: 'Change' }).first().click()
      const d = dialog(page)
      await d.getByText('Run on a schedule').click()
      await mark(d.getByText('Run on a schedule'), 1, { tight: true })
      await mark(d.getByLabel('Repeat'), 2)
      await mark(d.getByText(/^Next start/).first(), 3)
      await mark(d.getByRole('button', { name: 'Save' }), 4)
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '07-history',
    async run({ page, mark, shoot }) {
      await page.goto('/reports?tab=history')
      await mark(page.getByRole('table').getByRole('row').nth(1), 1)
      await mark(main(page).getByText('Not delivered').first(), 2)
      await shoot({ area: main(page), margin: 0 })
    },
  },

  // 08 Updates, backup, restore
  {
    name: '08-updates-os', height: 1000,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/updates?tab=os')
      await mark(page.getByRole('tab', { name: /^Operating system/ }).locator('..'), 1)
      await mark(page.getByRole('button', { name: 'Check for OS updates' }), 2)
      await mark(main(page).getByText('Automatic security updates', { exact: true }).locator('xpath=ancestor::*[.//*[@role="switch"]][1]'), 3)
      await mark(main(page).getByText('Maintenance window', { exact: true }).locator('..'), 4)
      await mark(page.getByRole('button', { name: /^Install security updates/ }), 5)
      await shoot()
    },
  },
  {
    name: '08-updates-vedette', height: 1100,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/updates?tab=vedette')
      await mark(page.getByRole('button', { name: 'Check for Vedette releases' }), 1)
      await mark(page.getByRole('button', { name: 'Update Vedette software' }), 2)
      await mark(page.getByRole('button', { name: /^Back to .* Vedette software$/ }), 3)
      await mark(page.getByRole('heading', { name: 'Vedette security advisories' }), 4, { tight: true })
      await shoot({ area: main(page), margin: 0, maxHeight: 1300 })
    },
  },
  {
    name: '08-updates-settings', height: 900,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/updates?tab=settings')
      await mark(page.getByRole('tab', { name: 'Settings' }), 1, { tight: true })
      await mark(main(page).getByRole('button', { name: 'Beta' }).locator('..'), 2)
      await mark(main(page).getByRole('button', { name: 'Automatic' }).locator('..'), 3)
      await mark(main(page).getByRole('table').first(), 4)
      await shoot({ area: main(page), margin: 0 })
    },
  },
  {
    name: '08-update-dialog',
    async run({ page, mark, shoot }) {
      await page.goto('/settings/updates')
      await page.getByRole('button', { name: 'Update Vedette software' }).click()
      const d = dialog(page)
      await mark(d.getByText(/^It takes about/), 1)
      await mark(d.getByText(/^The database is backed up first/), 2)
      await mark(d.getByRole('button', { name: /^Update to/ }), 3)
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '08-data', height: 1300,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/data')
      const table = page.getByRole('table', { name: 'Backups on this box' })
      await mark(page.getByRole('button', { name: 'Download backup' }), 1)
      await mark(page.getByRole('button', { name: 'Download decryption key' }), 2)
      await mark(main(page).getByText(/^The box backs itself up/).locator('xpath=ancestor::*[.//button[normalize-space()="Run now"]][1]'), 3)
      await mark(table, 4)
      await mark(table.getByRole('button', { name: 'Restore', exact: true }).first(), 5)
      await mark(page.getByRole('button', { name: 'Restore from a file' }), 6)
      await shoot({ area: main(page), margin: 0, maxHeight: 1250 })
    },
  },
  {
    name: '08-download-backup', height: 900,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/data')
      await page.getByRole('button', { name: 'Download backup' }).click()
      const d = dialog(page)
      await mark(d.getByText(/^Protect the file with a password/).locator('..'), 1)
      await mark(d.getByLabel('Backup password'), 2)
      await mark(d.getByText('A lost password cannot be recovered'), 3, { tight: true })
      await shoot({ area: d, fixed: true })
    },
  },
  {
    name: '08-restore', height: 900,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/data')
      await page.getByRole('table', { name: 'Backups on this box' }).getByRole('button', { name: 'Restore', exact: true }).first().click()
      const d = dialog(page)
      await mark(d.getByText(/^Before it restores/), 1)
      await mark(d.getByLabel('Your current password'), 2)
      await mark(d.getByText(/^I understand that data written/).locator('..'), 3)
      await mark(d.getByRole('button', { name: 'Restore', exact: true }), 4)
      await shoot({ area: d, fixed: true })
    },
  },
  // 09 VulnCheck key
  {
    name: '09-vulncheck-form', height: 900,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/feeds')
      await page.getByRole('button', { name: 'Open VulnCheck KEV' }).click()
      await page.getByRole('dialog', { name: 'VulnCheck KEV' }).getByRole('button', { name: 'Settings', exact: true }).click()
      const d = page.getByRole('dialog', { name: 'VulnCheck KEV settings' })
      await mark(d.getByLabel('VulnCheck API key', { exact: true }), 1)
      await mark(d.getByRole('link', { name: 'How to get a free key' }), 2, { tight: true })
      await mark(d.getByRole('button', { name: 'Save', exact: true }), 3)
      await shoot({ area: d, fixed: true })
    },
  },
  // 10 System log
  {
    name: '10-system-log', height: 900,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/log')
      const now = page.getByRole('list', { name: 'Open now' })
      const first = now.getByRole('listitem').first()
      await mark(page.getByRole('tablist').last(), 1)
      await mark(first.locator('p').first(), 2)
      await mark(first.getByRole('button').first(), 3, { tight: true })
      await mark(first.getByRole('link', { name: /^Open what/ }), 4, { tight: true })
      await mark(first.getByRole('link', { name: /^Open the incident/ }), 5, { tight: true })
      await shoot({ area: main(page) })
    },
  },
  // 11 The AI on the logs
  {
    name: '11-ai-settings', height: 900,
    async run({ page, mark, shoot }) {
      await page.goto('/settings/ai')
      const group = page.locator('#ai-logs')
      await mark(group.getByRole('switch', { name: 'Let the AI read log lines' }), 1, { tight: true })
      const models = group.getByRole('list', { name: 'Models that read log lines' })
      await mark(models, 2)
      await mark(models.getByRole('button', { name: /^Test again/ }).first(), 3, { tight: true })
      await mark(group.getByText(/^About .* tokens a month\.$/), 4)
      await shoot({ area: group })
    },
  },
  {
    name: '11-ai-watch', height: 900,
    async run({ page, mark, shoot }) {
      await page.goto('/logs?view=ai')
      await mark(page.getByTestId('watch-state'), 1)
      await mark(page.getByRole('button', { name: 'Look now' }), 2, { tight: true })
      const lines = page.getByRole('button', { name: /lines? of the note/ })
      const note = page.getByRole('article', { name: /^Note of/ }).filter({ has: lines }).first()
      await mark(note, 3)
      await mark(note.getByRole('button', { name: /lines? of the note/ }), 4, { tight: true })
      await shoot({ area: main(page), maxHeight: 900 })
    },
  },
  {
    name: '11-incident-check', height: 900,
    async run({ page, mark, shoot }) {
      await page.goto('/incidents/in-acc-noticed')
      await mark(page.getByRole('link', { name: /^AI check at/ }), 1)
      await mark(page.getByRole('heading', { name: 'Is this expected?' }).locator('xpath=ancestor::*[.//button][1]'), 2)
      await mark(page.locator('#ai-check'), 3)
      await shoot({ area: main(page), maxHeight: 1400 })
    },
  },
]

/** The README's and the project page's pictures (docs/images/<name>-<scheme>.webp), each in the light and the dark scheme. `ready` waits for
 *  what the page answers last. */
const README_PAGES = [
  { name: 'home', path: '/', ready: (page) => page.getByRole('region', { name: 'After that' }).getByRole('button') },
  { name: 'devices', path: '/devices', ready: (page) => page.getByRole('table').getByRole('link') },
  { name: 'fix', path: '/findings/fv-fw01-fos-1', ready: (page) => page.getByRole('tab', { name: 'Summary' }) },
  { name: 'cve', path: '/cve/CVE-2024-27834', ready: (page) => page.getByText('Maybe', { exact: false }) },
  { name: 'exposure', path: '/exposure', ready: (page) => page.getByRole('button', { name: 'Add target' }) },
]
export const README_SHOTS = README_PAGES.flatMap(({ name, path, ready }) => ['light', 'dark'].map((scheme) => ({
  name: `readme-${name}-${scheme}`, file: `${name}-${scheme}.webp`, scheme,
  async run(page) {
    await page.goto(path)
    await page.getByRole('heading', { level: 1 }).waitFor()
    await ready(page).first().waitFor()
    await page.waitForTimeout(800) // the last answers of the sample data
  },
})))
