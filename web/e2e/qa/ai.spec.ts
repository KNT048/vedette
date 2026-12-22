import { expect, test, type Locator, type Page } from '@playwright/test'
import { collectErrors, expectAccessible, shot } from '../helpers'
import { DIACRITICS, finishClean, sampleStart } from './clean'

// QA as a real user for the ai module (S-AI-1..6): several AI profiles, job assignments, fallback, privacy rules. The UI is English only.
// Run: pnpm exec playwright test -c playwright.qa.config.ts e2e/qa/ai.spec.ts
// The machine is shared and slow: relax each test's timeout.
test.describe.configure({ timeout: 150_000 })

/** Switch the session to another account: force core_session before every page load (one late write from the old page cannot overwrite it). */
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
const noHorizontalScroll = async (page: Page) => expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1)
const device = (page: Page) => (page.viewportSize()?.width ?? 1366) < 700 ? 'mobile' : 'desktop'
const noVietnamese = async (page: Page) => expect(await page.locator('body').innerText()).not.toMatch(DIACRITICS)
const addProfile = (page: Page) => page.getByRole('button', { name: 'Add AI model' }).first().click()

/** The saved key is shown by its last 4 characters only, in the model's own edit dialog. */
async function expectStoredKey(page: Page, name: string, last4: string) {
  await page.getByRole('button', { name: `Edit ${name}` }).click()
  await expect(page.getByRole('dialog').getByText(`A key ending in ${last4} is stored.`)).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
}

// The server address sits under "Advanced": open it once per dialog before filling it.
const openAdvanced = async (dlg: Locator) => {
  if (!(await dlg.locator('#pf-base_url').isVisible())) await dlg.getByText('Advanced', { exact: true }).click()
}

/** Types a question on Ask AI and sends it. */
async function ask(page: Page, question: string) {
  const box = page.getByRole('textbox', { name: /^(Question|Follow-up question)$/ })
  await box.fill(question)
  await box.press('Enter')
}

test.describe('ai: clean install', () => {
  test('no profile yet: every page guides to add one; no sample data; no console errors', async ({ page }) => {
    const errors = collectErrors(page)
    await finishClean(page)
    await page.goto('/assistant')
    await expect(page.getByText('No AI model yet').first()).toBeVisible()
    await expect(page.getByRole('button', { name: 'About No AI model yet' }).first()).toHaveAccessibleDescription(/^Add an AI model \(provider, model and key\) to use this\./) // #824: behind the empty state's ⓘ
    await expect(page.getByRole('link', { name: 'Open Settings, AI' })).toBeVisible()
    await expect(page.getByRole('region', { name: 'Token meter' })).toHaveCount(0) // not connected and never run: no zero is shown
    await expect(page.getByText('claude-haiku')).toHaveCount(0)
    await shot(page, 'ai', `assistant-clean-${device(page)}`)
    await expectAccessible(page, 'assistant, clean')
    await noHorizontalScroll(page)
    await noVietnamese(page)
    await page.goto('/cve/CVE-2022-27593')
    await expect(page.getByText('No AI model yet').first()).toBeVisible()
    await expect(page.getByRole('button', { name: 'Ask AI', exact: true })).toBeDisabled()
    expect(errors).toEqual([])
  })

  test('add the first profile from scratch: empty, wrong key shape, rejected key, unreachable server, success; assigned to every task at once; ask a box that knows only itself', async ({ page }) => {
    const errors = collectErrors(page)
    await finishClean(page)
    await page.goto('/settings/ai')
    await expect(page.getByText('No AI model yet').first()).toBeVisible()
    await expect(page.getByText('No usable model to assign')).toBeVisible()
    await shot(page, 'ai', `settings-clean-${device(page)}`)
    await expectAccessible(page, 'settings, clean')
    await addProfile(page)
    const dlg = page.getByRole('dialog', { name: 'Add AI model' })
    await expect(dlg.getByLabel('Model ID', { exact: true })).toHaveValue('claude-haiku-5-5') // the model is never left empty
    await expect(dlg.getByRole('radio', { name: /Inside your network/ })).toBeDisabled() // Anthropic runs in the cloud only
    await dlg.getByLabel('Name', { exact: true }).fill('Claude Haiku')
    await dlg.getByRole('checkbox', { name: /I understand/ }).check()
    await dlg.getByRole('button', { name: 'Add AI model' }).click()
    await expect(dlg.getByText(/Enter the provider's API key/)).toBeVisible()
    await expect(dlg.getByLabel('Name', { exact: true })).toHaveValue('Claude Haiku') // typed data is not lost
    await dlg.getByLabel('API key', { exact: true }).fill('abc def')
    await dlg.getByRole('button', { name: 'Test connection' }).click()
    await expect(dlg.getByText(/too short or contains spaces/)).toBeVisible()
    await dlg.getByLabel('API key', { exact: true }).fill('bad-key-1234567')
    await dlg.getByRole('button', { name: 'Test connection' }).click()
    await expect(dlg.getByRole('alert')).toContainText('The provider rejected the key')
    await dlg.getByLabel('API key', { exact: true }).fill('sk-ant-demo-key-9z9z')
    await openAdvanced(dlg)
    await dlg.getByLabel('Server address', { exact: true }).fill('https://unreachable.example.com')
    await dlg.getByRole('button', { name: 'Test connection' }).click()
    await expect(dlg.getByRole('alert')).toContainText('Could not connect to unreachable.example.com')
    await dlg.getByLabel('Server address', { exact: true }).fill('https://api.anthropic.com')
    await dlg.getByRole('button', { name: 'Test connection' }).click()
    await expect(dlg.getByText('Connected')).toBeVisible()
    await openAdvanced(dlg)
    await dlg.getByLabel('Give this model its own monthly limit').check()
    await dlg.getByLabel('Own monthly limit (tokens)', { exact: true }).fill('0') // any whole number from 1 is a limit
    await dlg.getByRole('button', { name: 'Add AI model' }).click()
    await expect(dlg.getByText(/The limit must be a whole number/)).toBeVisible()
    await dlg.getByLabel('Own monthly limit (tokens)', { exact: true }).fill('20000')
    await dlg.getByLabel('API key', { exact: true }).press('Enter') // Enter submits the form
    await expect(page.getByText('AI model added').first()).toBeVisible()
    await expectStoredKey(page, 'Claude Haiku', '9z9z')
    await page.reload()
    await expectStoredKey(page, 'Claude Haiku', '9z9z')
    await expect(page.getByText('sk-ant-demo-key')).toHaveCount(0) // the key is never shown again
    // a job with no primary profile takes the new profile: usable at once
    await expect(page.getByText(/^All tasks use /)).toBeVisible()
    await page.getByRole('button', { name: 'Route tasks' }).click() // the table of tasks is one click away
    await expect(page.getByLabel('Primary model for Ask your data', { exact: true })).toHaveValue(/.+/)
    await page.goto('/assistant')
    await page.goto('/assistant/usage') // the month's token count is on the Usage page
    await expect(page.getByLabel('Tokens used this month against the monthly budget').first()).toBeVisible()
    await page.goto('/assistant')
    await ask(page, 'Which machines still expose RDP?')
    // a clean install already lists the box itself as its first device (inventory mock, 830c3ad), so the answer comes from one device; the empty-inventory answer is covered by vitest
    await expect(page.getByText(/No device in the inventory has RDP/)).toBeVisible()
    await page.getByText('How this was answered', { exact: true }).click() // the sources are behind the fold
    await expect(page.getByText(/Inventory: only the Vedette box searched/)).toBeVisible()
    await expect(page.getByText('AI-generated · review before use').first()).toBeVisible()
    await shot(page, 'ai', `assistant-clean-asked-${device(page)}`)
    // the Logs page has no log source yet: no AI panel is built (nothing to summarise)
    await page.goto('/logs')
    await expect(page.getByText('No log sources yet')).toBeVisible()
    await noVietnamese(page)
    expect(errors.filter((e) => !/status of (401|502)/.test(e))).toEqual([]) // 401/502: deliberate connection-test failures
  })

  test('provider types fill the right address and model; Custom has an API style; a server inside the network may use http and needs no key', async ({ page }) => {
    await finishClean(page)
    await page.goto('/settings/ai')
    await addProfile(page)
    const dlg = page.getByRole('dialog', { name: 'Add AI model' })
    const kind = dlg.getByLabel('Provider type', { exact: true })
    await kind.selectOption({ label: 'OpenAI' })
    await expect(dlg.getByLabel('Server address', { exact: true })).toHaveValue('https://api.openai.com/v1')
    await expect(dlg.getByLabel('Model ID', { exact: true })).toHaveValue('gpt-6-luna')
    await kind.selectOption({ label: 'Google Gemini' })
    await expect(dlg.getByLabel('Server address', { exact: true })).toHaveValue('https://generativelanguage.googleapis.com')
    await expect(dlg.getByLabel('Model ID', { exact: true })).toHaveValue('gemini-3.6-flash')
    await kind.selectOption({ label: 'OpenAI-compatible (Ollama, vLLM, LM Studio)' })
    await expect(dlg.getByLabel('Server address', { exact: true })).toHaveValue('http://host.containers.internal:11434/v1')
    await expect(dlg.getByRole('radio', { name: /Inside your network/ })).toBeChecked()
    await expect(dlg.getByRole('button', { name: 'About Where does it run?' })).toHaveAccessibleDescription(/may leave if it forwards to a cloud provider/) // #824: behind the field's ⓘ
    await expect(dlg.getByRole('checkbox', { name: /I understand/ })).toHaveCount(0) // internal: no confirmation to send data out is needed
    await dlg.getByRole('button', { name: 'Test connection' }).click() // no key needed
    await expect(dlg.getByText('Connected')).toBeVisible()
    await kind.selectOption({ label: 'Custom' })
    await expect(dlg.getByLabel('API style', { exact: true })).toBeVisible()
    await dlg.getByLabel('API style', { exact: true }).selectOption({ label: 'Anthropic Messages' })
    await dlg.getByLabel('Name', { exact: true }).fill('Gateway')
    await openAdvanced(dlg)
    await dlg.getByLabel('Server address', { exact: true }).fill('http://10.0.0.5:8080')
    await dlg.getByLabel('Model ID', { exact: true }).fill('my-model')
    await dlg.getByRole('button', { name: 'Test connection' }).click() // cloud + http: rejected on the right field
    await expect(dlg.getByText(/must start with https:\/\//)).toBeVisible()
    await expect(dlg.getByLabel('Server address', { exact: true })).toHaveAttribute('aria-invalid', 'true')
    await dlg.getByRole('radio', { name: /Inside your network/ }).click()
    await dlg.getByRole('button', { name: 'Add AI model' }).click()
    await expect(page.getByText('AI model added').first()).toBeVisible()
    await expect(page.getByRole('list', { name: 'AI models' }).getByText('Gateway')).toBeVisible()
    await page.getByRole('button', { name: 'Edit Gateway' }).click() // the key's state heads the model's drawer
    await expect(page.getByRole('dialog', { name: 'Edit Gateway' }).getByText('No key needed')).toBeVisible()
  })
})

test.describe('ai: sample data', () => {
  test('profiles: list, test, edit keeps the key, remove with confirmation naming the tasks it affects', async ({ page }) => {
    const errors = collectErrors(page)
    await sampleStart(page)
    await page.goto('/settings/ai')
    const table = page.getByRole('list', { name: 'AI models' })
    await expect(table.getByText('Claude Haiku', { exact: true })).toBeVisible()
    await expect(table.getByText('Inside your network')).toBeVisible()
    await shot(page, 'ai', `settings-${device(page)}`)
    await expectAccessible(page, 'settings')
    await noHorizontalScroll(page)
    // each model's row menu: Test connection, Edit, Remove
    const menu = async (name: string, item: string) => {
      await page.getByRole('button', { name: `More actions for ${name}` }).click()
      await page.getByRole('menuitem', { name: item }).click()
    }
    await menu('Claude Haiku', 'Test connection')
    await expect(page.getByText(/Claude Haiku replied in \d+ ms/).first()).toBeVisible()
    await page.getByRole('button', { name: 'Edit Claude Haiku' }).click()
    const dlg = page.getByRole('dialog', { name: 'Edit Claude Haiku' })
    await expect(dlg.getByText('Key ends in 7Qk2')).toBeVisible()
    await expect(dlg.getByText(/A key ending in 7Qk2 is stored/)).toBeVisible()
    await dlg.getByLabel('Model ID', { exact: true }).fill('claude-haiku-5-6')
    await dlg.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(page.getByText('AI model saved').first()).toBeVisible()
    await expect(table.getByText(/claude-haiku-5-6/)).toBeVisible()
    await page.getByRole('button', { name: 'Edit Claude Haiku' }).click()
    await expect(page.getByRole('dialog', { name: 'Edit Claude Haiku' }).getByText('Key ends in 7Qk2')).toBeVisible() // the key is kept
    await page.keyboard.press('Escape')
    await menu('Claude Sonnet', 'Remove')
    await expect(page.getByRole('alertdialog').or(page.getByRole('dialog'))).toContainText('Explain findings')
    await page.keyboard.press('Escape')
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await expect(table.getByText('Claude Sonnet', { exact: true })).toBeVisible()
    await menu('Claude Sonnet', 'Remove')
    await page.getByRole('button', { name: 'Remove AI model' }).click()
    await expect(page.getByText('Claude Sonnet removed').first()).toBeVisible()
    await expect(table.getByText('Claude Sonnet', { exact: true })).toHaveCount(0)
    await expect(page.getByLabel('Primary model for Explain findings', { exact: true })).toHaveValue(/.+/) // the fallback becomes the primary
    await noVietnamese(page)
    expect(errors).toEqual([])
  })

  test('job routing: privacy rule clears cloud profiles for internal data and greys them out; suggestion; save; persists', async ({ page }) => {
    await sampleStart(page)
    await page.goto('/settings/ai')
    const rule = page.getByRole('switch', { name: 'Logs and device data go only to models inside your network' })
    await expect(page.getByText('Logs and device data go only to models inside your network', { exact: true }).locator('xpath=..').getByRole('button', { name: 'More about this' })).toHaveAccessibleDescription(/Tasks on public data \(CVE news, translating vendor advisories\) may still use cloud models/) // #824: behind the rule's ⓘ
    await rule.click()
    await expect(page.getByText(/The rule cleared \d+ cloud assignments?/)).toBeVisible()
    await expect(page.getByLabel('Primary model for Explain findings', { exact: true })).toHaveValue('') // both the primary and the fallback are cloud
    const optionsOf = (label: string) => page.getByLabel(label).locator('option')
    await expect(optionsOf('Primary model for Ask your data').filter({ hasText: 'Claude Haiku' })).toBeDisabled()
    await expect(optionsOf('Primary model for Ask your data').filter({ hasText: 'Claude Haiku' })).toContainText('cloud, not allowed for internal data')
    await expect(optionsOf('Primary model for CVE news').filter({ hasText: 'Claude Haiku' })).toBeEnabled()
    await page.getByRole('button', { name: 'Apply suggestion' }).click()
    await expect(page.getByText(/Suggestion applied below/)).toBeVisible()
    await expect(page.getByLabel('Primary model for Explain findings', { exact: true })).toHaveValue(/.+/)
    await shot(page, 'ai', `routing-${device(page)}`)
    await expectAccessible(page, 'routing')
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page.getByText('Routing saved').first()).toBeVisible()
    await page.reload()
    await expect(rule).toBeChecked()
    await expect(page.getByLabel('Primary model for Explain findings', { exact: true })).toHaveValue(/.+/)
    // the privacy rule blocks sending internal data to the cloud: the question still runs through the internal profile
    await page.goto('/assistant')
    await ask(page, 'Which machines still expose RDP?')
    await page.getByText('How this was answered', { exact: true }).first().click()
    await expect(page.getByText(/Model qwen3:8b \(Company Ollama server\)/)).toBeVisible()
    // remove the primary profile: the fallback needs a primary profile
    await page.goto('/settings/ai')
    await page.getByLabel('Primary model for Weekly report comments', { exact: true }).selectOption({ label: 'None' })
    await expect(page.getByLabel('Fallback model for Weekly report comments', { exact: true })).toBeDisabled()
  })

  test('fallback: when the primary stops answering the fallback takes over and the run log and the answer say so', async ({ page }) => {
    await sampleStart(page)
    await page.goto('/settings/ai')
    await page.getByRole('button', { name: 'Edit Claude Sonnet' }).click() // the primary profile of "Ask your data"
    const dlg = page.getByRole('dialog', { name: 'Edit Claude Sonnet' })
    await openAdvanced(dlg)
    await dlg.getByLabel('Server address', { exact: true }).fill('https://timeout.example.com')
    await dlg.getByLabel('API key', { exact: true }).fill('sk-ant-demo-key-9z9z') // another address needs the key again (the stored key never follows it)
    await dlg.getByRole('checkbox', { name: /I understand/ }).check()
    await dlg.getByRole('button', { name: 'Save', exact: true }).click()
    await expect(page.getByText('AI model saved').first()).toBeVisible()
    await page.goto('/assistant')
    await ask(page, 'Which machines still expose RDP?')
    await page.getByText('How this was answered', { exact: true }).first().click()
    await expect(page.getByText(/Model qwen3:8b \(Company Ollama server\)/)).toBeVisible() // the fallback of "Ask your data"
    await page.getByRole('link', { name: 'Usage', exact: true }).click()
    const log = page.getByRole('table', { name: 'Log of AI calls' })
    await expect(log.getByText('Fallback used').first()).toBeVisible()
    await shot(page, 'ai', `fallback-${device(page)}`)
  })

  test('ask your data: a suggestion with its commands, free text, a question with nothing in the data; table links to the device; conversations survive reload', async ({ page }) => {
    const errors = collectErrors(page)
    await sampleStart(page)
    await page.goto('/assistant')
    await page.goto('/assistant/usage') // the month's token count is on the Usage page
    await expect(page.getByLabel('Tokens used this month against the monthly budget').first()).toBeVisible()
    await page.goto('/assistant')
    for (const [q, re] of [['Which machines still expose RDP?', /devices? (has|have) RDP/], ['Which devices are not added yet?', /devices? (is|are) not added yet/], ['Which findings are confirmed?', /findings? (is|are) confirmed/], ['Which NAS has findings?', /There (is|are) \d+ NAS/], ['Which cameras are Hikvision?', /cameras? and recorders?/], ['Which machines run an operating system near end of support?', /out of support or about to be/]] as const) {
      await page.getByRole('button', { name: 'New conversation' }).click()
      await ask(page, q)
      await expect(page.getByText(re).first()).toBeVisible()
      await page.getByText('How this was answered', { exact: true }).last().click()
      await expect(page.getByRole('region').filter({ hasText: 'You asked:' }).getByText('Read-only tools called')).toBeVisible()
    }
    // a suggestion follows the state of the box, and an answer that changes something carries the commands to run by hand
    await page.getByRole('button', { name: 'New conversation' }).click()
    await page.getByRole('button', { name: /^How do I limit RDP on / }).click()
    await expect(page.getByRole('button', { name: /^Copy: Limit RDP on / })).toBeVisible()
    await page.getByLabel('Admin network', { exact: true }).fill('192.168.10.0/24')
    await expect(page.locator('pre').first()).toContainText('192.168.10.0/24')
    await shot(page, 'ai', `assistant-answer-${device(page)}`)
    await expectAccessible(page, 'assistant with an answer')
    const box = page.getByRole('textbox', { name: 'Follow-up question' }) // the last suggestion's conversation
    await box.fill('Is there any QNAP?')
    await box.press('Enter')
    await expect(page.getByText(/Found \d+ devices? matching|There (is|are) \d+ NAS/).first()).toBeVisible()
    await box.fill('What is the weather today?')
    await box.press('Enter')
    await expect(page.getByText(/so there is no answer/)).toBeVisible()
    await expect(page.getByRole('region').filter({ hasText: 'You asked:' }).filter({ hasText: 'What is the weather today?' }).last().getByText(/Result table/)).toHaveCount(0) // an answer with nothing in the data has no table
    await box.fill('ab')
    await expect(page.getByRole('button', { name: 'Ask', exact: true })).toBeDisabled()
    await page.reload()
    await page.getByRole('button', { name: 'History' }).click()
    const list = page.getByRole('navigation', { name: 'Your conversations' })
    await expect(list.getByRole('button', { name: /^How do I limit RDP on / })).toHaveAttribute('aria-current', 'page') // ?c= keeps it open
    await list.getByRole('button', { name: /^Which devices are not added yet\?/ }).click()
    await page.getByRole('table', { name: /Results for the question/ }).getByRole('link').first().click()
    await expect(page).toHaveURL(/\/devices\//)
    await noVietnamese(page)
    expect(errors).toEqual([])
  })

  test('monthly budget: used up, every question is blocked with why and the fix; the level stays', async ({ page }) => {
    const errors = collectErrors(page)
    await sampleStart(page)
    await page.goto('/settings/ai?tab=budgets') // the budget and the level are on Budgets and limits
    await page.getByLabel('Monthly AI budget for all models together (tokens)', { exact: true }).fill('1000')
    await page.getByRole('radio', { name: /Maximum/ }).check()
    await page.getByRole('button', { name: 'Save changes' }).click() // the budget and the level save together
    await expect(page.getByText('AI settings saved').first()).toBeVisible()
    await page.goto('/assistant')
    await ask(page, 'Which machines still expose RDP?')
    // by now the month has passed 1,000 tokens, whatever the date
    await expect(page.getByRole('alert').first()).toContainText("This month's AI budget is used up")
    await page.getByRole('link', { name: 'Usage', exact: true }).click()
    await expect(page.getByText(/This month's budget is used up/)).toBeVisible()
    await expect(page.getByRole('progressbar')).toHaveAttribute('aria-valuenow', '1000')
    await shot(page, 'ai', `assistant-capped-${device(page)}`)
    await page.goto('/settings/ai?tab=budgets')
    await expect(page.getByRole('radio', { name: /Maximum/ })).toBeChecked() // the monthly budget does not lower the level
    expect(errors).toEqual([])
  })

  test('panels on the CVE page and the Logs page; the answering profile is shown; explain is saved', async ({ page }) => {
    const errors = collectErrors(page)
    await sampleStart(page)
    await page.goto('/cve/CVE-2022-27593')
    await page.getByRole('button', { name: 'Ask AI', exact: true }).click()
    await expect(page.getByText('You are affected').or(page.getByText(/You may be affected/)).filter({ visible: true }).first()).toBeVisible() // #824: the panel's ⓘ text names both verdicts too
    await expect(page.getByText('AI-generated · review before use').first()).toBeVisible()
    await page.getByText('How this was made', { exact: true }).first().click()
    await expect(page.getByText(/Model claude-sonnet-5-5 \(Claude Sonnet\)/)).toBeVisible()
    await page.reload()
    await expect(page.getByText(/Saved result from/)).toBeVisible()
    await page.getByLabel('Include latest news', { exact: true }).check() // the news is part of the question now
    await page.getByRole('button', { name: 'Ask again' }).click()
    await expect(page.getByText('Sources the box fetched')).toBeVisible()
    await expect(page.getByText('Could not fetch').first()).toBeVisible()
    await shot(page, 'ai', `cve-panels-${device(page)}`)
    await expectAccessible(page, 'cve + ai')
    await page.goto('/logs?view=ai')
    await expect(page.getByText('AI log digest')).toBeVisible()
    await expect(page.getByText(/is under RDP password guessing/)).toBeVisible()
    await page.getByText('How this was made', { exact: true }).first().click()
    await expect(page.getByText(/Model qwen3:8b \(Company Ollama server\)/)).toBeVisible()
    await page.getByRole('button', { name: 'Regenerate now' }).click()
    await expect(page.getByText(/Summarised /)).toBeVisible()
    await shot(page, 'ai', `logs-digest-${device(page)}`)
    await noVietnamese(page)
    expect(errors.filter((e) => !/404/.test(e))).toEqual([])
  })

  test('removing every profile: panels guide to add one, buttons are disabled with a reason, the meter keeps its history', async ({ page }) => {
    await sampleStart(page)
    await page.goto('/settings/ai')
    for (const name of ['Claude Haiku', 'Claude Sonnet', 'Company Ollama server']) {
      await page.getByRole('button', { name: `More actions for ${name}` }).click() // Remove is in the model's row menu
      await page.getByRole('menuitem', { name: 'Remove' }).click()
      await page.getByRole('button', { name: 'Remove AI model' }).click()
      await expect(page.getByText(`${name} removed`).first()).toBeVisible()
    }
    await expect(page.getByText('No AI model yet').first()).toBeVisible()
    await page.goto('/logs?view=ai')
    await expect(page.getByText('AI log digest')).toBeVisible()
    await expect(page.getByText('No AI model yet').first()).toBeVisible()
    const btn = page.getByRole('button', { name: 'Regenerate now' })
    await expect(btn).toBeDisabled()
    await expect(btn).toHaveAttribute('title', /No AI model yet/)
    await expectAccessible(page, 'logs, no AI model')
    await page.goto('/assistant/usage') // Usage is a page of its own
    await expect(page.getByRole('region', { name: 'Token meter' })).toBeVisible()
  })

  test('viewer (director): sees the meter, cannot ask, cannot change profiles, and is told which role is needed', async ({ page }) => {
    await sampleStart(page)
    const s = page.getByRole('button', { name: 'Ask', exact: true })
    // switch the session by editing the store and reloading; retry if a late write from the old page overwrites it
    await expect(async () => {
      await asUser(page, 'u-view')
      await page.goto('/assistant')
      await expect(s).toHaveAttribute('title', /Operator/, { timeout: 4000 })
    }).toPass({ timeout: 60_000 })
    await expect(s).toBeDisabled()
    await page.getByRole('link', { name: 'Usage', exact: true }).click()
    await expect(page.getByRole('progressbar')).toBeVisible()
    await page.goto('/settings/ai')
    await expect(page.getByText(/Admin/).first()).toBeVisible() // the AI settings page is admin only: it says which role is needed
    await expect(page.getByRole('button', { name: 'Add AI model' })).toHaveCount(0)
  })

  test('AI module off: the page says so; saved data is kept', async ({ page }) => {
    await sampleStart(page)
    // turn the module off by forcing core_modules before every page load (wait until the mock store has the modules table)
    await page.waitForFunction(() => !!JSON.parse(localStorage.getItem('vedette-mock-db-v4') ?? '{}').core_modules)
    await page.addInitScript(() => {
      try {
        const k = 'vedette-mock-db-v4'
        const raw = localStorage.getItem(k)
        if (!raw) return
        const db = JSON.parse(raw)
        if (db.core_modules) { db.core_modules = db.core_modules.map((m: { id: string }) => (m.id === 'ai' ? { ...m, enabled: false } : m)); localStorage.setItem(k, JSON.stringify(db)) }
      } catch { /* ignore */ }
    })
    await page.reload()
    await page.goto('/assistant')
    await expect(page.locator('header:has(h1)').first()).toContainText('AI is off')
    await page.goto('/cve/CVE-2022-27593')
    await expect(page.getByRole('heading', { level: 1 })).toContainText('CVE-2022-27593')
    await expect(page.getByRole('heading', { level: 2, name: 'Explain in plain English' })).toHaveCount(0) // the AI panel is not built when the module is off
    await expect(page.getByText(/off/i).first()).toBeVisible({ timeout: 15_000 })
  })
})

test.describe('ai: appearance', () => {
  for (const scheme of ['light', 'dark'] as const) {
    test(`main screens, ${scheme}: English only, accessible, no horizontal scroll`, async ({ page }) => {
      const errors = collectErrors(page)
      await page.emulateMedia({ colorScheme: scheme })
      await sampleStart(page)
      for (const [path, name] of [['/assistant', 'assistant'], ['/settings/ai', 'settings'], ['/cve/CVE-2022-27593', 'cve'], ['/logs?view=ai', 'logs']] as const) {
        await page.goto(path)
        await expect(page.getByRole('heading', { level: 1 }).first()).toBeVisible()
        if (name === 'assistant') {
          await ask(page, 'Which machines still expose RDP?')
          await expect(page.getByRole('region').filter({ hasText: 'You asked:' })).toBeVisible()
        }
        await page.waitForLoadState('networkidle')
        await shot(page, 'ai', `${name}-${scheme}-${device(page)}`)
        await expectAccessible(page, `${name} ${scheme}`)
        await noHorizontalScroll(page)
        await noVietnamese(page)
      }
      expect(errors).toEqual([])
    })
  }
})
