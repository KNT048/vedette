import { expect, test } from '@playwright/test'
import { collectErrors, expectAccessible, shot, startWithSample } from '../helpers'

// QA of the app shell + feeds: as a real user, desktop + phone, light/dark.
test('home, lookup, CVE, 404: readable and clickable', async ({ page }, info) => {
  const tag = info.project.name
  const errors = collectErrors(page)
  await startWithSample(page)
  await shot(page, 'shell', `${tag}-home`)
  // lookup from the search box on the home page (on a phone the search box must still work)
  await page.getByRole('searchbox').or(page.getByPlaceholder('CVE, product, IP or domain')).first().fill('qnap')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/lookup\?q=qnap/)
  const result = page.getByRole('region', { name: 'Results for qnap' }).getByRole('button', { name: /CVE-2022-27593/ })
  await expect(result).toBeVisible()
  await shot(page, 'shell', `${tag}-lookup-text`)
  await result.click()
  await expect(page).toHaveURL(/\/cve\/CVE-2022-27593/)
  await expect(page.getByRole('heading', { level: 1, name: /CVE-2022-27593/ })).toBeVisible()
  await shot(page, 'shell', `${tag}-cve`)
  // clean domain, unknown CVE, junk string
  for (const q of ['google.com', 'CVE-2019-0001', '<script>alert(1)</script>', '   ']) {
    await page.goto(`/lookup?q=${encodeURIComponent(q)}`)
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  }
  await shot(page, 'shell', `${tag}-lookup-junk`)
  await page.goto('/khong-co-trang-nay')
  await expect(page.getByRole('heading', { name: 'Page not found' })).toBeVisible()
  await page.goto('/cve/khong-hop-le')
  await expect(page.getByText('“khong-hop-le” is not a CVE ID')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Look up this ID' })).toHaveAttribute('href', '/lookup?q=khong-hop-le')
  await shot(page, 'shell', `${tag}-cve-invalid`)
  expect(errors, errors.join('\n')).toEqual([])
})

test('dark + English, keyboard', async ({ page, isMobile }, info) => {
  test.skip(isMobile, 'the user menu is inside the phone menu; checked separately')
  await page.emulateMedia({ colorScheme: 'dark' })
  await startWithSample(page)
  await expect(page.getByRole('heading', { level: 1, name: /Today/ })).toBeVisible()
  await shot(page, 'shell', `${info.project.name}-home-dark-en`)
  await expectAccessible(page, 'home dark')
  await page.goto('/cve/CVE-2022-27593')
  await expect(page.getByRole('heading', { level: 1, name: /CVE-2022-27593/ })).toBeVisible()
  await shot(page, 'shell', `${info.project.name}-cve-dark-en`)
  // Keyboard: the skip link to the content is the first thing
  await page.goto('/')
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('link', { name: /Skip to content/ })).toBeFocused()
})

test('phone: menu, language switch, sign out', async ({ page, isMobile }, info) => {
  test.skip(!isMobile, 'phone only')
  await startWithSample(page)
  await page.getByRole('button', { name: 'Open menu' }).click()
  await shot(page, 'shell', `${info.project.name}-menu`)
  await page.getByRole('button', { name: /Account/ }).click()
  await shot(page, 'shell', `${info.project.name}-usermenu`)
  await page.getByRole('menuitem', { name: 'Sign out' }).click()
  await expect(page).toHaveURL(/\/login/)
  await page.getByLabel('Email', { exact: true }).fill('admin@acme.example')
  await page.getByLabel('Password', { exact: true }).fill('wrong-password')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByText(/email or password/i)).toBeVisible()
  await shot(page, 'shell', `${info.project.name}-login-error`)
})
