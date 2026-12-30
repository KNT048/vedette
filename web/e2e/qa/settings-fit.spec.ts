// Every Settings page fits the width its two menus leave it, at 768, 1024, 1280 and 1440 px: nothing stands past its card, the page
// never scrolls sideways, and the controls of each group have a column people can read. The pages are read from the settings menu and
// from their tab rows, so a new one is measured without a change here.
// Run: pnpm exec playwright test -c playwright.qa.config.ts e2e/qa/settings-fit.spec.ts --project=desktop (SHOTS=<folder> keeps a picture of each page)
import { expect, test, type Page } from '@playwright/test'
import { startWithSample } from '../helpers'

/** The narrowest column the controls of a group may get. The narrowest card is 460 px wide (a window of 1024 px): they get all of it. */
const COLUMN = 400

/** The page is drawn: its title is there, no skeleton is left, and its height stood still for a moment. */
async function settled(page: Page) {
  await expect(page.locator('#main h1').first()).toBeVisible()
  await expect(page.locator('#main .skeleton')).toHaveCount(0)
  let was = -1
  await expect.poll(async () => { const h = await page.evaluate(() => document.getElementById('main')!.scrollHeight); const still = h === was; was = h; return still }, { intervals: [150] }).toBe(true)
}

/** Every fold of the page is opened ("Details", an example): what waits in one has to fit as well. */
async function openFolds(page: Page) {
  await page.evaluate(() => {
    for (const d of document.querySelectorAll<HTMLDetailsElement>('#main details')) d.open = true
    for (const b of document.querySelectorAll<HTMLElement>('#main button[aria-expanded="false"][aria-controls]:not([aria-haspopup]):not(:disabled)')) b.click()
  })
  await settled(page)
}

/** What is seen past the frame of its card (a box, or words that run out of one), and the groups whose controls are squeezed. */
function measure(column: number) {
  const main = document.getElementById('main')!
  // cut by the boxes that scroll or clip between it and its card; what the card itself cuts off or scrolls away is past it
  const seenAt = (r: DOMRect, from: Element | null, card: Element) => {
    let [left, right] = [r.left, r.right]
    for (let e = from; e && e !== card; e = e.parentElement) if (getComputedStyle(e).overflowX !== 'visible') { const c = e.getBoundingClientRect(); left = Math.max(left, c.left); right = Math.min(right, c.right) }
    return { left, right }
  }
  const isCard = (e: Element) => { const s = getComputedStyle(e); return parseFloat(s.borderLeftWidth) > 0 && parseFloat(s.borderRightWidth) > 0 && parseFloat(s.borderTopLeftRadius) > 0 && (e as HTMLElement).offsetWidth > 100 && !/^(BUTTON|INPUT|SELECT|TEXTAREA|A|PRE)$/.test(e.tagName) }
  const shown = (e: Element) => e.checkVisibility({ contentVisibilityAuto: true, opacityProperty: true, visibilityProperty: true }) && (e as HTMLElement).offsetWidth > 1 // not a screen reader's words (1 px) nor the hidden input of a drawn one
  const past = new Set<string>()
  const check = (r: DOMRect, inside: Element | null, name: string) => {
    let card = inside
    while (card && card !== main && !isCard(card)) card = card.parentElement
    if (!card || card === main) return
    const seen = seenAt(r, inside, card)
    const frame = card.getBoundingClientRect()
    if (seen.right > seen.left && (seen.right > frame.right + 1 || seen.left < frame.left - 1)) past.add(`${name} (${Math.round(Math.max(seen.right - frame.right, frame.left - seen.left))} px)`)
  }
  for (const e of main.querySelectorAll<HTMLElement>('*')) if (e instanceof HTMLElement && shown(e)) check(e.getBoundingClientRect(), e.parentElement, `<${e.tagName.toLowerCase()}> ${e.innerText.trim().slice(0, 40)}`)
  const words = document.createTreeWalker(main, NodeFilter.SHOW_TEXT)
  for (let n = words.nextNode(); n; n = words.nextNode()) {
    if (!n.textContent?.trim() || !n.parentElement || !shown(n.parentElement)) continue
    const range = document.createRange()
    range.selectNodeContents(n)
    for (const r of range.getClientRects()) check(r, n.parentElement, `"${n.textContent.trim().slice(0, 40)}"`)
  }
  const groups = [...main.querySelectorAll('[data-settings-group]')].filter(shown)
    .map((g) => ({ id: g.id, width: Math.round(g.firstElementChild!.lastElementChild!.getBoundingClientRect().width) }))
  return {
    past: [...past], groups: groups.length, squeezed: groups.filter((g) => g.width < column).map((g) => `${g.id}: ${g.width} px`),
    sideways: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }
}

// Two halves of the menu, so two workers share the pages. A page is opened once and its window made narrower, as a person does.
test.describe.configure({ mode: 'parallel' })
for (const half of [0, 1]) {
  test(`every settings page fits a window of 768 to 1440 px (part ${half + 1} of 2)`, async ({ page }, info) => {
    test.skip(info.project.name !== 'desktop', 'the widths of a tablet and a laptop')
    test.setTimeout(180_000)
    await page.setViewportSize({ width: 1440, height: 800 })
    await startWithSample(page)
    await page.goto('/settings/general') // from 1024 px on the menu is beside the page
    const menu = page.getByRole('navigation', { name: 'Settings sections' }).getByRole('link')
    await expect(menu.first()).toBeVisible()
    const all = await menu.evaluateAll((l) => l.map((a) => a.getAttribute('href')!))
    expect(all.length).toBeGreaterThan(10)
    const wrong: string[] = []
    let groups = 0
    for (const section of all.filter((_, i) => i % 2 === half)) {
      await page.setViewportSize({ width: 1440, height: 800 })
      await page.goto(section)
      await settled(page)
      const tabs = page.getByRole('tablist').first().getByRole('tab')
      for (let i = 0; i < Math.max(1, await tabs.count()); i++) {
        if (await tabs.count()) await tabs.nth(i).click()
        await settled(page)
        await openFolds(page)
        for (const width of [1440, 1280, 1024, 768]) {
          await page.setViewportSize({ width, height: 800 })
          await settled(page)
          const where = `${await page.evaluate(() => location.pathname + location.search)} at ${width}`
          const found = await page.evaluate(measure, COLUMN)
          groups += found.groups
          if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/${where.slice(1).replace(/\W+/g, '-')}.png`, fullPage: true })
          if (found.sideways > 1) wrong.push(`${where}: the page scrolls ${found.sideways} px sideways`)
          for (const x of found.past) wrong.push(`${where}: past its card: ${x}`)
          for (const x of found.squeezed) wrong.push(`${where}: the controls of ${x} wide`)
        }
      }
    }
    expect(wrong, wrong.join('\n')).toEqual([])
    expect(groups, 'groups measured').toBeGreaterThan(20)
  })
}
