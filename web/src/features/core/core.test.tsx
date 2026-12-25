import { describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, expectNoA11yViolations } from '@/test/render'
import { eachOption } from '@/test/formMatrix'
import { toast } from 'sonner'
import { server } from '@/test/server'
import { assetsStore, auditStore, installStore, modulesStore, orgStore, sessionStore, usersStore } from '@/mocks/stores'
import { encode } from 'uqr'
import { newSecret, totpAt } from './totp'
import { collection } from '@/mocks/db'
import { TERMS_VERSION } from 'virtual:terms'
import { MOCK_SETUP_CODE } from './mocks'
import { emailCodes } from './emailCode'
import { builtInRelayStore, CHECK_FAILURES, checkScenario, mockSign, MOCK_IDP_USER } from './mocks'
import { saveSsoFlow, takeSsoFlow } from './ssoFlow'
import type { Role } from '@/lib/session'
import { restartWait } from './BoxRestarting'
import { nav, compareVersion, toBase64, browserTimeZone } from './util'
import { fmtDateTime } from '@/lib/format'

// The offline bundle is hidden in the GUI for v1 (BUNDLE_IN_UI false) but its code is kept, so this file runs the bundle as
// offered; one test runs the v1 page.
const bundleFlag = vi.hoisted(() => ({ BUNDLE_IN_UI: true }))
vi.mock('@/lib/bundle', () => bundleFlag)
// Same for the credentialed scan: this file lists it as offered (the deps dialog uses it); one test runs the v1 list.
const credFlag = vi.hoisted(() => ({ CREDENTIALED_IN_UI: true }))
vi.mock('@/lib/credentialed', () => credFlag)
// Response, mcp-server, auth-oidc and scan-credentialed are hidden in the GUI for v1 (POST_V1_IN_UI false) but their
// code is kept, so this file runs them as offered; the v1 scope tests run the v1 GUI.
const postV1 = vi.hoisted(() => ({ POST_V1_IN_UI: true }))
vi.mock('@/lib/postV1', () => postV1)

const setModule = (id: string, enabled: boolean) => modulesStore.update((l) => l.map((m) => (m.id === id ? { ...m, enabled } : m)))
const user = () => userEvent.setup()

const NOHASH = { prev_hash: '0'.repeat(64), hash: '0'.repeat(64) } // rows written straight into the store, the chain is not under test here

const AGREE = 'I have read, understood and agree to the terms of use'
/** The first step of setup: tick the terms of use, then Continue. */
async function acceptTerms(u: ReturnType<typeof user>) {
  await u.click(await screen.findByRole('checkbox', { name: AGREE }))
  await u.click(screen.getByRole('button', { name: 'Continue' }))
}

describe('core: initial setup', () => {
  it('/setup on a box that is set up goes Home when signed in, and to sign-in with Home as the next page otherwise', async () => {
    const { unmount } = renderApp('/setup')
    expect(await screen.findByRole('navigation', { name: 'Main navigation' })).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: /Sign in/ })).toBeNull()
    unmount()
    renderApp('/setup', { role: null })
    expect(await screen.findByRole('button', { name: /Sign in/ })).toBeInTheDocument()
  })

  it('the terms of use come first; Continue stays off with its reason until they are ticked, and Back keeps the tick', async () => {
    const u = user()
    renderApp('/setup', { role: null, setupComplete: false })
    expect(await screen.findByRole('heading', { level: 2, name: 'Terms of use' })).toBeInTheDocument()
    expect(within(screen.getByRole('list', { name: 'Setup steps' })).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['1Terms of useRead them once, for this box.', '2Organization', '3Network', '4Modules', '5Extras (optional)', '6Load data'])
    expect(screen.getByRole('progressbar', { name: 'Setup steps' })).toHaveAttribute('aria-valuenow', '1')
    const text = screen.getByRole('region', { name: 'Terms of use of Vedette' })
    expect(text).toHaveTextContent(/provided as-is, without warranty/)
    expect(text).toHaveTextContent(/It tests your systems the way an attacker would/)
    expect(text).toHaveTextContent(/every port, service version detection, vulnerability checks, including checks that confirm a flaw by sending the exploit request itself in a harmless form/)
    expect(text).toHaveTextContent(/The testing terms of a target also cover the disruptive checks\. They run in a scan a person starts, and in automatic scans only when an administrator turns them on for that target's automatic scans and confirms it: denial of service, password guessing, sign-in attempts with default or well-known passwords/)
    expect(text).toHaveTextContent(/A verified name is scanned at full depth on every IP address it resolves to/)
    expect(text).toHaveTextContent(`By ticking "${AGREE}"`) // the text quotes the box it asks you to tick
    expect(text).toHaveTextContent(`Version ${TERMS_VERSION}.`)
    expect(screen.queryByLabelText('Setup code')).toBeNull() // nothing is typed, and no restore offered, before the tick
    expect(screen.queryByRole('button', { name: 'Restore from a backup' })).toBeNull()
    const next = screen.getByRole('button', { name: 'Continue' })
    expect(next).toBeDisabled()
    expect(next).toHaveAccessibleDescription('Tick that you agree to the terms of use to continue.')
    await expectNoA11yViolations()
    await u.click(screen.getByRole('checkbox', { name: AGREE }))
    expect(next).toBeEnabled()
    await u.click(next)
    expect(await screen.findByRole('heading', { level: 2, name: 'Organization and admin account' })).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Back' }))
    expect(await screen.findByRole('checkbox', { name: AGREE })).toBeChecked()
  })

  it('goes through the 4 steps (terms first), creates the admin, sets setup_complete, skips the optional extras and enters the home page', async () => {
    const u = user()
    renderApp('/setup', { role: null, setupComplete: false })
    await acceptTerms(u)
    expect(await screen.findByRole('heading', { level: 2, name: 'Organization and admin account' })).toBeInTheDocument()
    await expectNoA11yViolations()
    // the box's one time zone starts as this browser's; an alias is written under its current name by the box
    expect(screen.getByLabelText('Time zone')).toHaveValue(browserTimeZone())
    await u.clear(screen.getByLabelText('Time zone'))
    await u.type(screen.getByLabelText('Time zone'), 'Asia/Saigon')
    // error at step 1: the password is too short
    await u.type(screen.getByLabelText('Organization name'), 'ABC Company')
    await u.type(screen.getByLabelText('Admin name'), 'Lan')
    await u.type(screen.getByLabelText('Sign-in email'), 'lan@abc.vn')
    await u.type(screen.getByLabelText('Password'), 'ngan')
    await u.type(screen.getByLabelText('Repeat password'), 'ngan')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByText(/The password needs at least 12 characters, it has 4 so far/)).toBeInTheDocument()
    // The one-time setup code from the box's log is asked for on the first step
    expect(screen.getByText("Enter the setup code from the box's log.")).toBeInTheDocument()
    await u.type(screen.getByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.clear(screen.getByLabelText('Password'))
    await u.clear(screen.getByLabelText('Repeat password'))
    await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
    await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    // step 2
    expect(await screen.findByRole('heading', { level: 2, name: 'Network to watch' })).toBeInTheDocument()
    // The box's own network (GET /core/setup/modules lan) is the first row
    expect(screen.getByLabelText('Range 1')).toHaveValue('192.168.10.0/24')
    expect(screen.getByText(/The first row is the box's own network \(192.168.10.0\/24\)/)).toBeInTheDocument()
    // What Vedette does with the box's own connection: managed from now on, left exactly as it was
    expect(await screen.findByTestId('setup-box-network')).toHaveTextContent("This box's own connectionVedette manages this box's network from now on and left it exactly as it was. Change it later in Settings > Box network.")
    await u.clear(screen.getByLabelText('Range 1'))
    await u.type(screen.getByLabelText('Range 1'), '192.168.10.0/33')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByText(/"192.168.10.0\/33" is not a valid range/)).toBeInTheDocument()
    await u.clear(screen.getByLabelText('Range 1'))
    // a bare address without a prefix: report an error, do not guess /24 (it could be /25)
    await u.type(screen.getByLabelText('Range 1'), '192.168.10.0')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByText(/"192.168.10.0" has no prefix length/)).toBeInTheDocument()
    expect(screen.getByLabelText('Range 1')).toHaveValue('192.168.10.0')
    await u.clear(screen.getByLabelText('Range 1'))
    await u.type(screen.getByLabelText('Range 1'), '192.168.10.0/24')
    await u.click(screen.getByRole('button', { name: 'Add range' }))
    await u.type(screen.getByLabelText('Range 2'), '10.20.0.0/16')
    await u.click(screen.getByRole('button', { name: 'Add range' }))
    await u.type(screen.getByLabelText('Range 3'), '10.20.0.0/16')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByText(/10.20.0.0\/16 is listed twice/)).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Remove range 3' }))
    expect(screen.getByText(/Vedette is provided as is under the Apache-2.0 license/)).toBeInTheDocument()
    await u.click(screen.getByRole('checkbox', { name: /I confirm the networks above/ }))
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    // step 3: Custom with every module this build offers ticked (Preview ones too; v1Scope.test checks no post-v1 one); dropping a module drops
    // those that need it, choosing one pulls in its dependencies
    expect(await screen.findByRole('heading', { level: 2, name: 'Choose a module bundle' })).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: /Custom/ })).toBeChecked()
    for (const name of [/^Inventory/, /^Threat data/, /^Safe checks/, /^External exposure/]) expect(await screen.findByRole('checkbox', { name })).toBeChecked()
    await u.click(screen.getByRole('checkbox', { name: /^Inventory/ }))
    expect(screen.getByRole('checkbox', { name: /^Safe checks/ })).not.toBeChecked()
    await u.click(screen.getByRole('checkbox', { name: /^Safe checks/ }))
    expect(screen.getByRole('checkbox', { name: /^Inventory/ })).toBeChecked()
    expect(screen.getByRole('checkbox', { name: /^Threat data/ })).toBeChecked()
    // Modules is the last step before the box is set up: Finish, not Continue; the optional extras come after it
    expect(within(screen.getByRole('list', { name: 'Setup steps' })).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['(done)Terms of use', '(done)Organization', '(done)Network', '4ModulesWhat Vedette does on this box.', '5Extras (optional)', '6Load data'])
    expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull()
    await u.click(screen.getByRole('button', { name: 'Finish setup' }))
    await u.click(await screen.findByRole('button', { name: 'Skip for now' })) // the optional last step
    await u.click(await screen.findByRole('button', { name: /^(Go to Vedette now|Start using Vedette)$/ })) // Load data: the first load goes on in the background
    await screen.findByRole('heading', { level: 1, name: /^Today/ }) // Home is shown (its loading heading is replaced once its data arrives, so the element itself is not kept)
    expect(orgStore.get().setup_complete).toBe(true)
    expect(orgStore.get().name).toBe('ABC Company')
    expect(orgStore.get().timezone).toBe('Asia/Ho_Chi_Minh')
    expect(usersStore.get().map((x) => x.email)).toEqual(['lan@abc.vn'])
    expect(assetsStore.get()).toHaveLength(0)
    expect(modulesStore.get().find((m) => m.id === 'scan')!.enabled).toBe(true)
    expect(modulesStore.get().find((m) => m.id === 'agent-intake')!.enabled).toBe(false) // dropped with Inventory above, not brought back by Safe checks
    // the scan scope is written into the real inventory module
    const inv = (await (await fetch(`${location.origin}/api/v1/inventory/settings`)).json()) as { lan_ranges: string[]; scope_confirmed_at: string | null; scope_confirmed_by: string | null; active: { enabled: boolean } }
    expect(inv.lan_ranges).toEqual(['192.168.10.0/24', '10.20.0.0/16'])
    expect(inv.scope_confirmed_by).toBe('lan@abc.vn')
    expect(inv.active.enabled).toBe(true)
    expect(auditStore.get().some((a) => a.action === 'core.setup' && a.detail?.includes('commitment confirmed'))).toBe(true)
    // The acceptance is kept with who, when and which version, and Settings → General shows it
    const terms = (await (await fetch(`${location.origin}/api/v1/core/terms`)).json()) as { version: string; accepted: { by: string; version: string; via: string } | null }
    expect(terms.accepted).toMatchObject({ by: 'lan@abc.vn', version: TERMS_VERSION, via: 'setup' })
  })

  it('networks are optional: the last row can go, the tick is given with no network, and setup ends with an empty scope that scans', async () => {
    const u = user()
    renderApp('/setup', { role: null, setupComplete: false })
    await acceptTerms(u)
    await u.type(await screen.findByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.type(screen.getByLabelText('Organization name'), 'No Net Company')
    await u.type(screen.getByLabelText('Admin name'), 'Ha')
    await u.type(screen.getByLabelText('Sign-in email'), 'ha@nonet.vn')
    await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
    await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByText('Networks (optional)')).toBeInTheDocument()
    expect(screen.getByText(/or leave it empty and add devices one by one later/)).toBeInTheDocument()
    await u.click(await screen.findByRole('button', { name: 'Remove range 1' }))
    expect(screen.queryByLabelText('Range 1')).toBeNull()
    expect(screen.getByTestId('setup-no-network')).toHaveTextContent('No network: Vedette sweeps nothing and scans only the devices you add, include or pick.')
    expect(screen.getByTestId('setup-scan-help')).toHaveTextContent('Not ticked: Vedette does not scan yet.')
    await u.click(screen.getByRole('checkbox', { name: /I confirm the networks above/ }))
    expect(screen.getByTestId('setup-scan-help')).toHaveTextContent('Ticked, with no network: Vedette scans only the devices you add, include or pick.')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('button', { name: 'Finish setup' }))
    await screen.findByRole('button', { name: 'Skip for now' })
    const inv = (await (await fetch(`${location.origin}/api/v1/inventory/settings`)).json()) as { lan_ranges: string[]; scope_confirmed_at: string | null; active: { enabled: boolean } }
    expect(inv.lan_ranges).toEqual([])
    expect(inv.scope_confirmed_at).not.toBeNull()
    expect(inv.active.enabled).toBe(true)
  })

  it('a blank row is left out, never an error, and never a crash on the way to the next step', async () => {
    const u = user()
    renderApp('/setup', { role: null, setupComplete: false })
    await acceptTerms(u)
    await u.type(await screen.findByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.type(screen.getByLabelText('Organization name'), 'Blank Row Company')
    await u.type(screen.getByLabelText('Admin name'), 'Mai')
    await u.type(screen.getByLabelText('Sign-in email'), 'mai@blank.vn')
    await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
    await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.clear(await screen.findByLabelText('Range 1'))
    await u.type(screen.getByLabelText('Range 1'), '10.0.0.0/24')
    await u.click(screen.getByRole('button', { name: 'Add range' }))
    expect(screen.getByLabelText('Range 2')).toHaveValue('')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'Choose a module bundle' })).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Back' }))
    expect(await screen.findByLabelText('Range 1')).toHaveValue('10.0.0.0/24')
    expect(screen.queryByLabelText('Range 2')).toBeNull()
    // with networks the tick starts a first pass and the window
    await u.click(screen.getByRole('checkbox', { name: /I confirm the networks above/ }))
    expect(screen.getByTestId('setup-scan-help')).toHaveTextContent('A first pass over these networks starts right away')
  })

  it('after a new setup (no channel yet), Home reminds about the "Get alerts" step and leads to Settings → Alert channels', async () => {
    const u = user()
    renderApp('/setup', { role: null, setupComplete: false })
    await acceptTerms(u)
    await u.type(await screen.findByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.type(screen.getByLabelText('Organization name'), 'XYZ Company')
    await u.type(screen.getByLabelText('Admin name'), 'Nam')
    await u.type(screen.getByLabelText('Sign-in email'), 'nam@xyz.vn')
    await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
    await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.clear(await screen.findByLabelText('Range 1'))
    await u.type(screen.getByLabelText('Range 1'), '8.8.8.0/24')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByText(/8.8.8.0\/24 is not a private range/)).toBeInTheDocument()
    await u.clear(screen.getByLabelText('Range 1'))
    await u.type(screen.getByLabelText('Range 1'), '10.0.0.0/0')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByText(/0.0.0.0\/0 is not a private range/)).toBeInTheDocument()
    await u.clear(screen.getByLabelText('Range 1'))
    await u.type(screen.getByLabelText('Range 1'), '100.128.0.0/24') // 100/8 outside RFC 6598 is public
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    expect(await screen.findByText('100.128.0.0/24 is not a private range (10.x, 172.16-31.x, 192.168.x, 100.64-127.x). Add public addresses later under External exposure.')).toBeInTheDocument()
    await u.clear(screen.getByLabelText('Range 1'))
    await u.type(screen.getByLabelText('Range 1'), '10.0.0.0/24')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('button', { name: 'Finish setup' }))
    await u.click(await screen.findByRole('button', { name: 'Skip for now' })) // the optional last step
    await u.click(await screen.findByRole('button', { name: /^(Go to Vedette now|Start using Vedette)$/ })) // Load data: the first load goes on in the background
    await screen.findByRole('heading', { level: 1, name: /^Today/ }) // Home is shown (its loading heading is replaced once its data arrives, so the element itself is not kept)
    expect(orgStore.get().setup_complete).toBe(true)
    // A new box has no device yet: Home's first-run card holds the reminder as its "Get alerts" step (#825), linked to the channel list.
    const card = await screen.findByRole('region', { name: 'Get started' })
    const step = (await within(card).findByText('Get alerts')).closest('li')!
    expect(within(step).getByText('Email or Telegram, when an exploited vulnerability matches a device.')).toBeInTheDocument()
    await u.click(within(step).getByRole('link', { name: 'Set up alerts' }))
    const table = await screen.findByRole('list', { name: 'Alert channels' })
    expect(table.closest('#channels')).not.toBeNull() // the link's #channels lands on the list (docs/UI.md §0.2)
    const inv = (await (await fetch(`${location.origin}/api/v1/inventory/settings`)).json()) as { lan_ranges: string[]; active: { enabled: boolean } }
    expect(inv.lan_ranges).toEqual(['10.0.0.0/24'])
    expect(inv.active.enabled).toBe(false) // the confirmation is not ticked: passive listening only
  })

  it('a wrong setup code sends you back to the first step with the error on the code field; nothing is created', async () => {
    const u = user()
    renderApp('/setup', { role: null, setupComplete: false })
    await acceptTerms(u)
    await u.type(await screen.findByLabelText('Setup code'), 'not-the-code')
    await u.type(screen.getByLabelText('Organization name'), 'XYZ Company')
    await u.type(screen.getByLabelText('Admin name'), 'Nam')
    await u.type(screen.getByLabelText('Sign-in email'), 'nam@xyz.vn')
    await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
    await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.clear(await screen.findByLabelText('Range 1'))
    await u.type(screen.getByLabelText('Range 1'), '10.0.0.0/24')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('button', { name: 'Finish setup' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'Organization and admin account' })).toBeInTheDocument()
    expect(screen.getByText(/The setup code is missing or wrong/)).toBeInTheDocument()
    expect(screen.getByLabelText('Setup code')).toHaveAttribute('aria-invalid', 'true')
    expect(screen.getByLabelText('Setup code')).toHaveValue('not-the-code')
    expect(orgStore.get().setup_complete).toBe(false)
    expect(usersStore.get().some((x) => x.email === 'nam@xyz.vn')).toBe(false)
    // fixing the code is enough: the other fields were kept
    await u.clear(screen.getByLabelText('Setup code'))
    await u.type(screen.getByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('button', { name: 'Finish setup' }))
    await u.click(await screen.findByRole('button', { name: 'Skip for now' })) // the optional last step
    await u.click(await screen.findByRole('button', { name: /^(Go to Vedette now|Start using Vedette)$/ })) // Load data: the first load goes on in the background
    await screen.findByRole('heading', { level: 1, name: /^Today/ }) // Home is shown (its loading heading is replaced once its data arrives, so the element itself is not kept)
    expect(orgStore.get().setup_complete).toBe(true)
  })

  it('the optional last step offers what the chosen modules need, with the forms of Settings; an added item says so', async () => {
    const u = user()
    renderApp('/setup', { role: null, setupComplete: false })
    await acceptTerms(u)
    await u.type(await screen.findByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.type(screen.getByLabelText('Organization name'), 'XYZ Company')
    await u.type(screen.getByLabelText('Admin name'), 'Nam')
    await u.type(screen.getByLabelText('Sign-in email'), 'nam@xyz.vn')
    await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
    await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('radio', { name: /Small business/ }))
    await u.click(screen.getByRole('button', { name: 'Finish setup' }))
    // the box is set up: the step is optional and has no Back
    expect(await screen.findByRole('heading', { level: 2, name: 'Connect what you already have' })).toHaveFocus()
    expect(orgStore.get().setup_complete).toBe(true)
    expect(screen.queryByRole('button', { name: 'Back' })).toBeNull()
    // Small business: the feeds and alerts are on, the AI is not, so no AI profile is offered
    const list = await screen.findByRole('list', { name: 'Connect what you already have' })
    await waitFor(() => expect(within(list).getAllByRole('article').map((a) => within(a).getAllByText(/./)[0]!.textContent)).toEqual(['VulnCheck key', 'Alert channel']))
    await expectNoA11yViolations()
    // the VulnCheck key goes in through the feed's own settings dialog
    await u.click(within(list).getByRole('button', { name: 'Add VulnCheck key' }))
    const dlg = await screen.findByRole('dialog', { name: 'VulnCheck KEV settings' })
    await u.type(within(dlg).getByLabelText('VulnCheck API key'), 'vulncheck_0123456789abcdef0123456789abcdef')
    await u.click(within(dlg).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(await within(list).findByText('Added')).toBeInTheDocument()
    // something was added: the way on is Continue, not Skip
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('button', { name: /^(Go to Vedette now|Start using Vedette)$/ })) // Load data
    await screen.findByRole('heading', { level: 1, name: /^Today/ }) // Home is shown (its loading heading is replaced once its data arrives, so the element itself is not kept)
  })

  /** Through the first four steps to Finish setup, with the Small business bundle (the default is Custom with every module). */
  async function finishSetup(u: ReturnType<typeof user>) {
    renderApp('/setup', { role: null, setupComplete: false })
    await acceptTerms(u)
    await u.type(await screen.findByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.type(screen.getByLabelText('Organization name'), 'XYZ Company')
    await u.type(screen.getByLabelText('Admin name'), 'Nam')
    await u.type(screen.getByLabelText('Sign-in email'), 'nam@xyz.vn')
    await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
    await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('radio', { name: /Small business/ }))
    await u.click(screen.getByRole('button', { name: 'Finish setup' }))
  }

  it('the optional last step says when the feed list did not load, instead of leaving the key out unseen', async () => {
    server.use(http.get('*/api/v1/feeds/sources', () => HttpResponse.json({ error: { code: 'x', message: 'boom' } }, { status: 500 })))
    const u = user()
    await finishSetup(u)
    const list = await screen.findByRole('list', { name: 'Connect what you already have' })
    expect(await within(list).findByText('The feed list did not load. Add the key later in Settings → Threat data.')).toBeInTheDocument()
    expect(within(list).queryByRole('button', { name: 'Add VulnCheck key' })).toBeNull()
    expect(within(list).getByRole('button', { name: 'Add alert channel' })).toBeInTheDocument()
  })

  it('with nothing to offer (no VulnCheck source, no AI, no alerts), setup goes straight on to Load data, then Home', async () => {
    // a box whose feed list has no VulnCheck source, with the AI and the alerts off
    server.use(
      http.get('*/api/v1/feeds/sources', () => HttpResponse.json({ items: [] })),
      http.get('*/api/v1/modules', () => HttpResponse.json({ modules: modulesStore.get().map((m) => (m.id === 'notify' || m.id === 'ai' ? { ...m, enabled: false } : m)), install: installStore.get().kind })),
    )
    const u = user()
    await finishSetup(u)
    expect(await screen.findByRole('heading', { level: 2, name: 'Load the vulnerability data' })).toBeInTheDocument()
    expect(screen.queryByRole('heading', { level: 2, name: 'Connect what you already have' })).toBeNull()
    await u.click(screen.getByRole('button', { name: /^(Go to Vedette now|Start using Vedette)$/ }))
    await screen.findByRole('heading', { level: 1, name: /^Today/ }) // Home is shown (its loading heading is replaced once its data arrives, so the element itself is not kept)
    expect(orgStore.get().setup_complete).toBe(true)
  })

  it('Load data has one button right under the progress that always goes on: Go to Vedette now while loading, Start using Vedette once ready', async () => {
    let ready = false
    server.use(http.get('*/api/v1/feeds/readiness', () => HttpResponse.json({ ready, ready_at: ready ? '2026-12-16T05:00:00Z' : null, total: 24, settled: ready ? 24 : 23, waiting: ready ? [] : [{ id: 'vulncheck-kev', name: 'VulnCheck KEV', state: 'queued', note: null, next_at: null }], background: [], recent: [] })))
    const u = user()
    await finishSetup(u)
    await u.click(await screen.findByRole('button', { name: 'Skip for now' }))
    const go = await screen.findByRole('button', { name: 'Go to Vedette now' })
    expect(go).toBeEnabled()
    expect(go).toHaveAccessibleDescription('The data keeps loading in the background. Findings appear as it arrives.')
    expect(screen.queryByRole('button', { name: 'Start using Vedette' })).toBeNull()
    // the button comes before the Spamhaus DROP switch, so a long panel never hides the way on
    expect(go.compareDocumentPosition(screen.getByRole('switch')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    ready = true
    expect(await screen.findByRole('button', { name: 'Start using Vedette' }, { timeout: 15000 })).toBeEnabled()
    await u.click(screen.getByRole('button', { name: 'Start using Vedette' }))
    await screen.findByRole('heading', { level: 1, name: /^Today/ })
  })

  it('a double-click on Continue moves one step and never finishes setup; a repeated click on Finish setup does not submit', async () => {
    const u = user()
    let posts = 0
    const seen = ({ request }: { request: Request }) => { if (request.method === 'POST' && new URL(request.url).pathname.endsWith('/core/setup')) posts++ }
    server.events.on('request:start', seen)
    try {
      renderApp('/setup', { role: null, setupComplete: false })
      await acceptTerms(u)
      await u.type(await screen.findByLabelText('Setup code'), MOCK_SETUP_CODE)
      await u.type(screen.getByLabelText('Organization name'), 'XYZ Company')
      await u.type(screen.getByLabelText('Admin name'), 'Nam')
      await u.type(screen.getByLabelText('Sign-in email'), 'nam@xyz.vn')
      await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
      await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
      await u.dblClick(screen.getByRole('button', { name: 'Continue' }))
      // one step only: Network (its first row is prefilled with the box's network, so a second submit would pass)
      expect(await screen.findByRole('heading', { level: 2, name: 'Network to watch' })).toBeInTheDocument()
      await u.dblClick(screen.getByRole('button', { name: 'Continue' }))
      expect(await screen.findByRole('heading', { level: 2, name: 'Choose a module bundle' })).toBeInTheDocument()
      // the second click of a double-click (the browser counts it in `detail`, whatever button is now under the pointer) does not submit
      fireEvent.click(screen.getByRole('button', { name: 'Finish setup' }), { detail: 2 })
      fireEvent.click(screen.getByRole('button', { name: 'Finish setup' }), { detail: 3 })
      await act(async () => {})
      expect(posts).toBe(0)
      expect(orgStore.get().setup_complete).toBe(false)
      expect(screen.getByRole('heading', { level: 2, name: 'Choose a module bundle' })).toBeInTheDocument()
      // a single click finishes; Finish and Back are off while it saves, so it cannot be sent twice
      await u.click(screen.getByRole('button', { name: 'Finish setup' }))
      await u.click(await screen.findByRole('button', { name: 'Skip for now' })) // the optional last step
      await u.click(await screen.findByRole('button', { name: /^(Go to Vedette now|Start using Vedette)$/ })) // Load data: the first load goes on in the background
      await screen.findByRole('heading', { level: 1, name: /^Today/ }) // Home is shown (its loading heading is replaced once its data arrives, so the element itself is not kept)
      expect(posts).toBe(1)
    } finally { server.events.removeListener('request:start', seen) }
  })

  it('Finish setup and Back are disabled while finishing', async () => {
    const u = user()
    let release!: () => void
    const gate = new Promise<void>((r) => { release = r })
    server.use(http.post('*/api/v1/core/setup', async () => { await gate; return HttpResponse.json({ error: { code: 'internal', message: 'Something failed on the box.' } }, { status: 500 }) }))
    renderApp('/setup', { role: null, setupComplete: false })
    await acceptTerms(u)
    await u.type(await screen.findByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.type(screen.getByLabelText('Organization name'), 'XYZ Company')
    await u.type(screen.getByLabelText('Admin name'), 'Nam')
    await u.type(screen.getByLabelText('Sign-in email'), 'nam@xyz.vn')
    await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
    await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('button', { name: 'Finish setup' }))
    // busy (docs/UI.md §8): the button says what it is doing and cannot be pressed again
    const finishing = await screen.findByRole('button', { name: 'Setting up…' })
    expect(finishing).toBeDisabled()
    expect(finishing).toHaveAttribute('aria-busy', 'true')
    expect(screen.getByRole('button', { name: 'Back' })).toBeDisabled()
    release()
    // a failure gives the buttons back, with the box's sentence
    expect(await screen.findByText('Something failed on the box.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Finish setup' })).toBeEnabled()
    expect(screen.getByRole('button', { name: 'Back' })).toBeEnabled()
  })

  it('ranges the box refuses on Finish send you back to the Network step with its sentence under the list', async () => {
    const u = user()
    renderApp('/setup', { role: null, setupComplete: false })
    await acceptTerms(u)
    await u.type(await screen.findByLabelText('Setup code'), MOCK_SETUP_CODE)
    await u.type(screen.getByLabelText('Organization name'), 'XYZ Company')
    await u.type(screen.getByLabelText('Admin name'), 'Nam')
    await u.type(screen.getByLabelText('Sign-in email'), 'nam@xyz.vn')
    await u.type(screen.getByLabelText('Password'), 'mot-cau-mat-khau-dai')
    await u.type(screen.getByLabelText('Repeat password'), 'mot-cau-mat-khau-dai')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.clear(await screen.findByLabelText('Range 1'))
    await u.type(screen.getByLabelText('Range 1'), '10.142.0.0/16') // overlaps row 2: only the box checks that (overlap_range)
    await u.click(screen.getByRole('button', { name: 'Add range' }))
    await u.type(screen.getByLabelText('Range 2'), '10.142.0.0/24')
    await u.click(screen.getByRole('button', { name: 'Continue' }))
    await u.click(await screen.findByRole('button', { name: 'Finish setup' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'Network to watch' })).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent(/Range 10.142.0.0\/16 overlaps 10.142.0.0\/24/)
    expect(screen.getByLabelText('Range 2')).toHaveValue('10.142.0.0/24') // what was typed is kept
    expect(orgStore.get().setup_complete).toBe(false)
  })

  it('setup code API: the code is judged before every other field and never needed for the sample path', async () => {
    orgStore.update((o) => ({ ...o, setup_complete: false }))
    const post = (b: object) => fetch(`${location.origin}/api/v1/core/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) })
    for (const body of [{}, { setup_code: '' }, { setup_code: 'wrong' }, { setup_code: 'wrong', org: '' }]) {
      const r = await post(body)
      expect(r.status).toBe(403)
      expect(((await r.json()) as { error: { code: string } }).error.code).toBe('invalid_setup_code')
    }
    // Then the terms of use, then the fields
    const unticked = await post({ setup_code: MOCK_SETUP_CODE, org: '' })
    expect(unticked.status).toBe(400)
    expect(((await unticked.json()) as { error: { code: string } }).error.code).toBe('terms_not_accepted')
    const bad = await post({ setup_code: MOCK_SETUP_CODE, accept_terms: true, org: '' })
    expect(((await bad.json()) as { error: { code: string } }).error.code).toBe('invalid_org')
    expect(orgStore.get().setup_complete).toBe(false)
  })

  it('sample data signs in the sample administrator at once', async () => {
    const u = user()
    renderApp('/setup', { role: null, setupComplete: false })
    await acceptTerms(u)
    await u.click(await screen.findByRole('button', { name: 'Use sample data' }))
    await screen.findByRole('heading', { level: 1, name: /^Today/ }) // Home is shown (its loading heading is replaced once its data arrives, so the element itself is not kept)
    expect(orgStore.get().setup_complete).toBe(true)
    expect(usersStore.get().find((x) => x.id === sessionStore.get().userId)?.email).toBe('admin@acme.example')
  })

  it('the release build (VITE_API_MOCK=off) shows no Use sample data in setup', async () => {
    vi.stubEnv('VITE_API_MOCK', 'off')
    try {
      renderApp('/setup', { role: null, setupComplete: false })
      await screen.findByRole('heading', { level: 1 })
      expect(screen.queryByRole('button', { name: 'Use sample data' })).not.toBeInTheDocument()
    } finally { vi.unstubAllEnvs() }
  })

  it('the LAN range typed in setup is stored where Scans › Scan policy keeps ranges, and the commitment with it', async () => {
    orgStore.update((o) => ({ ...o, setup_complete: false }))
    const res = await fetch(`${location.origin}/api/v1/core/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ setup_code: MOCK_SETUP_CODE, accept_terms: true, org: 'ABC Company', admin: { name: 'Lan', email: 'lan@abc.vn', password: 'mat-khau-dai-123' }, lan: ['10.142.0.0/24', '10.1.0.0/16'], bundle: 'smb', commitment: true }) })
    expect(res.status).toBe(200)
    const st = (await (await fetch(`${location.origin}/api/v1/inventory/settings`)).json()) as { lan_ranges: string[]; scope_confirmed_at: string | null; scope_confirmed_by: string | null }
    expect(st.lan_ranges).toEqual(['10.142.0.0/24', '10.1.0.0/16'])
    expect(st).toMatchObject({ scope_confirmed_by: 'lan@abc.vn' })
    expect(st.scope_confirmed_at).not.toBeNull()
    const scan = (await (await fetch(`${location.origin}/api/v1/scans/config`)).json()) as { scope: { networks: string[] } }
    expect(scan.scope.networks).toEqual(['10.142.0.0/24', '10.1.0.0/16'])
  })

  it('setup takes a network in the RFC 6598 shared address space (100.64/10) and refuses the rest of 100/8, with the backend sentence', async () => {
    orgStore.update((o) => ({ ...o, setup_complete: false }))
    const body = (lan: string[]) => JSON.stringify({ setup_code: MOCK_SETUP_CODE, accept_terms: true, org: 'ABC Company', admin: { name: 'Lan', email: 'lan@abc.vn', password: 'mat-khau-dai-123' }, lan, bundle: 'smb', commitment: true })
    const pub = await fetch(`${location.origin}/api/v1/core/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: body(['100.128.0.0/24']) })
    expect(pub.status).toBe(400)
    expect(((await pub.json()) as { error: { code: string; message: string } }).error).toEqual(expect.objectContaining({ code: 'public_range', message: '100.128.0.0/24 is not a private range (10.x, 172.16-31.x, 192.168.x, 100.64-127.x). Add public addresses later under External exposure.' }))
    const res = await fetch(`${location.origin}/api/v1/core/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: body(['100.66.254.0/24']) })
    expect(res.status).toBe(200)
    const st = (await (await fetch(`${location.origin}/api/v1/inventory/settings`)).json()) as { lan_ranges: string[] }
    expect(st.lan_ranges).toEqual(['100.66.254.0/24'])
  })

  it('setup refuses overlapping LAN ranges like Scans › Scan policy does, and nothing is set up (#350)', async () => {
    orgStore.update((o) => ({ ...o, setup_complete: false }))
    const res = await fetch(`${location.origin}/api/v1/core/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ setup_code: MOCK_SETUP_CODE, accept_terms: true, org: 'ABC Company', admin: { name: 'Lan', email: 'lan@abc.vn', password: 'mat-khau-dai-123' }, lan: ['10.142.0.0/16', '10.142.0.0/24'], bundle: 'smb', commitment: true }) })
    expect(res.status).toBe(400)
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe('overlap_range')
    expect(orgStore.get().setup_complete).toBe(false)
    const same = await fetch(`${location.origin}/api/v1/core/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ setup_code: MOCK_SETUP_CODE, accept_terms: true, org: 'ABC Company', admin: { name: 'Lan', email: 'lan@abc.vn', password: 'mat-khau-dai-123' }, lan: ['10.142.0.0/24', '10.142.0.7/24'], bundle: 'smb', commitment: true }) })
    expect(same.status).toBe(200) // the same network written twice is not an overlap
  })

  it('setup writes the same audit rows as the backend, oldest first: the administrator, the sign-in, the setup', async () => {
    orgStore.update((o) => ({ ...o, setup_complete: false }))
    const res = await fetch(`${location.origin}/api/v1/core/setup`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ setup_code: MOCK_SETUP_CODE, accept_terms: true, org: 'ABC Company', admin: { name: 'Lan', email: 'lan@abc.vn', password: 'mat-khau-dai-123' }, lan: ['10.142.0.0/24'], bundle: 'smb', commitment: true }) })
    expect(res.status).toBe(200)
    const rows = [...auditStore.get()].reverse()
    expect(rows.map((r) => [r.user, r.action, r.target])).toEqual([
      ['lan@abc.vn', 'user.create', 'lan@abc.vn'],
      ['lan@abc.vn', 'auth.login', 'lan@abc.vn'],
      ['lan@abc.vn', 'core.setup', 'ABC Company'],
      ['lan@abc.vn', 'core.terms_accept', `version ${TERMS_VERSION}`],
    ])
  })

  it('a box not set up never asks /me (its 401 would be logged by the browser) and step 1 (terms) has no Back', async () => {
    const asked: string[] = []
    const seen = ({ request }: { request: Request }) => { asked.push(new URL(request.url).pathname) }
    server.events.on('request:start', seen)
    try {
      renderApp('/', { role: null, setupComplete: false })
      expect(await screen.findByRole('checkbox', { name: AGREE })).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Back' })).toBeNull()
      expect(screen.getByRole('button', { name: 'Continue' })).toBeInTheDocument()
      expect(asked.some((p) => p.endsWith('/me'))).toBe(false)
    } finally { server.events.removeListener('request:start', seen) }
  })

  it('once set up, /setup redirects to sign-in', async () => {
    renderApp('/setup', { role: null })
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument()
  })
})

describe('core: Settings frame and roles', () => {
  it('/settings redirects to the first section, a11y clean', async () => {
    renderApp('/settings')
    expect(await screen.findByRole('heading', { level: 1, name: 'General' })).toBeInTheDocument()
    const nav = screen.getByRole('navigation', { name: 'Settings sections' })
    for (const n of ['General', 'Modules', 'Users', 'Connections', 'System log', 'Updates', 'Privacy', 'MCP server', 'Data and backups', 'System health']) expect(within(nav).getByRole('link', { name: n })).toBeInTheDocument()
    // five labelled groups
    expect(within(nav).getAllByRole('group').map((g) => g.getAttribute('aria-labelledby'))).toEqual(['settings-group-organization', 'settings-group-detection', 'settings-group-alerts', 'settings-group-integrations', 'settings-group-system'])
    await expectNoA11yViolations()
  })

  it('view only: the menu hides sections that need an admin, a direct URL says a permission is needed', async () => {
    renderApp('/settings/users', { role: 'viewer' })
    expect(await screen.findByText('Users needs a higher role')).toBeInTheDocument()
    const nav = screen.getByRole('navigation', { name: 'Settings sections' })
    expect(within(nav).queryByRole('link', { name: 'User' })).toBeNull()
    expect(within(nav).getByRole('link', { name: 'Privacy' })).toBeInTheDocument()
  })

  it('view only: the General section is read-only, the Save button is off with a reason', async () => {
    renderApp('/settings/general', { role: 'viewer' })
    expect(await screen.findByRole('textbox', { name: 'Organization name' })).toBeDisabled()
    expect(screen.getByRole('note')).toHaveTextContent('Changing it needs the Admin role')
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull() // the save bar shows only while a form has changes
  })

  it('a section that does not exist: a friendly message', async () => {
    renderApp('/settings/khong-co')
    expect(await screen.findByText('No such settings section')).toBeInTheDocument()
  })

  it('My account is its own page (user menu), not a Settings section; the old /settings/account lands on it with its anchor (S-CORE-3)', async () => {
    renderApp('/settings/account?tab=sign-in#two-step')
    expect(await screen.findByRole('heading', { level: 1, name: 'My account' })).toBeInTheDocument()
    expect(screen.queryByRole('navigation', { name: 'Settings sections' })).toBeNull()
    expect(await screen.findByRole('heading', { name: 'Password' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Two-step sign-in' })).toBeInTheDocument()
  })

  it('the settings search filters the groups by words people use and Enter opens the first match', async () => {
    const u = user()
    renderApp('/settings/general')
    const box = await screen.findByRole('searchbox', { name: 'Search settings' })
    const nav = screen.getByRole('navigation', { name: 'Settings sections' })
    await u.type(box, 'zzzz')
    expect(await screen.findByText('No settings match "zzzz".')).toBeInTheDocument()
    await u.clear(box)
    await u.type(box, 'restore')
    expect(within(nav).getAllByRole('link').map((a) => a.textContent)).toEqual(['Data and backups'])
    await u.type(box, '{Enter}')
    expect(await screen.findByRole('heading', { level: 1, name: 'Data and backups' })).toBeInTheDocument()
  })

  it('saves the general settings and writes the audit log', async () => {
    const u = user()
    renderApp('/settings/general')
    const name = await screen.findByRole('textbox', { name: 'Organization name' })
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull()
    await u.clear(name)
    await u.type(name, 'New Company')
    expect(screen.getByText('Unsaved changes')).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Saved')).toBeInTheDocument()
    expect(orgStore.get().name).toBe('New Company')
    expect(auditStore.get()[0]!.action).toBe('core.general')
  })

  it('says whether the operating system of the box uses the zone too, and why not', async () => {
    renderApp('/settings/general')
    expect(await screen.findByText(/The operating system of the box uses this time zone too/)).toBeInTheDocument()
    cleanup()
    server.use(http.get('*/api/v1/core/general', () => HttpResponse.json({ name: 'Acme', timezone: 'Europe/Paris', os_time_zone: { state: 'failed', zone: 'Asia/Ho_Chi_Minh', message: 'The operating system does not know this time zone. Choose another name for it from the list.' } })))
    renderApp('/settings/general')
    const failed = await screen.findByText(/could not be set\. The operating system does not know this time zone/)
    expect(failed).toHaveAttribute('data-state', 'failed')
    cleanup()
    server.use(http.get('*/api/v1/core/general', () => HttpResponse.json({ name: 'Acme', timezone: 'Europe/Berlin', os_time_zone: { state: 'pending', zone: 'Etc/UTC', message: 'The system helper is busy or not answering. Vedette sets the operating system\'s time zone as soon as it can.' } })))
    renderApp('/settings/general')
    expect(await screen.findByText(/still uses Etc\/UTC\. The system helper is busy/)).toBeInTheDocument()
  })

  it('an API error shows a message and a retry button', async () => {
    server.use(http.get('*/api/v1/core/general', () => HttpResponse.json({ error: { code: 'x', message: 'The settings server is not responding.' } }, { status: 503 })))
    renderApp('/settings/general')
    expect(await screen.findByText('The settings server is not responding.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })
})

describe('core: module (S-CORE-1)', () => {
  it('turning on a module with missing dependencies: the "turn on together" dialog', async () => {
    const u = user()
    setModule('scan', false)
    renderApp('/settings/modules')
    await u.click(await screen.findByRole('switch', { name: 'Turn on module Credentialed scan' }))
    const dlg = await screen.findByRole('dialog', { name: 'Turn on the required modules too?' })
    expect(within(dlg).getByText('Safe checks')).toBeInTheDocument()
    expect(modulesStore.get().find((m) => m.id === 'scan-credentialed')!.enabled).toBe(false)
    await u.click(within(dlg).getByRole('button', { name: 'Turn on together' }))
    await waitFor(() => expect(modulesStore.get().find((m) => m.id === 'scan-credentialed')!.enabled).toBe(true))
    expect(modulesStore.get().find((m) => m.id === 'scan')!.enabled).toBe(true)
  })

  it('v1 does not list the credentialed scan, which has no backend in this build', async () => {
    credFlag.CREDENTIALED_IN_UI = false
    try {
      renderApp('/settings/modules')
      expect(await screen.findByRole('switch', { name: /module Safe checks$/ })).toBeInTheDocument()
      expect(screen.queryByText('Credentialed scan')).toBeNull()
      expect(screen.getByRole('heading', { level: 1 }).closest('header')).toHaveTextContent(`of ${modulesStore.get().length - 1} modules`)
    } finally { credFlag.CREDENTIALED_IN_UI = true }
  })

  it('turning off a module: lists the affected modules and says the data is kept', async () => {
    const u = user()
    renderApp('/settings/modules')
    await u.click(await screen.findByRole('switch', { name: 'Turn off module Inventory' }))
    const dlg = await screen.findByRole('dialog', { name: 'Turn off Inventory?' })
    expect(within(dlg).getByText(/The module's data is kept/)).toBeInTheDocument()
    expect(within(dlg).getByText('Network listener')).toBeInTheDocument()
    await u.click(within(dlg).getByRole('button', { name: 'Turn off' }))
    await waitFor(() => expect(modulesStore.get().find((m) => m.id === 'inventory')!.enabled).toBe(false))
    expect(assetsStore.get().length).toBeGreaterThan(0)
  })

  it('a view-only role cannot switch modules, core modules are locked', async () => {
    renderApp('/settings/modules', { role: 'viewer' })
    expect(await screen.findByRole('switch', { name: 'Turn off module Inventory' })).toBeDisabled()
    expect(screen.queryByRole('switch', { name: 'Turn off module Core' })).toBeNull() // core has no switch, only "Always on"
    expect(screen.getByText('Always on')).toBeInTheDocument()
    await expectNoA11yViolations()
  })
})

describe('core: privacy (S-CORE-4)', () => {
  it('flow 1 lists the host of a custom feed that is on, host only, read from /feeds/sources', async () => {
    const f = { id: 'cf-1', builtin: false, name: 'Partner list', kind: 'ioc', format: 'json', url: 'https://intel.partner.example:8443/feed.json?token=s3cret', default_url: null, enabled: true, interval_hours: 24, auth: { type: 'none' }, parser: null, last_fetch: null, records: null, status: 'never', error: null, license: null, answered_by: null }
    server.use(http.get('*/api/v1/feeds/sources', () => HttpResponse.json({ items: [f] })))
    renderApp('/settings/privacy')
    await screen.findByRole('table', { name: 'Data flows that leave the box' })
    expect((await screen.findAllByText('Your own feeds right now: intel.partner.example.')).length).toBeGreaterThan(0)
    expect(document.body.textContent).not.toContain('s3cret')
  })
  it('shows all 15 flows; the anonymous signal says "not sent", no switch, no payload', async () => {
    renderApp('/settings/privacy')
    const table = await screen.findByRole('table', { name: 'Data flows that leave the box' })
    expect(within(table).getAllByRole('row')).toHaveLength(16)
    for (const n of ['MCP server, read by tools you connect', 'Pull feeds directly from their sources', 'Anonymous signal', 'Check with AI', 'Notifications', 'Update check', 'Forwarding to a SIEM', 'News about a CVE', 'External exposure', 'Time sync', 'Single sign-on', 'Connections you add', 'Shared research']) expect(within(table).getAllByText(new RegExp(n)).length).toBeGreaterThan(0)
    expect(screen.queryByRole('switch', { name: 'Send anonymous signal' })).toBeNull()
    expect(document.querySelector('pre code')).toBeNull()
    expect(screen.getByText(/Anonymous signal: not sent\. The box sends no usage counts and no device or finding data to the Vedette project\./)).toBeInTheDocument()
    const row = within(table).getByText(/2\. Anonymous signal/).closest('tr')!
    expect(within(row).getAllByText('Not sent').length).toBeGreaterThan(0)
    expect(document.body.textContent).not.toMatch(/\bIDS\b|ids_matches/i) // there is no IDS on the box
    await expectNoA11yViolations()
  })

  it('shared research: no relay means nothing is sent, the example shows every field, and an administrator sets the relay in a dialog (flow 17)', async () => {
    builtInRelayStore.set({ url: '' })
    const user = userEvent.setup()
    renderApp('/settings/privacy')
    const section = (await screen.findByRole('heading', { name: 'Shared research' })).closest('section')!
    expect(within(section).getByTestId('community-relay')).toHaveTextContent('No relay configured yet: nothing is sent.')
    expect(within(section).getByTestId('community-last')).toHaveTextContent('No relay configured yet, so nothing has been sent.')
    expect(within(section).getByRole('switch', { name: /Share researched product facts/ })).toBeChecked()
    expect(within(section).getByTestId('community-example').textContent).toContain('"scope": "range"')
    await user.click(within(section).getByRole('button', { name: 'Set relay address' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Relay address'), 'http://10.0.0.5')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    expect(await within(dialog).findByText(/must be an https address on a public name/)).toBeInTheDocument()
    await user.clear(within(dialog).getByLabelText('Relay address'))
    await user.type(within(dialog).getByLabelText('Relay address'), 'https://relay.example.org/')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(within(section).getByTestId('community-relay')).toHaveTextContent('https://relay.example.org'))
    expect(within(section).getByTestId('community-last')).toHaveTextContent(/Last sent .*12 items, 11 accepted, 1 rejected/)
  })

  it('the anonymous signal cannot be turned on: 400 telemetry_unavailable, and it reads as off', async () => {
    renderApp('/settings/privacy')
    await screen.findByRole('heading', { level: 1 })
    const on = await fetch(`${location.origin}/api/v1/core/privacy`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ telemetry: true }) })
    expect(on.status).toBe(400)
    expect(((await on.json()) as { error: { code: string } }).error.code).toBe('telemetry_unavailable')
    const off = await fetch(`${location.origin}/api/v1/core/privacy`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ telemetry: false }) })
    expect(off.status).toBe(200)
    const got = (await (await fetch(`${location.origin}/api/v1/core/privacy`)).json()) as { telemetry: { enabled: boolean } }
    expect(got.telemetry.enabled).toBe(false)
  })

  it.each([true, false])('the page header never says a signal is sent, whatever telemetry.enabled is (%s)', async (enabled) => {
    await fetch(`${location.origin}/api/v1/core/privacy`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ telemetry: enabled }) }) // true is refused (400): the title does not depend on it
    renderApp('/settings/privacy')
    const h1 = await screen.findByRole('heading', { level: 1, name: 'Privacy' })
    expect(h1.closest('header')!.textContent).not.toMatch(/sends an anonymous signal/i)
    expect(screen.queryByRole('switch', { name: 'Send anonymous signal' })).toBeNull()
    expect(screen.queryByText(/Sending every hour/)).toBeNull()
  })

  it('says what the box keeps about people from the logs, and that the AI model reads log lines', async () => {
    renderApp('/settings/privacy')
    const table = await screen.findByRole('table', { name: 'Data flows that leave the box' })
    expect(within(table).getByText('What each job needs, log lines included, to your provider with your key.')).toBeInTheDocument()
    expect(await screen.findByText('What the box keeps about people.')).toBeInTheDocument()
  })

  it('flows 8 and 9 follow the module state', async () => {
    setModule('exposure', false)
    renderApp('/settings/privacy')
    const table = await screen.findByRole('table', { name: 'Data flows that leave the box' })
    const row = within(table).getByText(/9\. External exposure/).closest('tr')!
    expect(within(row).getByText('Off')).toBeInTheDocument()
  })

  it('a view-only role can view but the update check switch is off', async () => {
    renderApp('/settings/privacy', { role: 'viewer' })
    expect(await screen.findByRole('switch', { name: 'Automatic update check' })).toBeDisabled()
  })
})

describe('core: data', () => {
  it('restore a backup on the box: needs "I understand", the current data is kept as Before restore', async () => {
    const u = user()
    renderApp('/settings/data')
    const before = await screen.findAllByRole('button', { name: 'Restore' })
    const preBefore = screen.getAllByText('Before restore').length
    await u.click(before[0]!)
    const dlg = await screen.findByRole('dialog', { name: /Restore the backup from/ })
    within(dlg).getByText(/Everything written since then is replaced/)
    within(dlg).getByText(/keeps a copy of the data it has now/)
    const confirm = within(dlg).getByRole('button', { name: 'Restore' })
    expect(confirm).toBeDisabled()
    within(dlg).getByText(/keeps the last 3 Before restore copies/)
    within(dlg).getByText(/so the oldest Before restore copy, from/)
    await u.click(within(dlg).getByLabelText(/I understand/))
    expect(confirm).toBeDisabled()
    await u.type(within(dlg).getByLabelText('Your current password'), 'wrong')
    await u.click(confirm)
    await within(dlg).findByText(/Wrong password/)
    await u.clear(within(dlg).getByLabelText('Your current password'))
    await u.type(within(dlg).getByLabelText('Your current password'), 'vedette-demo')
    await u.click(confirm)
    await screen.findByText(/The data from before the restore is kept as a backup/)
    await waitFor(() => expect(screen.getAllByText('Before restore')).toHaveLength(preBefore + 1))
    expect(await screen.findAllByRole('button', { name: 'Restore' })).toHaveLength(before.length + 1)
  })

  it('Download backup says what the file holds and that a copy stays on the box; the new Manual row shows without a reload', async () => {
    const u = user()
    const url = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:x')
    const revoke = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {})
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    try {
      renderApp('/settings/data')
      expect(await screen.findByText(/keeps it on this box \(listed below as Manual\)/)).toBeInTheDocument()
      // what "Decryption key: Not included" means, and what a restore on another box loses
      expect(await screen.findByText('Decryption key: every backup restores whole on this box; it matters only on another box.')).toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'About Decryption key' })).toHaveAccessibleDescription(/On another box, .*users with two-step sign-in cannot sign in/)
      const manual = (await screen.findAllByText('Manual')).length
      await u.click(screen.getByRole('button', { name: 'Download backup' }))
      const dlg = await screen.findByRole('dialog', { name: 'Download backup' })
      // without a password the dialog says plainly what the unencrypted file holds
      await u.click(within(dlg).getByLabelText('Protect the file with a password (recommended)'))
      expect(within(dlg).getByText('Without a password the file is not encrypted')).toBeInTheDocument()
      expect(within(dlg).getByText(/^It holds every device, finding and log line, .* password hashes/)).toBeInTheDocument()
      expect(within(dlg).getByText(/On a new box those secrets are lost and two-step users cannot sign in/)).toBeInTheDocument()
      expect(within(dlg).queryByText(/The password also protects the decryption key/)).toBeNull()
      await u.click(within(dlg).getByRole('button', { name: 'Download' }))
      expect(await screen.findByText(/^Downloaded vedette-backup-\d{4}-\d\d-\d\d-\d{4}\.tar\.gz\. A copy stays on this box/)).toBeInTheDocument()
      expect(screen.queryByRole('dialog')).toBeNull()
      await waitFor(() => expect(screen.getAllByText('Manual')).toHaveLength(manual + 1))
    } finally { url.mockRestore(); revoke.mockRestore(); click.mockRestore() }
  })

  it('Download backup with a password: on by default, checked twice before anything is asked, sent in the body, saved as .tar.gz.age', async () => {
    const u = user()
    const url = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:x')
    const revoke = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => {})
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
    const sent: { method: string; url: string; body: string }[] = []
    server.events.on('request:start', ({ request }) => {
      if (request.url.includes('/core/data/backup') && !request.url.endsWith('/backups')) void request.clone().text().then((body) => sent.push({ method: request.method, url: request.url, body }))
    })
    try {
      renderApp('/settings/data')
      await u.click(await screen.findByRole('button', { name: 'Download backup' }))
      const dlg = await screen.findByRole('dialog', { name: 'Download backup' })
      expect(within(dlg).getByLabelText('Protect the file with a password (recommended)')).toBeChecked()
      expect(within(dlg).getByText('A lost password cannot be recovered')).toBeInTheDocument()
      // the password protects every saved secret too: the file carries the decryption key
      expect(within(dlg).getByText(/^The password also protects the decryption key, which the file carries: .*two-step sign-in come back, with no separate key file\.$/)).toBeInTheDocument()
      expect(within(dlg).getByText(/age -d/)).toBeInTheDocument()
      const download = within(dlg).getByRole('button', { name: 'Download' })
      await u.type(within(dlg).getByLabelText('Backup password'), 'too short')
      await u.click(download)
      expect(within(dlg).getByText('The backup password needs at least 12 characters.')).toBeInTheDocument()
      await u.clear(within(dlg).getByLabelText('Backup password'))
      await u.type(within(dlg).getByLabelText('Backup password'), 'river lamp orbit cactus')
      await u.type(within(dlg).getByLabelText('Type the password again'), 'river lamp orbit cactuz')
      await u.click(download)
      expect(within(dlg).getByText('The two passwords are not the same.')).toBeInTheDocument()
      expect(sent).toHaveLength(0) // nothing was asked of the box yet
      await u.clear(within(dlg).getByLabelText('Type the password again'))
      await u.type(within(dlg).getByLabelText('Type the password again'), 'river lamp orbit cactus')
      await u.click(download)
      expect(await screen.findByText(/^Downloaded vedette-backup-\d{4}-\d\d-\d\d-\d{4}\.tar\.gz\.age\. A copy stays on this box/)).toBeInTheDocument()
      await waitFor(() => expect(sent).toHaveLength(1))
      expect(sent[0]!.method).toBe('POST')
      expect(sent[0]!.url).not.toContain('cactus') // never in the address
      expect(JSON.parse(sent[0]!.body)).toEqual({ password: 'river lamp orbit cactus' })
    } finally { server.events.removeAllListeners(); url.mockRestore(); revoke.mockRestore(); click.mockRestore() }
  })

  it('Download backup: the box\'s refusal of a weak password is said next to the field, and the dialog stays open', async () => {
    const u = user()
    server.use(http.post('*/api/v1/core/data/backup', () => HttpResponse.json({ error: { code: 'weak_password', message: 'This password is too easy to guess.' } }, { status: 400 })))
    renderApp('/settings/data')
    await u.click(await screen.findByRole('button', { name: 'Download backup' }))
    const dlg = await screen.findByRole('dialog', { name: 'Download backup' })
    await u.type(within(dlg).getByLabelText('Backup password'), 'password1234')
    await u.type(within(dlg).getByLabelText('Type the password again'), 'password1234')
    await u.click(within(dlg).getByRole('button', { name: 'Download' }))
    expect(await within(dlg).findByText('This password is too easy to guess.')).toBeInTheDocument()
    expect(within(dlg).getByLabelText('Backup password')).toHaveAttribute('aria-invalid', 'true')
  })

  it('the restore dialog says in its body that a copy is kept first, that the audit log goes back and that the traps restart', async () => {
    const u = user()
    renderApp('/settings/data')
    await u.click((await screen.findAllByRole('button', { name: 'Restore' }))[0]!)
    const dlg = await screen.findByRole('dialog', { name: /Restore the backup from/ })
    // in the body, not behind "More about this"
    expect(within(dlg).getByRole('list')).toHaveTextContent(/keeps a copy of the data it has now.*The audit log goes back too/)
    expect(within(dlg).getByRole('list')).toHaveTextContent(/the traps stop for about a minute/)
  })

  it('restore without confirm_data_loss: 409 confirm_required, nothing changes', async () => {
    renderApp('/settings/data')
    await screen.findAllByRole('button', { name: 'Restore' })
    const r = await fetch(`${location.origin}/api/v1/core/data/backups`).then((x) => x.json()) as { backups: { id: string }[] }
    const res = await fetch(`${location.origin}/api/v1/core/data/restore`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ backup_id: r.backups[0]!.id }) })
    expect(res.status).toBe(409)
    expect((await res.json() as { error: { code: string } }).error.code).toBe('confirm_required')
  })

  it('delete all data: type the exact name, the box returns to the not-set-up state', async () => {
    const u = user()
    const spy = vi.spyOn(nav, 'toSetup').mockImplementation(() => {})
    renderApp('/settings/data')
    await u.click(await screen.findByRole('button', { name: 'Delete all data' }))
    const dlg = await screen.findByRole('dialog', { name: 'Delete all data on the box?' })
    const confirm = within(dlg).getByRole('button', { name: 'Delete everything' })
    expect(confirm).toBeDisabled()
    await u.type(within(dlg).getByLabelText(/Type the organization name/), 'Sample')
    expect(confirm).toBeDisabled()
    await u.type(within(dlg).getByLabelText(/Type the organization name/), ' Company')
    expect(confirm).toBeDisabled() // the password is needed too
    expect(within(dlg).queryByLabelText('Two-step code')).toBeNull() // no two-step on this account
    await u.type(within(dlg).getByLabelText('Your current password'), 'vedette-demo')
    expect(confirm).toBeEnabled()
    // what is deleted and what is kept, said exactly
    expect(within(dlg).getByText(/Deleted: all data, users and backups.*decryption key is replaced/)).toBeInTheDocument()
    expect(within(dlg).getByText(/Kept: the TLS certificate, the system journal.*network settings/)).toBeInTheDocument()
    await u.click(confirm)
    await u.click(within(await screen.findByRole('dialog', { name: 'All data deleted' })).getByRole('button', { name: 'Continue to setup' })) // the mock box has a honeypot: what stays is said before leaving
    await waitFor(() => expect(spy).toHaveBeenCalled())
    expect(orgStore.get().setup_complete).toBe(false)
    expect(sessionStore.get().userId).toBeNull()
    spy.mockRestore()
  })

  it('a wrong password is refused, 5 wrong attempts are blocked, nothing is deleted', async () => {
    const u = user()
    const spy = vi.spyOn(nav, 'toSetup').mockImplementation(() => {})
    renderApp('/settings/data')
    await u.click(await screen.findByRole('button', { name: 'Delete all data' }))
    const dlg = await screen.findByRole('dialog', { name: 'Delete all data on the box?' })
    await u.type(within(dlg).getByLabelText(/Type the organization name/), 'Sample Company')
    await u.type(within(dlg).getByLabelText('Your current password'), 'not-the-password')
    await u.click(within(dlg).getByRole('button', { name: 'Delete everything' }))
    expect(await within(dlg).findByText(/The password is needed to delete all data/)).toBeInTheDocument()
    for (let i = 0; i < 4; i++) await u.click(within(dlg).getByRole('button', { name: 'Delete everything' }))
    await u.clear(within(dlg).getByLabelText('Your current password'))
    await u.type(within(dlg).getByLabelText('Your current password'), 'vedette-demo') // the right one, but the limit is reached
    await u.click(within(dlg).getByRole('button', { name: 'Delete everything' }))
    expect(await within(dlg).findByText(/Too many tries/)).toBeInTheDocument()
    expect(spy).not.toHaveBeenCalled()
    expect(assetsStore.get().length).toBeGreaterThan(0)
    spy.mockRestore()
  })

  it('two-step: the code field appears, a missing or wrong code is refused, only the right code deletes', async () => {
    const u = user()
    const secret = newSecret()
    collection<Record<string, string>>('core_totp', () => ({})).update((s) => ({ ...s, 'u-admin': secret }))
    usersStore.update((l) => l.map((x) => (x.id === 'u-admin' ? { ...x, twofa: true, twofa_method: 'app' } : x)))
    const spy = vi.spyOn(nav, 'toSetup').mockImplementation(() => {})
    renderApp('/settings/data')
    await u.click(await screen.findByRole('button', { name: 'Delete all data' }))
    const dlg = await screen.findByRole('dialog', { name: 'Delete all data on the box?' })
    await u.type(within(dlg).getByLabelText(/Type the organization name/), 'Sample Company')
    await u.type(within(dlg).getByLabelText('Your current password'), 'vedette-demo')
    expect(within(dlg).getByText('The 6-digit code from your authenticator app.')).toBeInTheDocument()
    await u.click(within(dlg).getByRole('button', { name: 'Delete everything' }))
    expect(await within(dlg).findByText(/Enter the 6-digit code|Type the 6-digit code/)).toBeInTheDocument()
    await u.type(within(dlg).getByLabelText('Two-step code'), '000000')
    await u.click(within(dlg).getByRole('button', { name: 'Delete everything' }))
    expect(await within(dlg).findByText(/Wrong code/)).toBeInTheDocument()
    expect(spy).not.toHaveBeenCalled()
    await u.clear(within(dlg).getByLabelText('Two-step code'))
    await u.type(within(dlg).getByLabelText('Two-step code'), await totpAt(secret, Date.now()))
    await u.click(within(dlg).getByRole('button', { name: 'Delete everything' }))
    await u.click(within(await screen.findByRole('dialog', { name: 'All data deleted' })).getByRole('button', { name: 'Continue to setup' })) // the mock box has a honeypot: what stays is said before leaving
    await waitFor(() => expect(spy).toHaveBeenCalled())
    spy.mockRestore()
  })

  it('says plainly what could not be deleted (kept) before leaving the page', async () => {
    const u = user()
    const spy = vi.spyOn(nav, 'toSetup').mockImplementation(() => {})
    server.use(http.post(`${location.origin}/api/v1/core/data/purge`, () => HttpResponse.json({ ok: true, removed: {}, kept: ['host_backups'] })))
    renderApp('/settings/data')
    await u.click(await screen.findByRole('button', { name: 'Delete all data' }))
    const dlg = await screen.findByRole('dialog', { name: 'Delete all data on the box?' })
    await u.type(within(dlg).getByLabelText(/Type the organization name/), 'Sample Company')
    await u.type(within(dlg).getByLabelText('Your current password'), 'vedette-demo')
    await u.click(within(dlg).getByRole('button', { name: 'Delete everything' }))
    const done = await screen.findByRole('dialog', { name: 'All data deleted' })
    expect(within(done).getByText(/set up without the helper/)).toBeInTheDocument()

    await u.click(within(done).getByRole('button', { name: 'Continue to setup' }))
    expect(spy).toHaveBeenCalled()
    spy.mockRestore()
  })

  it('A13-4: after Delete all data the app is replaced by a restarting page that polls only /setup; once setup is open, what was not deleted stays until the administrator goes on', async () => {
    const u = user()
    const spy = vi.spyOn(nav, 'toSetup').mockImplementation(() => {})
    let setupOpen = false
    const calls: string[] = []
    server.events.on('request:start', ({ request }) => { calls.push(new URL(request.url).pathname) })
    server.use(http.get(`${location.origin}/api/v1/setup`, () => HttpResponse.json({ complete: !setupOpen, org: '', data_mode: 'clean' })))
    renderApp('/settings/data')
    await u.click(await screen.findByRole('button', { name: 'Delete all data' }))
    const dlg = await screen.findByRole('dialog', { name: 'Delete all data on the box?' })
    await u.type(within(dlg).getByLabelText(/Type the organization name/), 'Sample Company')
    await u.type(within(dlg).getByLabelText('Your current password'), 'vedette-demo')
    restartWait.firstMs = 0 // no real sleeping
    await u.click(within(dlg).getByRole('button', { name: 'Delete everything' }))
    await screen.findByRole('dialog', { name: 'All data deleted' }) // the mock box has a honeypot: what stays is said on the waiting page
    expect(await screen.findByText(/deleting your data and restarting/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Delete all data' })).not.toBeInTheDocument()
    const polls = () => calls.slice(calls.indexOf('/api/v1/core/data/purge') + 1).filter((p) => p.endsWith('/setup'))
    await waitFor(() => expect(polls().length).toBeGreaterThan(0)) // polls: still up, setup not open
    expect(spy).not.toHaveBeenCalled()
    setupOpen = true
    // what was not deleted stays in view once the box is back: the administrator moves on after reading it
    expect(await screen.findByText('The box is back and first-run setup is open.')).toBeInTheDocument()
    expect(screen.getByRole('dialog', { name: 'All data deleted' })).toBeInTheDocument()
    expect(spy).not.toHaveBeenCalled()
    await u.click(screen.getByRole('button', { name: 'Continue to setup' }))
    expect(spy).toHaveBeenCalledTimes(1)
    const after = calls.slice(calls.indexOf('/api/v1/core/data/purge') + 1)
    expect(after.filter((p) => !p.endsWith('/setup'))).toEqual([])
    server.events.removeAllListeners()
    restartWait.firstMs = 1000
    spy.mockRestore()
  })

  it('with nothing left behind, the restarting page moves to setup by itself once it is open', async () => {
    const u = user()
    const spy = vi.spyOn(nav, 'toSetup').mockImplementation(() => {})
    let setupOpen = false
    server.use(
      http.post(`${location.origin}/api/v1/core/data/purge`, () => HttpResponse.json({ ok: true, removed: [], kept: [] })),
      http.get(`${location.origin}/api/v1/setup`, () => HttpResponse.json({ complete: !setupOpen, org: '', data_mode: 'clean' })),
    )
    renderApp('/settings/data')
    await u.click(await screen.findByRole('button', { name: 'Delete all data' }))
    const dlg = await screen.findByRole('dialog', { name: 'Delete all data on the box?' })
    await u.type(within(dlg).getByLabelText(/Type the organization name/), 'Sample Company')
    await u.type(within(dlg).getByLabelText('Your current password'), 'vedette-demo')
    restartWait.firstMs = 0
    await u.click(within(dlg).getByRole('button', { name: 'Delete everything' }))
    expect(await screen.findByText(/deleting your data and restarting/)).toBeInTheDocument()
    expect(screen.queryByRole('dialog', { name: 'All data deleted' })).toBeNull()
    setupOpen = true
    await waitFor(() => expect(spy).toHaveBeenCalledTimes(1))
    restartWait.firstMs = 1000
    spy.mockRestore()
  })

  it('the server refuses when the name does not match', async () => {
    renderApp('/settings/data')
    await screen.findByRole('button', { name: 'Delete all data' })
    const res = await fetch(`${location.origin}/api/v1/core/data/purge`, { method: 'POST', body: JSON.stringify({ confirm: 'sai', password: 'vedette-demo' }) })
    expect(res.status).toBe(400)
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe('confirm_mismatch')
    expect(assetsStore.get().length).toBeGreaterThan(0)
  })

  it('the release build (VITE_API_MOCK=off) does not offer to restore sample data a real box does not have (issue #244)', async () => {
    vi.stubEnv('VITE_API_MOCK', 'off')
    // a release build asks /me only when the box's readable CSRF cookie says a session exists
    document.cookie = '__Host-vedette_csrf=t; Path=/; Secure'
    try {
      renderApp('/settings/data')
      await screen.findByRole('button', { name: 'Download backup' })
      expect(screen.queryByRole('button', { name: 'Restore sample data' })).not.toBeInTheDocument()
      expect(screen.queryByText(/Trial build only/)).not.toBeInTheDocument()
    } finally { vi.unstubAllEnvs(); document.cookie = '__Host-vedette_csrf=; Path=/; Secure; Max-Age=0' }
  })

  it('restoring the sample data calls reset then reloads', async () => {
    const u = user()
    const spy = vi.spyOn(nav, 'reload').mockImplementation(() => {})
    renderApp('/settings/data')
    await u.click(await screen.findByRole('button', { name: 'Restore sample data' }))
    await u.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Restore and reload' }))
    expect(spy).toHaveBeenCalledTimes(1)
    spy.mockRestore()
  })

  it('a view-only role is blocked in the Data section', async () => {
    renderApp('/settings/data', { role: 'viewer' })
    expect(await screen.findByText('Data and backups needs a higher role')).toBeInTheDocument()
  })
})

describe('core: two-step sign-in', () => {
  it('right password but no code: the sign-in page asks for the code; a wrong code is refused; the right code gets in', async () => {
    const u = user()
    const secret = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
    localStorage.clear()
    // turn on 2FA with a fixed key through the mock's real API
    sessionStore.set({ userId: 'u-admin' })
    const st = (await (await fetch(`${location.origin}/api/v1/core/account/2fa/start`, { method: 'POST', body: JSON.stringify({ password: 'vedette-demo' }) })).json()) as { secret: string }
    const ok = await fetch(`${location.origin}/api/v1/core/account/2fa/confirm`, { method: 'POST', body: JSON.stringify({ code: await totpAt(st.secret, Date.now()) }) })
    expect(ok.status).toBe(200)
    expect(secret).toBeTruthy()
    renderApp('/login', { role: null })
    await u.type(await screen.findByLabelText('Email'), 'admin@acme.example')
    await u.type(screen.getByLabelText('Password'), 'vedette-demo')
    await u.click(screen.getByRole('button', { name: 'Sign in' }))
    const code = await screen.findByLabelText('6-digit code')
    expect(sessionStore.get().userId).toBeNull()
    await u.type(code, '000000')
    await u.click(screen.getByRole('button', { name: 'Verify' }))
    expect(await screen.findByText(/Wrong code/)).toBeInTheDocument()
    expect(sessionStore.get().userId).toBeNull()
    await u.clear(code)
    await u.type(code, await totpAt(st.secret, Date.now()))
    await u.click(screen.getByRole('button', { name: 'Verify' }))
    await screen.findByRole('heading', { level: 1, name: /^Today/ }) // Home is shown (its loading heading is replaced once its data arrives, so the element itself is not kept)
    expect(sessionStore.get().userId).toBe('u-admin')
  })

  it('API: a missing code is the code step (200, ok false, no session), a wrong code 400 invalid_code', async () => {
    usersStore.update((l) => l.map((x) => (x.id === 'u-op' ? { ...x, twofa: true } : x)))
    const login = (extra: object) => fetch(`${location.origin}/api/v1/auth/login`, { method: 'POST', body: JSON.stringify({ email: 'it@acme.example', password: 'vedette-demo', ...extra }) })
    const a = await login({})
    expect(a.status).toBe(200)
    expect(await a.json()).toEqual({ ok: false, twofa: { method: 'app' } })
    expect(sessionStore.get().userId).toBeNull()
    const b = await login({ code: '123456' })
    expect(b.status).toBe(400)
    expect(((await b.json()) as { error: { code: string } }).error.code).toBe('invalid_code')
    expect(sessionStore.get().userId).toBeNull()
  })
})

describe('core: users, OIDC, audit log (S-CORE-3)', () => {
  it('adds a user with a one-time temporary password', async () => {
    const u = user()
    renderApp('/settings/users')
    // The title names the page; the count and Add user are the list's toolbar
    const h1 = await screen.findByRole('heading', { level: 1, name: 'Users' })
    expect(within(h1.closest('header')!).queryByRole('button', { name: 'Add user' })).toBeNull()
    expect(await screen.findByText(/^\d+ active users?$/)).toBeInTheDocument()
    await u.click(await screen.findByRole('button', { name: 'Add user' }))
    await u.type(screen.getByLabelText('Display name'), 'Hoa')
    await u.type(screen.getByLabelText('Sign-in email'), 'hana@acme.example')
    await u.selectOptions(screen.getByLabelText('Role'), 'operator')
    await u.click(screen.getByRole('button', { name: 'Create account' }))
    expect(await screen.findByRole('dialog', { name: 'Account created' })).toBeInTheDocument()
    expect(document.querySelector('pre code')!.textContent).toMatch(/^[0-9a-f]{6}-/)
    expect(usersStore.get().find((x) => x.email === 'hana@acme.example')?.role).toBe('operator')
  })

  it('does not demote the last admin', async () => {
    const u = user()
    renderApp('/settings/users')
    await u.selectOptions((await screen.findAllByLabelText('Role of Admin'))[0]!, 'viewer')
    expect((await screen.findAllByText(/who signs in with a password must remain/))[0]).toBeInTheDocument()
    expect(usersStore.get().find((x) => x.id === 'u-admin')!.role).toBe('admin')
  })

  it('changes a role and disables a user', async () => {
    const u = user()
    renderApp('/settings/users')
    await u.selectOptions((await screen.findAllByLabelText('Role of IT Operator'))[0]!, 'viewer')
    await waitFor(() => expect(usersStore.get().find((x) => x.id === 'u-op')!.role).toBe('viewer'))
    await u.click(screen.getAllByRole('button', { name: 'More actions for Director' })[0]!)
    await u.click(await screen.findByRole('menuitem', { name: 'Disable' }))
    await waitFor(() => expect(usersStore.get().find((x) => x.id === 'u-view')!.disabled).toBe(true))
  })

  it('OIDC: saving empty reports all three fields at once (QA b8)', async () => {
    const u = user()
    renderApp('/settings/users')
    await u.click(await screen.findByRole('button', { name: 'Turn on SSO sign-in' }))
    await u.click(await screen.findByRole('button', { name: 'Save' }))
    expect(await screen.findByText('Enter the issuer address.')).toBeInTheDocument()
    expect(screen.getByText('Enter the Client ID.')).toBeInTheDocument()
    expect(screen.getByText('Enter the Client secret.')).toBeInTheDocument()
  })

  it('OIDC: turn on, save, test, and the SSO button shows on the sign-in page', async () => {
    const u = user()
    renderApp('/settings/users')
    await u.click(await screen.findByRole('button', { name: 'Turn on SSO sign-in' }))
    await u.type(await screen.findByLabelText('Issuer'), 'http://sso.acme.example')
    await u.type(screen.getByLabelText('Client ID'), 'vedette')
    await u.type(screen.getByLabelText('Client secret'), 'bi-mat-rat-dai')
    // The redirect address is the SPA callback page, not an API path
    expect(screen.getByText(`${location.origin}/sso/callback`)).toBeInTheDocument()
    // No access by default
    expect((screen.getByLabelText('People in none of these groups') as HTMLSelectElement).value).toBe('none')
    await u.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText(/The issuer must be an https address/)).toBeInTheDocument()
    await u.clear(screen.getByLabelText('Issuer'))
    await u.type(screen.getByLabelText('Issuer'), 'https://sso.acme.example/realms/main')
    await u.clear(screen.getByLabelText('Scopes'))
    await u.type(screen.getByLabelText('Scopes'), 'email profile')
    await u.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText(/Scopes are words separated by spaces/)).toBeInTheDocument()
    expect(screen.getByLabelText('Scopes')).toHaveAttribute('aria-invalid', 'true') // the error sits under its own field
    expect(screen.getByLabelText('Issuer')).toHaveAttribute('aria-invalid', 'false')
    await u.type(screen.getByLabelText('Scopes'), ' openid groups')
    await u.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText(/ending in/)).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Test connection' }))
    expect(await screen.findByText('Read the identity provider\'s OIDC configuration.')).toBeInTheDocument()
    expect(within(screen.getByRole('region', { name: 'Endpoints read from the identity provider' })).getByText('Signing keys')).toBeInTheDocument()
    expect(auditStore.get().map((r) => r.action)).toEqual(expect.arrayContaining(['oidc.update', 'oidc.test']))
    await expectNoA11yViolations()
  })

  // An IdP behind a private CA (the mock stands for one with an issuer under .internal).
  it("OIDC: the IdP's internal CA: paste, check, show the expiry, remove", async () => {
    const u = user()
    const pem = '-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIBATAKBggqhkjOPQQDAjAUMRIwEAYDVQQDEwlBY21lIFJvb3Q=\n-----END CERTIFICATE-----\n'
    renderApp('/settings/users')
    await u.click(await screen.findByRole('button', { name: 'Turn on SSO sign-in' }))
    await u.type(await screen.findByLabelText('Issuer'), 'https://sso.acme.internal/realms/main')
    await u.type(screen.getByLabelText('Client ID'), 'vedette')
    await u.type(screen.getByLabelText('Client secret'), 'bi-mat-rat-dai')
    await u.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText(/ending in/)).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Test connection' }))
    expect(await screen.findByText(/does not trust the identity provider's certificate/)).toBeInTheDocument()
    const ca = screen.getByLabelText('Identity provider CA certificate (optional)')
    await u.click(ca)
    await u.paste('-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----')
    await u.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText(/only certificates are accepted/)).toBeInTheDocument()
    expect(ca).toHaveAttribute('aria-invalid', 'true')
    await u.clear(ca)
    await u.paste(pem)
    await u.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText(/CA changed: enter the Client secret again/)).toBeInTheDocument() // INV-3: a new CA needs the secret
    expect(screen.getByLabelText('Client secret')).toHaveAttribute('aria-invalid', 'true')
    await u.type(screen.getByLabelText('Client secret'), 'bi-mat-rat-dai')
    await u.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByText(/Saved: Mock internal CA 1, expires/)).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Test connection' }))
    expect(await screen.findByRole('region', { name: 'Endpoints read from the identity provider' })).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Remove CA certificate' }))
    await u.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByText(/Saved: Mock internal CA/)).toBeNull())
    expect(screen.getByLabelText('Identity provider CA certificate (optional)')).toHaveValue('')
    await expectNoA11yViolations()
  })

  it('the sign-in page has an SSO button when auth-oidc is on and configured', async () => {
    setModule('auth-oidc', true)
    const r = await fetch(`${location.origin}/api/v1/core/auth-options`)
    expect(((await r.json()) as { oidc: boolean }).oidc).toBe(false) // on but the issuer is not configured
    renderApp('/login', { role: null })
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Sign in with SSO' })).toBeNull()
  })
})

// The SSO round trip on the mock. The mock skips the identity provider: its authorization address is the
// callback page itself, with a code. The identity there is MOCK_IDP_USER (groups vedette-operators and staff).
describe('core: SSO sign-in (S-CORE-3)', () => {
  const ISSUER = 'https://sso.acme.example'
  async function configure(map: { group: string; role: Role }[], default_role: Role | null = null) {
    setModule('auth-oidc', true)
    sessionStore.set({ userId: 'u-admin' })
    const put = await fetch(`${location.origin}/api/v1/core/oidc`, { method: 'PUT', body: JSON.stringify({ issuer: ISSUER, client_id: 'v', client_secret: 'bi-mat-rat-dai', scopes: 'openid email profile', groups_claim: 'groups', default_role, role_map: map }) })
    expect(put.status).toBe(200)
    sessionStore.set({ userId: null })
  }
  /** What the sign-in page does: start, keep the binding in this tab; returns the callback path the IdP would send back. */
  async function start(): Promise<string> {
    const r = await fetch(`${location.origin}/api/v1/auth/oidc/start`, { method: 'POST' })
    const b = (await r.json()) as { authorize_url: string; binding: string }
    saveSsoFlow({ binding: b.binding, next: '/account?tab=sign-in' })
    const url = new URL(b.authorize_url)
    return url.pathname + url.search
  }
  const ssoUser = () => usersStore.get().find((x) => x.email === MOCK_IDP_USER.email)

  it('the SSO button starts the flow and keeps the binding in this tab', async () => {
    const u = user()
    await configure([{ group: 'vedette-operators', role: 'operator' }])
    const assign = vi.fn()
    vi.stubGlobal('location', { ...window.location, origin: location.origin, assign })
    try {
      renderApp('/login?next=%2Faccount', { role: null })
      await u.click(await screen.findByRole('button', { name: 'Sign in with SSO' }))
      await waitFor(() => expect(assign).toHaveBeenCalledOnce())
    } finally { vi.unstubAllGlobals() }
    expect(String(assign.mock.calls[0]![0])).toMatch(/\/sso\/callback\?code=mock-[0-9a-f]+&state=[0-9a-f]{64}$/)
    expect(takeSsoFlow()).toEqual({ binding: expect.stringMatching(/^[0-9a-f]{64}$/), next: '/account' })
  })

  it('first time: creates the SSO account with the highest role of the group, goes to the page it was heading to', async () => {
    await configure([{ group: 'staff', role: 'viewer' }, { group: 'vedette-operators', role: 'operator' }, { group: 'other', role: 'admin' }])
    renderApp(await start(), { role: null })
    expect(await screen.findByText(/Your password and two-step sign-in are set at your identity provider/)).toBeInTheDocument()
    expect(ssoUser()).toMatchObject({ role: 'operator', sso: { iss: ISSUER, sub: MOCK_IDP_USER.sub }, password: '' })
    expect(sessionStore.get().userId).toBe(ssoUser()!.id)
    const rows = auditStore.get().map((r) => `${r.action} ${r.detail ?? ''}`)
    expect(rows).toEqual(expect.arrayContaining(['user.create SSO', 'auth.login SSO']))
    // No password, no Vedette two-step sign-in
    expect(screen.queryByRole('button', { name: 'Change password' })).toBeNull()
    const login = await fetch(`${location.origin}/api/v1/auth/login`, { method: 'POST', body: JSON.stringify({ email: MOCK_IDP_USER.email, password: '' }) })
    expect(login.status).toBe(400)
  })

  it('the role syncs from the groups at every sign-in', async () => {
    await configure([{ group: 'vedette-operators', role: 'operator' }])
    renderApp(await start(), { role: null })
    await screen.findByText(/Your password and two-step sign-in are set at your identity provider/)
    await configure([{ group: 'vedette-operators', role: 'viewer' }])
    renderApp(await start(), { role: null })
    await waitFor(() => expect(ssoUser()?.role).toBe('viewer'))
    expect(auditStore.get().some((r) => r.action === 'user.role' && r.detail?.includes('SSO groups'))).toBe(true)
  })

  it('no group matches and the default role is No access → refused, no account created', async () => {
    await configure([{ group: 'vedette-admins', role: 'admin' }])
    renderApp(await start(), { role: null })
    expect(await screen.findByRole('alert')).toHaveTextContent('Your company account is not in a group that may use Vedette')
    expect(screen.getByRole('link', { name: 'Back to sign in' })).toHaveAttribute('href', '/login')
    expect(ssoUser()).toBeUndefined()
    expect(auditStore.get().some((r) => r.action === 'auth.login_failed' && r.detail === 'SSO: no_access')).toBe(true)
    await expectNoA11yViolations()
  })

  it('the default role for a person in no group when the admin picks one', async () => {
    await configure([], 'viewer')
    renderApp(await start(), { role: null })
    await screen.findByText(/Your password and two-step sign-in are set at your identity provider/)
    expect(ssoUser()?.role).toBe('viewer')
  })

  it('a callback link opened in another tab (no binding) or reused → refused', async () => {
    await configure([{ group: 'vedette-operators', role: 'operator' }])
    const path = await start()
    const kept = takeSsoFlow()! // another tab: nothing kept here
    renderApp(path, { role: null })
    expect(await screen.findByRole('alert')).toHaveTextContent('started in another tab')
    expect(ssoUser()).toBeUndefined()
    // the state was spent by that try: even the right binding no longer helps
    const state = new URLSearchParams(path.split('?')[1]).get('state')
    const again = await fetch(`${location.origin}/api/v1/auth/oidc/callback`, { method: 'POST', body: JSON.stringify({ code: 'x', state, binding: kept.binding }) })
    expect(again.status).toBe(400)
    expect(((await again.json()) as { error: { code: string } }).error.code).toBe('sso_expired')
  })

  it('the IdP returns an error → shows the error code, does not call the box', async () => {
    const calls: string[] = []
    const seen = ({ request }: { request: Request }) => { calls.push(new URL(request.url).pathname) }
    server.events.on('request:start', seen)
    try {
      renderApp('/sso/callback?error=access_denied&state=x', { role: null })
      expect(await screen.findByRole('alert')).toHaveTextContent('Your identity provider did not sign you in (access_denied). Try again')
    } finally { server.events.removeListener('request:start', seen) }
    expect(calls).not.toContain('/api/v1/auth/oidc/callback')
  })

  it('module off: no SSO route (404); an address different from the registered one → 409 sso_wrong_address', async () => {
    const r = await fetch(`${location.origin}/api/v1/auth/oidc/start`, { method: 'POST' })
    expect(r.status).toBe(404)
    await configure([{ group: 'vedette-operators', role: 'operator' }])
    // the administrator saved from another address: that is the one registered at the identity provider
    collection<{ redirect_uri?: string }>('oidc_config', () => ({})).update((c) => ({ ...c, redirect_uri: 'https://vedette.acme.example/sso/callback' }))
    const w = await fetch(`${location.origin}/api/v1/auth/oidc/start`, { method: 'POST' })
    expect(w.status).toBe(409)
    expect(((await w.json()) as { error: { code: string; message: string } }).error).toMatchObject({ code: 'sso_wrong_address', message: expect.stringContaining('https://vedette.acme.example') })
  })

  it('the flow is bound to the issuer/client at the start: changing the configuration midway → expired', async () => {
    await configure([{ group: 'vedette-operators', role: 'operator' }])
    const path = await start()
    sessionStore.set({ userId: 'u-admin' })
    await fetch(`${location.origin}/api/v1/core/oidc`, { method: 'PUT', body: JSON.stringify({ issuer: 'https://other.acme.example', client_id: 'v', client_secret: '', scopes: 'openid', groups_claim: 'groups', default_role: null, role_map: [{ group: 'vedette-operators', role: 'operator' }] }) })
    sessionStore.set({ userId: null })
    renderApp(path, { role: null })
    expect(await screen.findByRole('alert')).toHaveTextContent('expired or was already used')
    expect(ssoUser()).toBeUndefined()
  })

  it('leaving the group → refused and ends that person\'s existing session', async () => {
    await configure([{ group: 'vedette-operators', role: 'operator' }])
    renderApp(await start(), { role: null })
    await screen.findByText(/Your password and two-step sign-in are set at your identity provider/)
    const id = ssoUser()!.id
    expect(sessionStore.get().userId).toBe(id)
    await configure([])
    sessionStore.set({ userId: id })
    renderApp(await start(), { role: null })
    expect(await screen.findByRole('alert')).toHaveTextContent('not in a group')
    expect(sessionStore.get().userId).toBeNull()
  })

  it('changing the IdP: an old SSO account is re-linked only when the email is verified', async () => {
    usersStore.update((l) => [...l, { id: 'u-old', name: 'Old', email: MOCK_IDP_USER.email, role: 'viewer', password: '', twofa: false, created_at: '2026-10-01T02:00:00Z', last_login: null, sso: { iss: 'https://old-idp.acme.example', sub: 'old-sub' } }])
    await configure([{ group: 'vedette-operators', role: 'operator' }])
    MOCK_IDP_USER.email_verified = undefined // the new IdP does not say (Entra)
    try {
      renderApp(await start(), { role: null })
      expect(await screen.findByRole('alert')).toHaveTextContent('does not belong to this SSO identity')
      expect(usersStore.get().find((x) => x.id === 'u-old')?.sso?.iss).toBe('https://old-idp.acme.example')
    } finally { MOCK_IDP_USER.email_verified = true }
    renderApp(await start(), { role: null })
    await screen.findByText(/Your password and two-step sign-in are set at your identity provider/)
    expect(usersStore.get().find((x) => x.id === 'u-old')).toMatchObject({ role: 'operator', sso: { iss: ISSUER, sub: MOCK_IDP_USER.sub } })
    expect(auditStore.get().some((r) => r.action === 'user.sso_relink')).toBe(true)
  })

  it('an email that already belongs to a password account → not linked', async () => {
    usersStore.update((l) => [...l, { id: 'u-pw', name: 'Same', email: MOCK_IDP_USER.email, role: 'admin', password: 'x'.repeat(12), twofa: false, created_at: '2026-10-01T02:00:00Z', last_login: null }])
    await configure([{ group: 'vedette-operators', role: 'operator' }])
    renderApp(await start(), { role: null })
    expect(await screen.findByRole('alert')).toHaveTextContent('does not belong to this SSO identity')
    expect(usersStore.get().find((x) => x.id === 'u-pw')).toMatchObject({ role: 'admin' })
    expect(usersStore.get().find((x) => x.id === 'u-pw')?.sso).toBeUndefined()
    expect(sessionStore.get().userId).toBeNull()
  })

  it('a disabled SSO account → refused even if the IdP lets it through', async () => {
    await configure([{ group: 'vedette-operators', role: 'operator' }])
    usersStore.update((l) => [...l, { id: 'u-sso', name: 'S', email: MOCK_IDP_USER.email, role: 'operator', password: '', twofa: false, created_at: '2026-10-01T02:00:00Z', last_login: null, disabled: true, sso: { iss: ISSUER, sub: MOCK_IDP_USER.sub } }])
    renderApp(await start(), { role: null })
    expect(await screen.findByRole('alert')).toHaveTextContent('This account has been disabled')
  })

  it('Users: an SSO account cannot change role or reset password; the last password admin is kept', async () => {
    const u = user()
    usersStore.update((l) => [...l, { id: 'u-sso', name: 'Sso Admin', email: MOCK_IDP_USER.email, role: 'admin', password: '', twofa: false, created_at: '2026-10-01T02:00:00Z', last_login: null, sso: { iss: ISSUER, sub: MOCK_IDP_USER.sub } }])
    renderApp('/settings/users')
    expect((await screen.findAllByText('Through SSO'))[0]).toBeInTheDocument()
    expect(screen.getAllByText('Set by SSO groups')[0]).toBeInTheDocument()
    expect(screen.queryAllByLabelText('Role of Sso Admin')).toHaveLength(0)
    expect(screen.queryAllByRole('button', { name: 'Reset password of Sso Admin' })).toHaveLength(0)
    const patch = await fetch(`${location.origin}/api/v1/core/users/u-sso`, { method: 'PATCH', body: JSON.stringify({ role: 'viewer' }) })
    expect(patch.status).toBe(409)
    // The SSO admin does not count; the only password admin stays
    await u.selectOptions((await screen.findAllByLabelText('Role of Admin'))[0]!, 'viewer')
    expect((await screen.findAllByText(/who signs in with a password must remain/))[0]).toBeInTheDocument()
  })

  it('turning off SSO: the dialog says how many people sign in only with SSO', async () => {
    const u = user()
    await configure([{ group: 'vedette-operators', role: 'operator' }])
    usersStore.update((l) => [...l, { id: 'u-sso', name: 'S', email: MOCK_IDP_USER.email, role: 'operator', password: '', twofa: false, created_at: '2026-10-01T02:00:00Z', last_login: null, sso: { iss: ISSUER, sub: MOCK_IDP_USER.sub } }])
    renderApp('/settings/users')
    await u.click(await screen.findByRole('button', { name: 'Turn off SSO' }))
    const dialog = await screen.findByRole('dialog', { name: 'Turn off SSO sign-in?' })
    expect(dialog).toHaveTextContent('1 person signs in only through SSO')
    await u.click(within(dialog).getByRole('button', { name: 'Turn off SSO' }))
    await waitFor(() => expect(modulesStore.get().find((m) => m.id === 'auth-oidc')?.enabled).toBe(false))
  })
})

describe('core: audit log (S-CORE-3)', () => {
  it('the audit log filters by text and by group', async () => {
    const u = user()
    auditStore.set([
      { id: 'a1', ts: new Date().toISOString(), user: 'admin@acme.example', action: 'module.enable', target: 'scan', detail: null, ...NOHASH },
      { id: 'a2', ts: new Date().toISOString(), user: 'it@acme.example', action: 'user.create', target: 'hana@acme.example', detail: null, ...NOHASH },
    ])
    renderApp('/settings/audit')
    expect(await screen.findByText('2 log lines match the filters', { exact: false })).toBeInTheDocument()
    // the audit log is a tab of the System log: the page has one title
    const header = screen.getByRole('heading', { level: 1, name: 'System log' }).closest('header')!
    expect(screen.getByRole('tab', { name: 'Audit log' })).toHaveAttribute('aria-selected', 'true')
    expect(within(header).queryByRole('button', { name: 'Export CSV' })).toBeNull() // in the list's toolbar, next to the count
    expect(screen.getByRole('button', { name: 'Export CSV' })).toBeInTheDocument()
    await u.selectOptions(screen.getByLabelText('Kind of action'), 'user')
    expect(await screen.findByText('1 log line matches the filters')).toBeInTheDocument() // the list's toolbar line; the title names the page
    const table = screen.getByRole('table', { name: 'Audit log' })
    expect(within(table).getByText('Create user')).toBeInTheDocument()
    await u.type(screen.getByLabelText('Search text'), 'khong-co-gi')
    expect((await screen.findAllByText(/No line matches the filters/)).length).toBeGreaterThan(0)
    await expectNoA11yViolations()
  })

  it('names devices and findings by name with the id below, says the retention, and hides automatic lines on request', async () => {
    const u = user()
    const asset = assetsStore.get().find((a) => a.hostname)!
    auditStore.set([
      { id: 'a1', ts: new Date().toISOString(), user: 'system', action: 'findings.created', target: 'f-gone', detail: `CVE-2026-0001 on ${asset.id}, basis product, high`, ...NOHASH },
      { id: 'a2', ts: new Date().toISOString(), user: 'admin@acme.example', action: 'inventory.update', target: asset.id, detail: null, ...NOHASH },
    ])
    renderApp('/settings/audit')
    expect(await screen.findByText(/keeps the lines of the last 365 days, at most 200,000/)).toBeInTheDocument()
    expect(await screen.findByText('1 log line matches the filters')).toBeInTheDocument() // people's actions by default
    await u.click(screen.getByRole('checkbox', { name: "Show the system's own" }))
    const table = await screen.findByRole('table', { name: 'Audit log' })
    await within(table).findByText(asset.hostname!)
    expect(within(table).getByText(asset.hostname!)).toBeInTheDocument() // the target, by name
    expect(within(table).getAllByText(asset.id).length).toBeGreaterThan(0) // the id, below it
    expect(within(table).getByText(`CVE-2026-0001 on ${asset.hostname}, basis product, high`)).toBeInTheDocument()
    expect(within(table).getByText('f-gone')).toBeInTheDocument() // an id the box no longer has stays as it is
    await u.click(screen.getByRole('checkbox', { name: "Show the system's own" }))
    expect(await screen.findByText('1 log line matches the filters')).toBeInTheDocument() // the list's toolbar line; the title names the page
    expect(within(screen.getByRole('table', { name: 'Audit log' })).queryByText('Finding created')).toBeNull()
    await expectNoA11yViolations()
  })

  it('a detail shows two lines; Show all opens the rest and the text as the box stored it, on that row alone', async () => {
    const u = user()
    const [one, two] = assetsStore.get().filter((a) => a.hostname)
    const said = (who: string) => `CVE-2026-0001 on ${who}: confirmed the AI proposal not affected (likely)`
    const line = { ts: new Date().toISOString(), user: 'admin@acme.example', ...NOHASH }
    auditStore.set([
      { ...line, id: 'a1', action: 'findings.proposal_confirmed', target: 'q-1', detail: said(one!.id) },
      { ...line, id: 'a2', action: 'findings.proposal_confirmed', target: 'q-2', detail: said(two!.id) },
      { ...line, id: 'a3', action: 'inventory.update', target: 'web-01', detail: 'name: web-01' },
    ])
    renderApp('/settings/audit')
    const table = await screen.findByRole('table', { name: 'Audit log' })
    expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['When', 'Who', 'What was done', 'Detail'])
    const text = await within(table).findByText(said(one!.hostname!))
    expect(text).toHaveClass('line-clamp-2')
    expect(within(table).queryByText(said(one!.id))).toBeNull()
    expect(within(table).getAllByRole('button', { name: 'Show all' })).toHaveLength(2) // not on "name: web-01": nothing more to show
    await u.click(within(text.closest('tr')!).getByRole('button', { name: 'Show all' }))
    expect(text).not.toHaveClass('line-clamp-2')
    expect(within(table).getByText(said(one!.id))).toBeInTheDocument()
    await expectNoA11yViolations()
    // another row in its place (a filter, the next page) is closed
    await u.type(screen.getByLabelText('Search text'), 'q-2')
    expect(await screen.findByText('1 log line matches the filters')).toBeInTheDocument()
    expect(within(table).getByText(said(two!.hostname!))).toHaveClass('line-clamp-2')
    expect(within(table).queryByText(said(two!.id))).toBeNull()
    await u.clear(screen.getByLabelText('Search text'))
    await u.click(within((await within(table).findByText(said(one!.hostname!))).closest('tr')!).getByRole('button', { name: 'Show all' }))
    await u.click(within(table).getByRole('button', { name: 'Show less', expanded: true }))
    expect(within(table).queryByText(said(one!.id))).toBeNull()
  })

  it('Show all is on a text its two lines cut, and on no other; the target is shown as stored', async () => {
    const u = user()
    const line = { ts: new Date().toISOString(), user: 'admin@acme.example', ...NOHASH }
    const cut = 'tier=max, monthly_budget=20000000, warn_at=80'
    auditStore.set([
      { ...line, id: 'a1', action: 'ai.settings', target: 'core_audit', detail: cut },
      { ...line, id: 'a2', action: 'honeypot.token_add', target: 'svc_backup', detail: 'not_relevant' },
    ])
    vi.stubGlobal('ResizeObserver', class {
      cb: (e: { contentRect: { width: number } }[]) => void
      constructor(cb: (e: { contentRect: { width: number } }[]) => void) { this.cb = cb }
      observe() { this.cb([{ contentRect: { width: 900 } }]) }
      disconnect() {}
    })
    const height = vi.spyOn(Element.prototype, 'scrollHeight', 'get').mockImplementation(function (this: Element) { return this.textContent === cut ? 60 : 0 })
    try {
      renderApp('/settings/audit')
      const table = await screen.findByRole('table', { name: 'Audit log' })
      const text = await within(table).findByText(cut)
      await u.click(within(table).getByRole('button', { name: 'Show all' })) // the only one
      expect(text).not.toHaveClass('line-clamp-2')
      const less = within(table).getByRole('button', { name: 'Show less', expanded: true })
      await u.click(less)
      expect(text).toHaveClass('line-clamp-2')
      expect(less).toHaveFocus() // the same button, now "Show all"
      expect(less).toHaveTextContent('Show all')
      expect(within(table).getByText('svc_backup')).toBeInTheDocument() // a name a person gave, never "Svc backup"
      expect(within(table).getByText('core_audit')).toBeInTheDocument()
      expect(within(table).getByText('Not relevant')).toHaveAttribute('title', 'not_relevant')
    } finally { height.mockRestore(); vi.unstubAllGlobals() }
  })

  it('on a narrow page the log is a list with the same facts: the address, the way in, the container gateway', async () => {
    auditStore.set([{ id: 'a1', ts: new Date().toISOString(), user: 'it@acme.example', action: 'inventory.update', target: 'web-01', detail: 'name: web-01', ip: '172.18.0.1', via: 'web', via_gateway: true, ...NOHASH }])
    vi.stubGlobal('ResizeObserver', class {
      cb: (e: { contentRect: { width: number } }[]) => void
      constructor(cb: (e: { contentRect: { width: number } }[]) => void) { this.cb = cb }
      observe() { this.cb([{ contentRect: { width: 700 } }]) }
      disconnect() {}
    })
    try {
      renderApp('/settings/audit')
      const list = await screen.findByRole('list', { name: 'Audit log' })
      const row = within(list).getByRole('listitem')
      for (const x of ['web-01', 'name: web-01', 'it@acme.example', '172.18.0.1', 'Container gateway']) expect(row).toHaveTextContent(x)
      expect(within(row).getByText('Container gateway')).toHaveAttribute('title', "The connection came through the container's network gateway, so the machine that acted is not known.")
    } finally { vi.unstubAllGlobals() }
  })

  it('every action reads in words: the label, never the stored code; an action without a label yet is said by its kind', async () => {
    auditStore.set([
      { id: 'a1', ts: new Date().toISOString(), user: 'admin@acme.example', action: 'schedule.save', target: 'reports.def:rd-1', detail: null, ...NOHASH },
      { id: 'a2', ts: new Date().toISOString(), user: 'system', action: 'inventory.software_sync', target: 'web-01', detail: 'osquery: 12 items', ...NOHASH },
      { id: 'a3', ts: new Date().toISOString(), user: 'system', action: 'inventory.brand_new_thing', target: 'web-01', detail: null, ...NOHASH },
    ])
    renderApp('/settings/audit')
    await user().click(await screen.findByRole('checkbox', { name: "Show the system's own" }))
    const table = await screen.findByRole('table', { name: 'Audit log' })
    await within(table).findByText('Change a schedule')
    expect(within(table).getByText('Software list synced')).toBeInTheDocument()
    expect(within(table).getByText('Devices: brand new thing')).toBeInTheDocument()
    for (const code of ['schedule.save', 'inventory.software_sync', 'inventory.brand_new_thing']) expect(within(table).queryByText(code)).toBeNull()
    expect(within(table).getByText('Change a schedule')).toHaveAttribute('title', 'schedule.save') // the code, for support, on hover
    // the search finds what the screen shows: a word of a label finds the lines of that action, although the box stores the code
    await user().type(screen.getByLabelText('Search text'), 'synced')
    expect(await screen.findByText('1 log line matches the filters')).toBeInTheDocument()
    expect(within(screen.getByRole('table', { name: 'Audit log' })).getByText('Software list synced')).toBeInTheDocument()
  })

  it('shows where each action came from, marks a new address and opens filtered by one', async () => {
    const line = { ts: new Date().toISOString(), user: 'it@acme.example', action: 'auth.login', target: 'it@acme.example', detail: null, ...NOHASH }
    auditStore.set([{ ...line, id: 'a1', ip: '192.0.2.5', via: 'web' }, { ...line, id: 'a2', ip: '192.0.2.9', via: 'sso' }])
    renderApp('/settings/audit?audit.ip=192.0.2.9')
    expect(await screen.findByText('1 log line matches the filters')).toBeInTheDocument()
    const table = screen.getByRole('table', { name: 'Audit log' })
    expect(within(table).getByText('192.0.2.9')).toBeInTheDocument()
    expect(within(table).getByText('Single sign-on')).toBeInTheDocument()
    await user().selectOptions(screen.getByLabelText('IP address'), 'Any address')
    expect(await screen.findByText('2 log lines match the filters')).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('CSV export resists formulas and has correct quoting', async () => {
    renderApp('/settings/audit')
    await screen.findByRole('table', { name: 'Audit log' })
    auditStore.set([{ id: 'x', ts: '2026-11-06T01:00:00.000Z', user: 'a@b.vn', action: 'data.export', target: '=HYPERLINK("x")', detail: 'yes, comma', ...NOHASH }])
    const res = await fetch(`${location.origin}/api/v1/core/audit/export`)
    const text = await res.text()
    expect(res.headers.get('Content-Disposition')).toContain('vedette-audit.csv')
    expect(text).toContain(`"'=HYPERLINK(""x"")"`)
    expect(text).toContain('"yes, comma"')
  })
})

describe('core: updates (S-CORE-2)', () => {
  it('an advisory warns, a software update, then the advisory is gone', async () => {
    const u = user()
    renderApp('/settings/updates')
    const banner = await screen.findByRole('alert')
    expect(banner).toHaveTextContent('1 known vulnerability')
    expect(banner).toHaveTextContent('Update the software to get the fix for VSA-2026-003 (fixed in 1.0.1).')
    await u.click(screen.getByRole('button', { name: 'Update Vedette software' }))
    await u.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /^Update to / })) // the confirm step
    // The software update is a run with steps; Apply and Rollback wait for it, the toast comes at its end
    expect(await screen.findByRole('heading', { name: 'Updating Vedette software to 1.0.1' })).toBeInTheDocument()
    expect(screen.getByText(/^Step 1 of 4: update the system helper/)).toBeInTheDocument() // The release brings a newer helper
    expect(screen.getByRole('button', { name: /^Back to .*Vedette software/i })).toBeDisabled()
    expect(await screen.findByText(/switched to the new build/, undefined, { timeout: 8000 })).toBeInTheDocument()
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull())
    expect(screen.getByRole('table', { name: 'Versions in use' })).toHaveTextContent('1.0.1')
  })

  it('Update asks first: the version, what restarts, about how long, the backup; Cancel changes nothing', async () => {
    const u = user()
    sessionStore.set({ userId: 'u-admin' })
    const base = await (await fetch(`${location.origin}/api/v1/core/updates`)).json() as { available: { component: string; note: string; version: string }[] }
    const long = `${'Changes in this release. '.repeat(60)}Rolling back restores the database backup taken just before.`
    server.use(http.get('*/api/v1/core/updates', () => HttpResponse.json({ ...base, available: base.available.map((a) => (a.component === 'software' ? { ...a, note: long } : a)) })))
    renderApp('/settings/updates')
    await u.click(await screen.findByRole('button', { name: 'Update Vedette software' }))
    const dlg = await screen.findByRole('dialog', { name: 'Update Vedette to 1.0.1?' })
    expect(dlg).toHaveTextContent('Every part of Vedette restarts')
    expect(dlg).toHaveTextContent(/about 4 minutes/)
    expect(dlg).toHaveTextContent(/backed up first/)
    // the whole note, past 500 characters, to its last word; the release page has the longer text
    expect(dlg).toHaveTextContent(/taken just before\./)
    // a long token (an advisory URL) wraps inside the dialog too: overflow-wrap anywhere, not break-word, which does not shrink a
    // grid item's min-content width and so lets the token run past the dialog
    expect(within(dlg).getByText(/taken just before\./)).toHaveClass('[overflow-wrap:anywhere]')
    expect(within(dlg).getByRole('link', { name: 'Full notes of 1.0.1' })).toHaveAttribute('href', 'https://github.com/KNT048/vedette/releases/tag/v1.0.1')
    await u.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('heading', { name: 'Updating Vedette software to 1.0.1' })).toBeNull()
    // in the table the notes are two lines with Show all
    await u.click(screen.getByRole('button', { name: 'Show all' }))
    expect(screen.getByRole('button', { name: 'Show less' })).toHaveAttribute('aria-expanded', 'true')
  })

  it('an advisory on a box already fixed shows a short title and "Fixed in your build", never the heading that says what to install', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const base = await (await fetch(`${location.origin}/api/v1/core/updates`)).json() as Record<string, unknown>
    const same = 'Vedette 0.1.1 needs a fresh install: back up what you need, uninstall, then install 0.1.1 with install.sh'
    server.use(http.get('*/api/v1/core/updates', () => HttpResponse.json({ ...base, advisories: [{ id: 'VED-2026-001', title: same, severity: 'high', published: '2026-11-23', fixed_in: '0.1.1', summary: `${same}.`, status: 'fixed' }] })))
    renderApp('/settings/updates')
    expect(await screen.findByText('Fixed in your build')).toBeInTheDocument()
    expect(screen.getByText('VED-2026-001: a high security advisory')).toBeInTheDocument()
    expect(screen.getByText(/23 Nov 2026\. Fixed in 0\.1\.1/)).toBeInTheDocument()
    // the heading tells a box it affects what to install: a box with the fix never reads it
    expect(document.body.textContent).not.toContain('needs a fresh install')
  })

  it('the advisory banner points to the advisory when no software update reaches the fix', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const base = await (await fetch(`${location.origin}/api/v1/core/updates`)).json() as { available: { component: string }[] }
    server.use(http.get('*/api/v1/core/updates', () => HttpResponse.json({ ...base, available: base.available.filter((a) => a.component !== 'software') })))
    renderApp('/settings/updates')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('1 known vulnerability')
    expect(alert).toHaveTextContent(/See VSA-2026-003 below for how to get the fix \(fixed in 1\.0\.1\)\./)
    expect(alert).not.toHaveTextContent('Update the software')
  })

  it('rollback that restores the database: warns, needs the box ticked, then goes back', async () => {
    const u = user()
    renderApp('/settings/updates')
    await u.click(await screen.findByRole('button', { name: 'Update Vedette software' }))
    await u.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /^Update to / })) // the confirm step
    expect(await screen.findByRole('heading', { name: 'Vedette software updated to 1.0.1' }, { timeout: 8000 })).toBeInTheDocument() // not a toast: one of the test before may still show
    await u.click(await screen.findByRole('button', { name: /^Back to 1\.0\.0/ }))
    const dlg = await screen.findByRole('dialog')
    expect(dlg).toHaveTextContent('Data written since the update is lost.')
    const go = within(dlg).getByRole('button', { name: 'Roll back' })
    expect(go).toBeDisabled()
    await u.click(within(dlg).getByRole('checkbox', { name: 'I understand that data written since the update is lost.' }))
    expect(go).toBeEnabled()
    await u.click(go)
    expect(await screen.findByText('Vedette software rolled back.', undefined, { timeout: 8000 })).toBeInTheDocument()
    expect(within(screen.getByRole('table', { name: 'Versions in use' })).getByText('1.0.0')).toBeInTheDocument()
  })

  it('a rollback that restores the database without confirm_data_loss is refused with 409 confirm_required', async () => {
    const u = user()
    renderApp('/settings/updates')
    await u.click(await screen.findByRole('button', { name: 'Update Vedette software' }))
    await u.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /^Update to / })) // the confirm step
    expect(await screen.findByRole('heading', { name: 'Vedette software updated to 1.0.1' }, { timeout: 8000 })).toBeInTheDocument() // not a toast: one of the test before may still show
    const r = await fetch(`${location.origin}/api/v1/core/updates/rollback`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ component: 'software' }) })
    expect(r.status).toBe(409)
    expect(((await r.json()) as { error: { code: string } }).error.code).toBe('confirm_required')
  })

  it('a run that went back shows why and no success toast', async () => {
    const success = vi.spyOn(toast, 'success')
    const run = { id: 'ur1', action: 'update', component: 'software', from: '1.0.0', to: '1.0.1', status: 'reverted', steps: ['download', 'restart', 'start'], step: null, started_at: '2026-11-12T08:00:00Z', finished_at: '2026-11-12T08:09:00Z', user: 'admin@acme.example', error: 'core did not pass its health check, so the box went back to 1.0.0.' }
    server.use(http.get('*/api/v1/core/updates', () => HttpResponse.json({ channel: 'stable', mode: 'manual', check_enabled: true, last_check: '2026-11-12T08:00:00Z', components: [], available: [], history: [], advisories: [], managed: [], run })))
    renderApp('/settings/updates')
    expect(await screen.findByRole('heading', { name: 'Update to 1.0.1 did not start; back on 1.0.0' })).toBeInTheDocument()
    expect(screen.getByText('Went back')).toBeInTheDocument()
    expect(screen.getByText(/did not pass its health check/)).toBeInTheDocument()
    expect(screen.queryByRole('alert')).toBeNull() // an old end is not announced on every visit
    expect(success).not.toHaveBeenCalled()
    success.mockRestore()
  })

  it('while Vedette restarts a read fails: the page stays and says it reconnects, then one toast at the end', async () => {
    toast.dismiss() // toasts of the tests before still show for a few seconds
    const u = user()
    renderApp('/settings/updates')
    await u.click(await screen.findByRole('button', { name: 'Update Vedette software' }))
    await u.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /^Update to / })) // the confirm step
    expect(await screen.findByRole('heading', { name: 'Updating Vedette software to 1.0.1' })).toBeInTheDocument()
    server.use(http.get('*/api/v1/core/updates', () => HttpResponse.error(), { once: true }))
    expect(await screen.findByText('Reconnecting to Vedette…', undefined, { timeout: 4000 })).toBeInTheDocument()
    expect(screen.getByRole('table', { name: 'Versions in use' })).toBeInTheDocument()
    expect(await screen.findByRole('heading', { name: 'Vedette software updated to 1.0.1' }, { timeout: 8000 })).toBeInTheDocument()
    expect(await screen.findAllByText(/switched to the new build/)).toHaveLength(1)
    expect(screen.getAllByRole('button', { name: 'Reload' })).toHaveLength(2) // in the toast and in the panel
  })

  it('a second software run, or a bundle with the software, is refused with 409 busy while one runs; packs still update', async () => {
    const u = user()
    renderApp('/settings/updates')
    await u.click(await screen.findByRole('button', { name: 'Update Vedette software' }))
    await u.click(within(await screen.findByRole('dialog')).getByRole('button', { name: /^Update to / })) // the confirm step
    expect(await screen.findByRole('heading', { name: 'Updating Vedette software to 1.0.1' })).toBeInTheDocument()
    const post = (path: string, b: unknown) => fetch(`${location.origin}/api/v1/core/updates/${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b) })
    const again = await post('apply', { component: 'software' })
    expect(again.status).toBe(409)
    expect(((await again.json()) as { error: { code: string } }).error.code).toBe('busy')
    const items = [{ component: 'software', version: '1.0.1', channel: 'stable' }]
    const created_at = '2026-11-06T00:00:00Z'
    const content = toBase64(JSON.stringify({ format: 'vedette-bundle/1', created_at, items, signature: mockSign(JSON.stringify(items) + created_at) }))
    expect((await post('bundle', { name: 'b.json', size: 10, sha256: '0'.repeat(64), content })).status).toBe(409)
    expect(screen.getByRole('button', { name: 'Import bundle' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Update Log parser pack' })).toBeEnabled()
  })

  it('rollback asks for confirmation and switches to manual update', async () => {
    const u = user()
    renderApp('/settings/updates')
    await u.click(await screen.findByRole('button', { name: /^Back to .*Vedette software/i }))
    const dlg = await screen.findByRole('dialog')
    expect(dlg).toHaveTextContent('1.0.0')
    expect(dlg).not.toHaveTextContent('Data written since the update is lost.')
    await u.click(within(dlg).getByRole('button', { name: 'Roll back' }))
    expect(await screen.findByText('Vedette software rolled back.', undefined, { timeout: 8000 })).toBeInTheDocument()
    const table = screen.getByRole('table', { name: 'Versions in use' })
    expect(within(table).getByText('0.1.10')).toBeInTheDocument()
  })

  it('changes the channel and mode; on an automatic box the check button says it installs, and the check starts the install', async () => {
    const u = user()
    renderApp('/settings/updates?tab=settings')
    await u.click(await screen.findByRole('button', { name: 'Automatic' }))
    expect(await screen.findByText(/a check you start here too, inside the maintenance window/)).toBeInTheDocument()
    await u.click(screen.getByRole('tab', { name: /^Vedette/ }))
    await u.click(screen.getByRole('button', { name: 'Check and install new releases' }))
    expect(await screen.findByText('Found Vedette 1.0.1. Updates are automatic, so the box is installing it now.')).toBeInTheDocument()
    expect(await screen.findByRole('heading', { name: 'Updating Vedette software to 1.0.1' })).toBeInTheDocument()
  })

  it('every check leaves a result line under the settings, not only a time', async () => {
    const u = user()
    sessionStore.set({ userId: 'u-admin' })
    const s = await (await fetch(`${location.origin}/api/v1/core/updates`)).json()
    renderApp('/settings/updates')
    await u.click(await screen.findByRole('button', { name: 'Check for Vedette releases' }))
    expect(await screen.findByText(/^Last checked /)).toBeInTheDocument() // the line says when; the table row says 1.0.1 is there
    expect(screen.getAllByText(/1\.0\.1/).length).toBeGreaterThan(0)
    const running = s.components.find((c: { id: string }) => c.id === 'software').version
    server.use(http.get('*/api/v1/core/updates', () => HttpResponse.json({ ...s, last_check: new Date().toISOString(), last_check_error: null, available: [] })))
    renderApp('/settings/updates')
    expect(await screen.findByText(/^Last checked /)).toBeInTheDocument()
    expect(screen.getAllByText(running).length).toBeGreaterThan(0) // the running release, once, in its table row
  })

  it('a rollback the release marks safe says the data is kept and what restarts; the run lists its steps in the order they run', async () => {
    const u = user()
    renderApp('/settings/updates')
    await u.click(await screen.findByRole('button', { name: /^Back to .*Vedette software/i }))
    const dlg = await screen.findByRole('dialog')
    expect(dlg).toHaveTextContent('Your data is kept: 0.1.10 reads the database as it is now')
    expect(dlg).toHaveTextContent('Every part of Vedette restarts, its sensor, scanner and traps too')
    await u.click(within(dlg).getByRole('button', { name: 'Roll back' }))
    expect(await screen.findByText(/^Step 1 of 2: switch the sensor, scanner and traps back first/)).toBeInTheDocument()
    expect(screen.getByText(/^Step 2 of 2: restart Vedette on the older version/)).toBeInTheDocument()
  })

  it('one update has one time: the ended run shows when it finished, and the version in use links to its notes', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const s = await (await fetch(`${location.origin}/api/v1/core/updates`)).json()
    const run = { id: 'ur1', action: 'update', component: 'software', from: '0.1.10', to: '1.0.0', status: 'done', steps: ['download', 'restart', 'start'], step: null, started_at: '2026-11-12T08:00:00Z', finished_at: '2026-11-12T08:06:00Z', user: 'admin@acme.example', error: null }
    server.use(http.get('*/api/v1/core/updates', () => HttpResponse.json({ ...s, run })))
    renderApp('/settings/updates')
    // The expected time is written once the page knows the organization's time zone: computed earlier, it would use the browser's.
    await screen.findByRole('table', { name: 'Versions in use' })
    expect(await screen.findByText(`Finished ${fmtDateTime('2026-11-12T08:06:00Z')}, admin@acme.example`)).toBeInTheDocument()
    expect(screen.queryByText(new RegExp(`Started ${fmtDateTime('2026-11-12T08:00:00Z')}`))).toBeNull()
    const running = s.components.find((c: { id: string }) => c.id === 'software').version
    expect(within(screen.getByRole('table', { name: 'Versions in use' })).getByRole('link', { name: `Notes of ${running}` })).toHaveAttribute('href', `https://github.com/KNT048/vedette/releases/tag/v${running}`)
  })

  it('a failed check says so under the settings with the reason, and a good check clears it', async () => {
    const u = user()
    checkScenario.set({ code: 'update_source_unreachable' })
    renderApp('/settings/updates')
    await u.click(await screen.findByRole('button', { name: 'Check for Vedette releases' }))
    // One status line: the failure with its reason, then the last good check, which stays.
    expect(await screen.findByText(/^Last check failed .+: Could not reach the update source \(github\.com\): it did not answer in time\. Try again later.* Last successful check /)).toBeInTheDocument()
    expect(screen.queryByText(/^Last checked |^Never checked/)).toBeNull()
    checkScenario.set({ code: null })
    await u.click(screen.getByRole('button', { name: 'Check for Vedette releases' }))
    await waitFor(() => expect(screen.queryByText(/^Last check failed/)).toBeNull())
  })

  it('a check that finds nothing newer says which version is running, not "failed"', async () => {
    const u = user()
    sessionStore.set({ userId: 'u-admin' })
    const s = await (await fetch(`${location.origin}/api/v1/core/updates`)).json()
    server.use(http.post('*/api/v1/core/updates/check', () => HttpResponse.json({ ...s, last_check: new Date().toISOString(), last_check_error: null, available: [], applied: 0 })))
    renderApp('/settings/updates')
    await u.click(await screen.findByRole('button', { name: 'Check for Vedette releases' }))
    const running = s.components.find((c: { id: string }) => c.id === 'software').version
    expect(await screen.findByText(`You're on the latest version (${running}).`)).toBeInTheDocument()
    expect(screen.queryByText(/failed/i)).toBeNull()
  })

  it('a build with no release: one status line that does not blame the network, no empty tables, the version in the sidebar', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const s = await (await fetch(`${location.origin}/api/v1/core/updates`)).json()
    const e = { at: new Date(Date.now() - 6 * 60_000).toISOString(), code: 'update_not_published', message: CHECK_FAILURES.update_not_published.message }
    server.use(http.get('*/api/v1/core/updates', () => HttpResponse.json({ ...s, last_check: null, last_check_error: e, managed: [], advisories: [] })))
    renderApp('/settings/updates')
    const line = await screen.findByText(/^Last check failed 6 minutes ago: No release found yet/)
    expect(line).not.toHaveTextContent(/github\.com|Never checked/)
    expect(screen.queryByText(/^Never checked/)).toBeNull()
    expect(screen.queryByText('No rows.')).toBeNull()
    expect(screen.getByText('None known yet.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'About Vedette security advisories' })).toHaveAccessibleDescription(/Advisories arrive with the signed update information/)
    const running = s.components.find((c: { id: string }) => c.id === 'software').version
    // the running version is one entry of the account menu, leading to Updates
    await userEvent.setup().click(screen.getAllByRole('button', { name: /^Account:/ })[0]!)
    await userEvent.setup().click(await screen.findByRole('menuitem', { name: `Vedette ${running}` }))
    expect(await screen.findByRole('tab', { name: /^Vedette/ })).toHaveAttribute('aria-selected', 'true')
  })

  it('the page is four tabs: Vedette (the default), Operating system, Packages managed, Settings', async () => {
    renderApp('/settings/updates')
    const tabs = await screen.findAllByRole('tab')
    expect(tabs.map((x) => x.textContent?.replace(/\s*\d.*$/, '').trim())).toEqual(['Vedette', 'Operating system', 'Packages managed', 'Settings'])
    expect(screen.getByRole('tab', { name: /^Vedette/ })).toHaveAttribute('aria-selected', 'true')
    expect(await screen.findByRole('table', { name: 'Versions in use' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Check for Vedette releases' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Stable' })).toBeNull()
    expect(screen.queryByRole('table', { name: 'Update history' })).toBeNull()
  })

  it('?tab= opens a tab: Settings has the channel, the update method and the history', async () => {
    renderApp('/settings/updates?tab=settings')
    expect(await screen.findByRole('button', { name: 'Stable' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Manual' })).toBeInTheDocument()
    expect(await screen.findByRole('table', { name: 'Update history' })).toBeInTheDocument()
    expect(screen.getByRole('tab', { name: 'Settings' })).toHaveAttribute('aria-selected', 'true')
    expect(screen.queryByRole('table', { name: 'Versions in use' })).toBeNull()
  })

  it('?tab=managed lists the pinned packages, and an unknown tab falls back to Vedette', async () => {
    const { unmount } = renderApp('/settings/updates?tab=managed')
    const managed = await screen.findByRole('table', { name: 'Packages managed by Vedette' })
    for (const n of ['nuclei', 'nuclei templates', 'OpenCanary', 'ZAP', 'OpenVAS (Greenbone Community Edition)']) expect(within(managed).getByText(n)).toBeInTheDocument()
    expect(within(managed).queryByText('nmap')).toBeNull() // nmap comes from the operating system packages
    unmount()
    renderApp('/settings/updates?tab=nope')
    expect(await screen.findByRole('table', { name: 'Versions in use' })).toBeInTheDocument()
  })

  it('an install that is running shows on every tab', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const s = await (await fetch(`${location.origin}/api/v1/core/updates`)).json()
    const run = { id: 'run-1', component: 'software', action: 'update', status: 'running', from: '1.0.0', to: '1.0.1', step: 'download', steps: ['download', 'verify', 'restart'], started_at: new Date().toISOString(), finished_at: null, user: 'admin@acme.example', error: null }
    server.use(http.get('*/api/v1/core/updates', () => HttpResponse.json({ ...s, run })))
    renderApp('/settings/updates')
    expect(await screen.findByRole('heading', { name: 'Updating Vedette software to 1.0.1' })).toBeInTheDocument()
    await user().click(screen.getByRole('tab', { name: 'Settings' }))
    expect(screen.getByRole('heading', { name: 'Updating Vedette software to 1.0.1' })).toBeInTheDocument()
  })

  describe('Packages managed: why the list can be empty', () => {
    const empty = async (extra: Record<string, unknown>) => {
      sessionStore.set({ userId: 'u-admin' })
      const s = await (await fetch(`${location.origin}/api/v1/core/updates`)).json()
      server.use(http.get('*/api/v1/core/updates', () => HttpResponse.json({ ...s, managed: [], ...extra })))
      renderApp('/settings/updates?tab=managed')
    }
    const sw = async (version: string) => {
      sessionStore.set({ userId: 'u-admin' })
      const s = await (await fetch(`${location.origin}/api/v1/core/updates`)).json()
      return { components: s.components.map((c: { id: string }) => (c.id === 'software' ? { ...c, version } : c)) }
    }
    it('the update information did not verify: says so and points to the Vedette tab', async () => {
      await empty({ last_check_error: { at: new Date().toISOString(), code: 'signature_invalid', message: 'The signature did not verify.' } })
      expect(await screen.findByText(/^This list could not be read: the update information of this box did not verify or could not be checked/)).toBeInTheDocument()
      expect(screen.getByRole('link', { name: 'See the error on the Vedette tab.' })).toHaveAttribute('href', '/settings/updates?tab=vedette')
      expect(screen.queryByText('None listed.')).toBeNull()
    })
    it('a build that is not a published release: says it has no signed package list', async () => {
      await empty({ ...(await sw('0.1.9-test.n103')), last_check_error: null })
      expect(await screen.findByText('This build is not a published release, so it has no signed package list.')).toBeInTheDocument()
      expect(screen.queryByText('None listed.')).toBeNull()
    })
    it('otherwise a short "None listed."', async () => {
      await empty({ ...(await sw('0.1.9')), last_check_error: null })
      expect(await screen.findByText('None listed.')).toBeInTheDocument()
      expect(screen.getByRole('button', { name: 'About None listed.' })).toHaveAccessibleDescription(/nuclei and its template pack, OpenCanary, ZAP and OpenVAS/)
    })
  })

  it('offline bundle: a wrong signature is refused, a right signature is installed', async () => {
    const u = user()
    renderApp('/settings/updates')
    const input = await screen.findByLabelText('Bundle file')
    const items = [{ component: 'pack-parsers', version: '1.4.1', channel: 'stable' }]
    const created_at = '2026-11-06T00:00:00Z'
    const bad = JSON.stringify({ format: 'vedette-bundle/1', created_at, items, signature: 'mock-sig-00000000' })
    await u.upload(input, new File([bad], 'bad.json', { type: 'application/json' }))
    expect(await screen.findByText(/Invalid signature/)).toBeInTheDocument()
    const good = JSON.stringify({ format: 'vedette-bundle/1', created_at, items, signature: mockSign(JSON.stringify(items) + created_at) })
    await u.upload(input, new File([good], 'good.json', { type: 'application/json' }))
    expect(await screen.findByText('Bundle imported, 1 new items installed.')).toBeInTheDocument()
  })

  it('v1: no offline bundle on the Updates page, and no sentence that points to one', async () => {
    bundleFlag.BUNDLE_IN_UI = false
    try {
      renderApp('/settings/updates')
      await screen.findByRole('table', { name: 'Versions in use' })
      expect(screen.queryByRole('heading', { name: 'Bundle for air-gapped networks' })).toBeNull()
      expect(screen.queryByRole('button', { name: /bundle/i })).toBeNull()
      expect(screen.queryByLabelText('Bundle file')).toBeNull()
      expect(screen.getByRole('main')).not.toHaveTextContent(/bundle/i) // toasts of earlier tests sit outside main
    } finally { bundleFlag.BUNDLE_IN_UI = true }
  })

  it('view only: cannot update', async () => {
    renderApp('/settings/updates', { role: 'viewer' })
    expect(await screen.findByRole('button', { name: 'Update Vedette software' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Check for Vedette releases' })).toBeDisabled()
    await expectNoA11yViolations()
  })

  it('version comparison', () => {
    expect(compareVersion('0.9.4', '0.10.0-beta.1')).toBe(-1)
    expect(compareVersion('0.10.0', '0.10.0-beta.1')).toBe(1)
    expect(compareVersion('20261106.08', '20261106.12')).toBe(-1)
    expect(toBase64('á')).toBe('w6E=')
  })
})

describe('core: MCP (S-MCP-1)', () => {
  it('turn on, create a token shown only once, revoke (a refused revoke stays in its dialog)', async () => {
    const u = user()
    renderApp('/settings/mcp')
    expect(await screen.findByText(/^MCP server is off/)).toBeInTheDocument()
    await u.click(screen.getByRole('switch', { name: 'Turn on MCP server' }))
    expect(await screen.findByText('127.0.0.1:8765')).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Create token' })) // opens the dialog
    const form = await screen.findByRole('dialog', { name: 'Create token' })
    await u.click(within(form).getByRole('button', { name: 'Create token' }))
    expect(await screen.findByText('Name the token so you know which one to revoke later.')).toBeInTheDocument()
    await u.type(screen.getByLabelText('Token name'), 'Claude Desktop')
    await u.click(within(form).getByRole('button', { name: 'Create token' }))
    const dlg = await screen.findByRole('dialog', { name: 'Token Claude Desktop created' })
    expect(document.querySelector('[role=dialog] pre code')!.textContent).toMatch(/^vmcp_[0-9a-f]{32}$/)
    await u.click(within(dlg).getByRole('button', { name: 'I have copied it' }))
    const row = (await screen.findByText('Claude Desktop', { selector: 'span' })).closest('tr')!
    expect(row.textContent).not.toMatch(/vmcp_/)
    await u.click(within(row).getByRole('button', { name: 'Revoke token Claude Desktop' }))
    const ask = await screen.findByRole('dialog', { name: 'Revoke token Claude Desktop?' })
    await u.click(within(ask).getByRole('button', { name: 'Cancel' }))
    expect(within(row).getByText('Claude Desktop')).toBeInTheDocument()
    // a refused revoke says why inside the dialog, which stays open; asked again, the dialog starts clean
    server.use(http.delete('*/api/v1/core/mcp/tokens/:id', () => HttpResponse.json({ error: { code: 'busy', message: 'The token list is being saved; try again.' } }, { status: 503 }), { once: true }))
    await u.click(within(row).getByRole('button', { name: 'Revoke token Claude Desktop' }))
    const refused = await screen.findByRole('dialog', { name: 'Revoke token Claude Desktop?' })
    await u.click(within(refused).getByRole('button', { name: 'Revoke' }))
    expect(await within(refused).findByRole('alert')).toHaveTextContent('The token list is being saved; try again.')
    expect(screen.getByRole('dialog', { name: 'Revoke token Claude Desktop?' })).toBe(refused)
    await u.click(within(refused).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await u.click(within(row).getByRole('button', { name: 'Revoke token Claude Desktop' }))
    const again = await screen.findByRole('dialog', { name: 'Revoke token Claude Desktop?' })
    expect(within(again).queryByRole('alert')).toBeNull()
    await u.click(within(again).getByRole('button', { name: 'Revoke' }))
    expect(await screen.findByText('No tokens yet. Create one so an outside tool can connect.')).toBeInTheDocument()
    expect(screen.getByRole('table', { name: 'Tools the MCP server offers' })).toBeInTheDocument()
    await expectNoA11yViolations()
  })
  it('the switch is the module: off, no /core/mcp path answers and the page asks for none', async () => {
    const u = user()
    setModule('mcp-server', true)
    renderApp('/settings/mcp')
    expect(await screen.findByText(/^MCP server is on, read-only, 0 tokens/)).toBeInTheDocument()
    const real = globalThis.fetch
    const asked: string[] = []
    const spy = vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => { asked.push(String(input instanceof Request ? input.url : input)); return real(input, init) })
    await u.click(screen.getByRole('switch', { name: 'Turn off MCP server' }))
    expect(await screen.findByText(/^MCP server is off/)).toBeInTheDocument()
    expect(await screen.findByRole('switch', { name: 'Turn on MCP server' })).toBeInTheDocument()
    expect(asked.filter((x) => x.endsWith('/api/v1/core/mcp'))).toEqual([]) // no 404 call once it is off
    spy.mockRestore()
    expect(modulesStore.get().find((m) => m.id === 'mcp-server')?.enabled).toBe(false)
    expect(screen.queryByText('127.0.0.1:8765')).not.toBeInTheDocument()
    expect((await call('/core/mcp', 'GET')).status).toBe(404)
    expect((await call('/core/mcp/tokens', 'POST', { name: 'x', scopes: ['feeds'] })).status).toBe(404)
    expect((await call('/core/mcp/tokens/t-1', 'DELETE')).status).toBe(404)
  })
  it('a port another program holds is said plainly, so no token goes to it', async () => {
    setModule('mcp-server', true)
    server.use(http.get('*/api/v1/core/mcp', () => HttpResponse.json({ enabled: true, bind: '127.0.0.1', port: 8765, endpoint: 'http://127.0.0.1:8765/mcp', listening: false,
      listen_error: 'The port 127.0.0.1:8765 could not be opened: another program may hold it. Vedette tries again every 15 seconds.', tokens: [], tools: [], scopes: ['assets'] })))
    renderApp('/settings/mcp')
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('could not be opened')
    expect(alert).toHaveTextContent('Do not give a token to this address')
  })
  it('refuses what the server refuses: bad name, unknown scope, an 11th token', async () => {
    setModule('mcp-server', true)
    renderApp('/settings/mcp') // signs the admin in
    await screen.findByText(/^MCP server is on, read-only, 0 tokens/)
    const create = (b: object) => call('/core/mcp/tokens', 'POST', b)
    expect(await errCode(await create({ name: '<b>', scopes: ['feeds'] }))).toBe('invalid_name')
    expect(await errCode(await create({ name: 'ok', scopes: ['feeds', 'secrets'] }))).toBe('invalid_scopes')
    expect(await errCode(await create({ name: 'ok', scopes: [] }))).toBe('invalid_scopes')
    for (let i = 0; i < 10; i++) expect((await create({ name: `t${i}`, scopes: ['feeds'] })).status).toBe(201)
    expect(await errCode(await create({ name: 'eleven', scopes: ['feeds'] }))).toBe('too_many')
  })
})

describe('core: account', () => {
  it('change password: a wrong old password, then success', async () => {
    const u = user()
    renderApp('/settings/account?tab=sign-in')
    await u.click(await screen.findByRole('button', { name: 'Change password' })) // the form opens in a dialog
    const dlg = await screen.findByRole('dialog', { name: 'Change password' })
    await u.type(within(dlg).getByLabelText('Current password'), 'sai-roi')
    await u.type(within(dlg).getByLabelText('New password'), 'mat-khau-moi-rat-dai')
    await u.type(within(dlg).getByLabelText('Repeat new password'), 'mat-khau-moi-rat-dai')
    await u.click(within(dlg).getByRole('button', { name: 'Change password' }))
    expect(await within(dlg).findByText('The current password is wrong.')).toBeInTheDocument()
    await u.clear(within(dlg).getByLabelText('Current password'))
    await u.type(within(dlg).getByLabelText('Current password'), 'vedette-demo')
    await u.click(within(dlg).getByRole('button', { name: 'Change password' }))
    expect(await screen.findByText('Password changed.')).toBeInTheDocument()
    expect(usersStore.get().find((x) => x.id === 'u-admin')!.password).toBe('mat-khau-moi-rat-dai')
  })

  it('turn on 2FA with a real TOTP code, a wrong code is refused, then turn off with the password', async () => {
    const u = user()
    renderApp('/settings/account?tab=sign-in')
    const start = await screen.findByRole('button', { name: 'Set up authenticator app' })
    // The current password comes first; a start without it asks for it under the field
    await u.click(start)
    expect(await screen.findByText('Enter your current password first.')).toBeInTheDocument()
    expect(screen.getByLabelText('Your current password')).toHaveFocus()
    await u.type(screen.getByLabelText('Your current password'), 'wrong password here')
    await u.click(start)
    expect(await screen.findByText(/The password is needed to turn on two-step sign-in/)).toBeInTheDocument()
    expect(screen.queryByRole('img', { name: 'QR code for your authenticator app' })).not.toBeInTheDocument()
    await u.clear(screen.getByLabelText('Your current password'))
    await u.type(screen.getByLabelText('Your current password'), 'vedette-demo')
    await u.click(start)
    const key = (await screen.findByText(/^[A-Z2-7]{32}$/)).textContent!
    const otpauth = screen.getByText(/^otpauth:\/\/totp\/Vedette:/).textContent!
    // QR drawn locally: black modules on white with a 4-module quiet zone, own accessible name
    const qr = screen.getByRole('img', { name: 'QR code for your authenticator app' })
    const size = encode(otpauth, { ecc: 'M', border: 0 }).size
    expect(qr.getAttribute('viewBox')).toBe(`0 0 ${size + 8} ${size + 8}`)
    expect(qr.querySelector('rect')).toHaveAttribute('fill', 'white')
    const d = qr.querySelector('path')!.getAttribute('d')!
    const xs = [...d.matchAll(/M(\d+) (\d+)h/g)].map((m) => [Number(m[1]), Number(m[2])] as const)
    expect(xs.length).toBeGreaterThan(100)
    expect(Math.min(...xs.map(([x]) => x))).toBeGreaterThanOrEqual(4)
    expect(Math.max(...xs.map(([x, y]) => Math.max(x, y)))).toBeLessThanOrEqual(size + 3)
    expect(screen.getByText('Scan this QR code with your authenticator app, or enter the key by hand.')).toBeInTheDocument()
    // Three steps recommending Google Authenticator, with both stores
    expect(screen.getByRole('link', { name: 'App Store (iPhone)' })).toHaveAttribute('href', 'https://apps.apple.com/app/google-authenticator/id388497605')
    expect(screen.getByRole('link', { name: 'Google Play (Android)' })).toHaveAttribute('href', 'https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2')
    expect(screen.getByText(/tap \+ and choose Scan a QR code/)).toBeInTheDocument()
    expect(screen.queryByRole('alert')).toBeNull() // no error before anything is typed
    await u.type(screen.getByLabelText('6-digit code'), '000000')
    await u.click(screen.getByRole('button', { name: 'Confirm and turn on' }))
    expect(await screen.findByText(/Wrong code/)).toBeInTheDocument()
    await u.clear(screen.getByLabelText('6-digit code'))
    await u.type(screen.getByLabelText('6-digit code'), await totpAt(key, Date.now()))
    await u.click(screen.getByRole('button', { name: 'Confirm and turn on' }))
    expect(await screen.findByText('Two-step sign-in is on.')).toBeInTheDocument()
    expect(usersStore.get().find((x) => x.id === 'u-admin')!.twofa).toBe(true)
    await u.click(screen.getByRole('button', { name: 'Turn off two-step sign-in' }))
    await u.type(screen.getByLabelText('Current password', { selector: '#twofa-off-pw' }), 'vedette-demo')
    await u.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Turn off' }))
    await waitFor(() => expect(usersStore.get().find((x) => x.id === 'u-admin')!.twofa).toBe(false))
  })

  it('ends other sessions, a11y clean', async () => {
    const u = user()
    renderApp('/settings/account?tab=sessions', { role: 'viewer' })
    await u.click(await screen.findByRole('button', { name: 'End session Firefox on Windows at 192.168.10.61' }))
    expect(await screen.findByText('Session ended.')).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('short device label with the raw text as tooltip; a guessable new password is refused under New password', async () => {
    const u = user()
    renderApp('/settings/account?tab=sessions')
    const label = await screen.findByText('Firefox on Windows')
    expect(label).toHaveAttribute('title', expect.stringMatching(/^Mozilla\/5\.0 \(Windows NT 10\.0/))
    await u.click(screen.getByRole('button', { name: 'Change password' }))
    const dlg = await screen.findByRole('dialog', { name: 'Change password' })
    await u.type(within(dlg).getByLabelText('Current password'), 'vedette-demo')
    await u.type(within(dlg).getByLabelText('New password'), 'password1234')
    await u.type(within(dlg).getByLabelText('Repeat new password'), 'password1234')
    await u.click(within(dlg).getByRole('button', { name: 'Change password' }))
    expect(await screen.findByText(/^This password is too easy to guess/)).toBeInTheDocument()
    expect(screen.getByLabelText('New password')).toHaveAttribute('aria-invalid', 'true')
    expect(usersStore.get().find((x) => x.id === 'u-admin')!.password).toBe('vedette-demo')
  })

  it('two-step on: an administrator sees the box-console reset with their email, another user is told to ask an administrator', async () => {
    usersStore.update((l) => l.map((x) => (x.id === 'u-admin' || x.id === 'u-op' ? { ...x, twofa: true, twofa_method: 'app' } : x)))
    const { unmount } = renderApp('/settings/account?tab=sign-in')
    expect(await screen.findByText("sudo podman exec vedette-core /vedette reset-admin 'admin@acme.example'")).toBeInTheDocument()
    unmount()
    renderApp('/settings/account?tab=sign-in', { role: 'operator' })
    expect(await screen.findByText(/Ask an admin to reset it in Settings → Users/)).toBeInTheDocument()
    expect(screen.queryByText(/reset-admin/)).not.toBeInTheDocument()
  })

  it('two-step on, container install: the console reset uses docker exec and says what to write for Podman', async () => {
    usersStore.update((l) => l.map((x) => (x.id === 'u-admin' ? { ...x, twofa: true, twofa_method: 'app' } : x)))
    installStore.set({ kind: 'container' })
    renderApp('/settings/account?tab=sign-in')
    expect(await screen.findByText("docker exec vedette-core /vedette reset-admin 'admin@acme.example'")).toBeInTheDocument()
    expect(screen.getByText('If you run Vedette with Podman, write podman exec instead of docker exec.')).toBeInTheDocument()
    expect(screen.queryByText(/sudo podman/)).not.toBeInTheDocument()
  })
})

// ---------- two kinds of two-step sign-in ----------
const call = (path: string, method = 'POST', body: object = {}) => fetch(`${location.origin}/api/v1${path}`, { method, body: method === 'GET' ? undefined : JSON.stringify(body) })
const errCode = async (r: Response) => ((await r.json()) as { error: { code: string } }).error.code
const setUser = (id: string, patch: object) => usersStore.update((l) => l.map((x) => (x.id === id ? { ...x, ...patch } : x)))
const slot = (id: string) => emailCodes.get()[id]!
const ageCode = (id: string, ms: number) => emailCodes.update((all) => ({ ...all, [id]: { ...all[id]!, pending: all[id]!.pending && { ...all[id]!.pending!, sent_at: all[id]!.pending!.sent_at - ms, expires: all[id]!.pending!.expires - ms }, sends: all[id]!.sends } }))
const startEmail = (password = 'vedette-demo') => call('/core/account/2fa/email/start', 'POST', { password })
const startApp = (password = 'vedette-demo') => call('/core/account/2fa/start', 'POST', { password })
const loginAs = (email: string, extra: object = {}) => call('/auth/login', 'POST', { email, password: 'vedette-demo', ...extra })

describe('core: turning two-step on needs the current password', () => {
  it('both start calls refuse a wrong or missing password and create nothing', async () => {
    sessionStore.set({ userId: 'u-admin' })
    for (const body of [{}, { password: '' }, { password: 'wrong' }]) {
      expect(await errCode(await call('/core/account/2fa/start', 'POST', body))).toBe('wrong_password')
      expect(await errCode(await call('/core/account/2fa/email/start', 'POST', body))).toBe('wrong_password')
    }
    expect(emailCodes.get()['u-admin']).toBeUndefined() // no code was issued
    expect(await errCode(await call('/core/account/2fa/confirm', 'POST', { code: '123456' }))).toBe('no_pending') // no key was made
    expect((await startApp()).status).toBe(200)
    expect((await startEmail()).status).toBe(200)
  })
})

describe('core: two-step sign-in, email code method', () => {
  it('account: both methods are offered; email is enabled when the email channel is on', async () => {
    const u = user()
    renderApp('/settings/account?tab=sign-in')
    await screen.findByRole('button', { name: 'Set up authenticator app' })
    await u.type(screen.getByLabelText('Your current password'), 'vedette-demo')
    expect(screen.getByRole('button', { name: 'Set up authenticator app' })).toBeEnabled()
    expect(screen.getByRole('button', { name: 'Set up email code' })).toBeEnabled()
    expect(screen.getByText(/emails a 6-digit code to your sign-in address, a•••@acme\.example/)).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('account: email option is disabled with the reason when the channel is removed; admins get a link, others are told to ask', async () => {
    sessionStore.set({ userId: 'u-admin' })
    expect((await call('/notify/channels/email', 'DELETE')).status).toBe(204)
    const { unmount } = renderApp('/settings/account?tab=sign-in')
    const btn = await screen.findByRole('button', { name: 'Set up email code' })
    expect(btn).toBeDisabled()
    await user().type(screen.getByLabelText('Your current password'), 'vedette-demo')
    expect(btn).toBeDisabled() // the password alone does not enable it: the channel is missing
    expect(screen.getByText(/Email codes need a working email channel: set it up, turn it on and send a test message that succeeds first\./)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open alert channels' })).toHaveAttribute('href', '/settings/channels')
    expect((await startEmail()).status).toBe(409)
    expect(screen.getByRole('button', { name: 'Set up authenticator app' })).toBeEnabled()
    unmount()
    renderApp('/settings/account?tab=sign-in', { role: 'viewer' })
    expect(await screen.findByText(/Ask an admin to set up the email channel\./)).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Open alert channels' })).not.toBeInTheDocument()
  })

  it('account: a saved email channel whose test has not succeeded cannot be chosen yet; a successful test enables it', async () => {
    sessionStore.set({ userId: 'u-admin' })
    const saved = { enabled: true, min_severity: 'high', fields: { host: 'smtp.acme.example', port: '587', security: 'starttls', username: 'alerts@acme.example', from: 'alerts@acme.example', to: 'it@acme.example' }, secret: 'pass-word-1' }
    expect((await call('/notify/channels/email', 'PUT', saved)).status).toBe(200) // saving clears the last test
    const { unmount } = renderApp('/settings/account?tab=sign-in')
    await user().type(await screen.findByLabelText('Your current password'), 'vedette-demo')
    expect(screen.getByRole('button', { name: 'Set up email code' })).toBeDisabled()
    expect(screen.getByText(/send a test message that succeeds first/)).toBeInTheDocument()
    expect((await startEmail()).status).toBe(409)
    unmount()
    expect(((await (await call('/notify/channels/email/test')).json()) as { ok: boolean }).ok).toBe(true)
    renderApp('/settings/account?tab=sign-in')
    await user().type(await screen.findByLabelText('Your current password'), 'vedette-demo')
    expect(screen.getByRole('button', { name: 'Set up email code' })).toBeEnabled()
  })

  it('account: Notifications module off is a separate reason', async () => {
    setModule('notify', false)
    renderApp('/settings/account?tab=sign-in')
    expect(await screen.findByRole('button', { name: 'Set up email code' })).toBeDisabled()
    expect(screen.getByText('Email codes need the Notifications module, which is off.')).toBeInTheDocument()
  })

  it('setup: code goes to the masked sign-in email, wrong tries are counted, 5 wrong cancel the code, the right code turns it on', async () => {
    const u = user()
    renderApp('/settings/account?tab=sign-in')
    await u.type(await screen.findByLabelText('Your current password'), 'vedette-demo')
    await u.click(await screen.findByRole('button', { name: 'Set up email code' }))
    expect(await screen.findByText(/We sent a 6-digit code to a•••@acme\.example/)).toBeInTheDocument()
    const code = slot('u-admin').pending!.code
    expect(code).toMatch(/^\d{6}$/)
    expect(screen.getByTestId('preview-code')).toHaveTextContent(`Preview build: the email would contain ${code}`)
    expect(screen.getByRole('button', { name: /^Send a new code in \d+ s$/ })).toBeDisabled()
    const wrong = code === '000000' ? '111111' : '000000'
    const field = screen.getByLabelText('6-digit code')
    await u.type(field, wrong)
    await u.click(screen.getByRole('button', { name: 'Confirm and turn on' }))
    expect(await screen.findByText('Wrong code. 4 tries left.')).toBeInTheDocument()
    expect(usersStore.get().find((x) => x.id === 'u-admin')!.twofa).toBe(false)
    for (const left of [3, 2, 1]) {
      await u.click(screen.getByRole('button', { name: 'Confirm and turn on' }))
      expect(await screen.findByText(`Wrong code. ${left} ${left === 1 ? 'try' : 'tries'} left.`)).toBeInTheDocument()
    }
    await u.click(screen.getByRole('button', { name: 'Confirm and turn on' }))
    expect(await screen.findByText('Too many wrong codes. Ask for a new code.')).toBeInTheDocument()
    // the cancelled code no longer works even when typed correctly
    await u.clear(field)
    await u.type(field, code)
    await u.click(screen.getByRole('button', { name: 'Confirm and turn on' }))
    expect(await screen.findByText('No code is waiting. Ask for a new code.')).toBeInTheDocument()
    // a new code after the cooldown works
    ageCode('u-admin', 61_000)
    expect((await startEmail()).status).toBe(200)
    const fresh = slot('u-admin').pending!.code
    await u.clear(field)
    await u.type(field, fresh)
    await u.click(screen.getByRole('button', { name: 'Confirm and turn on' }))
    expect((await screen.findAllByText('Two-step sign-in is on.')).length).toBeGreaterThan(0)
    const me = usersStore.get().find((x) => x.id === 'u-admin')!
    expect(me).toMatchObject({ twofa: true, twofa_method: 'email' })
    expect(await screen.findByText('On: Email code')).toBeInTheDocument()
    expect(auditStore.get().some((r) => r.action === 'account.2fa_on' && r.detail === 'email code')).toBe(true)
    // switching: a second method cannot be started while one is on
    expect((await startApp()).status).toBe(409)
    expect((await startEmail()).status).toBe(409)
  })

  it('codes: expire after 10 minutes, single use, 60 s resend wait, 5 sends per hour', async () => {
    sessionStore.set({ userId: 'u-admin' })
    expect((await startEmail()).status).toBe(200)
    const first = slot('u-admin').pending!
    expect(first.expires - first.sent_at).toBe(10 * 60_000)
    const soon = await startEmail()
    expect(soon.status).toBe(429)
    const body = (await soon.json()) as { error: { code: string; message: string; retry_after: number } }
    expect(body.error).toMatchObject({ code: 'resend_too_soon' })
    expect(body.error.retry_after).toBeGreaterThan(0)
    expect(body.error.message).toMatch(/^Wait \d+ seconds before asking for a new code\.$/)
    // expiry
    ageCode('u-admin', 10 * 60_000 + 1)
    const late = await call('/core/account/2fa/email/confirm', 'POST', { code: first.code })
    expect(late.status).toBe(400)
    expect(await late.json()).toMatchObject({ error: { code: 'code_expired', message: 'This code has expired. Ask for a new code.' } })
    // 5 sends per hour: sends 2..5 pass (aging only the cooldown), the 6th is refused
    for (let i = 0; i < 4; i += 1) { ageCode('u-admin', 61_000); expect((await startEmail()).status).toBe(200) }
    ageCode('u-admin', 61_000)
    const many = await startEmail()
    expect(many.status).toBe(429)
    expect(await many.json()).toMatchObject({ error: { code: 'too_many_codes', message: 'Too many codes were sent in the last hour. Try again later.' } })
  })

  it('login: an email-method user gets a code sent, the page says where, preview note, resend with cooldown; wrong code refused; right code signs in; code is single use', async () => {
    const u = user()
    setUser('u-op', { twofa: true, twofa_method: 'email' })
    renderApp('/login', { role: null })
    await u.type(await screen.findByLabelText('Email'), 'it@acme.example')
    await u.type(screen.getByLabelText('Password'), 'vedette-demo')
    await u.click(screen.getByRole('button', { name: 'Sign in' }))
    const field = await screen.findByLabelText('6-digit code')
    expect(field).toHaveAttribute('autocomplete', 'one-time-code')
    expect(field).toHaveFocus()
    expect(screen.getByText('We sent a 6-digit code to i•••@acme.example. It expires in 10 minutes.')).toBeInTheDocument()
    const code = slot('u-op').pending!.code
    expect(screen.getByTestId('preview-code')).toHaveTextContent(code)
    expect(await screen.findByRole('button', { name: /^Send a new code in \d+ s$/ })).toBeDisabled()
    expect(sessionStore.get().userId).toBeNull()
    // wrong code
    await u.type(field, code === '000000' ? '111111' : '000000')
    await u.click(screen.getByRole('button', { name: 'Verify' }))
    expect(await screen.findByText('Wrong code. 4 tries left.')).toBeInTheDocument()
    expect(sessionStore.get().userId).toBeNull()
    // resend after the 60 s wait (the page countdown follows the clock)
    ageCode('u-op', 61_000)
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() })
    try { vi.setSystemTime(Date.now() + 61_000) } catch { /* ignore */ }
    await waitFor(() => expect(screen.getByRole('button', { name: 'Send a new code' })).toBeEnabled(), { timeout: 3000 })
    await u.click(screen.getByRole('button', { name: 'Send a new code' }))
    expect(await screen.findByText('A new code was sent to i•••@acme.example.')).toBeInTheDocument()
    vi.useRealTimers()
    const fresh = slot('u-op').pending!.code
    await waitFor(() => expect(screen.getByTestId('preview-code')).toHaveTextContent(fresh))
    await u.type(screen.getByLabelText('6-digit code'), fresh)
    await u.click(screen.getByRole('button', { name: 'Verify' }))
    await screen.findByRole('heading', { level: 1, name: /^Today/ }) // Home is shown (its loading heading is replaced once its data arrives, so the element itself is not kept)
    expect(sessionStore.get().userId).toBe('u-op')
    // single use: the same code does nothing the second time
    sessionStore.set({ userId: null })
    const again = await loginAs('it@acme.example', { code: fresh })
    expect(again.status).toBe(400)
    expect(await errCode(again)).toBe('no_code')
    expect(sessionStore.get().userId).toBeNull()
  })

  it('login API: the code step carries method and masked sent_to; app users get method app and no code is sent', async () => {
    setUser('u-op', { twofa: true, twofa_method: 'email' })
    setUser('u-view', { twofa: true })
    const a = await loginAs('it@acme.example')
    expect(a.status).toBe(200)
    expect(await a.json()).toMatchObject({ ok: false, twofa: { method: 'email', sent_to: 'i•••@acme.example', resend_after: 60 } })
    // reloading the page and signing in again within 60 s keeps the code instead of spending another send
    const code = slot('u-op').pending!.code
    const b = await loginAs('it@acme.example')
    expect(b.status).toBe(200)
    expect(slot('u-op').pending!.code).toBe(code)
    expect(slot('u-op').sends).toHaveLength(1)
    const c = await loginAs('director@acme.example')
    expect(c.status).toBe(200)
    const cb = ((await c.json()) as { ok: boolean; twofa: Record<string, unknown> })
    expect(cb).toMatchObject({ ok: false, twofa: { method: 'app' } })
    expect(cb.twofa.sent_to).toBeUndefined()
    expect(emailCodes.get()['u-view']).toBeUndefined()
  })

  it('login API: resend needs the password, obeys the 60 s wait, and only works for email users', async () => {
    setUser('u-op', { twofa: true, twofa_method: 'email' })
    await loginAs('it@acme.example')
    const soon = await call('/auth/login/resend-code', 'POST', { email: 'it@acme.example', password: 'vedette-demo' })
    expect(soon.status).toBe(429)
    expect(await errCode(soon)).toBe('resend_too_soon')
    expect(await errCode(await call('/auth/login/resend-code', 'POST', { email: 'it@acme.example', password: 'wrong' }))).toBe('invalid_credentials')
    expect(await errCode(await call('/auth/login/resend-code', 'POST', { email: 'director@acme.example', password: 'vedette-demo' }))).toBe('not_email_method')
    ageCode('u-op', 61_000)
    const ok = await call('/auth/login/resend-code', 'POST', { email: 'it@acme.example', password: 'vedette-demo' })
    expect(ok.status).toBe(200)
    expect(await ok.json()).toMatchObject({ sent_to: 'i•••@acme.example', resend_after: 60 })
  })

  it('login: when the email channel is off an email-method user is refused (never password-only), with a clear message', async () => {
    const u = user()
    setUser('u-op', { twofa: true, twofa_method: 'email' })
    sessionStore.set({ userId: 'u-admin' })
    await call('/notify/channels/email', 'DELETE')
    sessionStore.set({ userId: null })
    const r = await loginAs('it@acme.example')
    expect(r.status).toBe(503)
    expect(await errCode(r)).toBe('twofa_email_unavailable')
    expect(sessionStore.get().userId).toBeNull()
    renderApp('/login', { role: null })
    await u.type(await screen.findByLabelText('Email'), 'it@acme.example')
    await u.type(screen.getByLabelText('Password'), 'vedette-demo')
    await u.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText('Two-step email codes cannot be sent right now. Ask an administrator to turn the email channel back on, or to reset your two-step sign-in.')).toBeInTheDocument()
    expect(sessionStore.get().userId).toBeNull()
    expect(screen.queryByLabelText('6-digit code')).not.toBeInTheDocument()
  })

  it('login: after 10 wrong passwords the page says how long to wait, and the right password waits too (S-CORE-3)', async () => {
    const u = user()
    for (let i = 0; i < 10; i++) {
      const r = await fetch(`${location.origin}/api/v1/auth/login`, { method: 'POST', body: JSON.stringify({ email: 'it@acme.example', password: `wrong password ${i}` }) })
      expect(r.status).toBe(400)
    }
    renderApp('/login', { role: null })
    await u.type(await screen.findByLabelText('Email'), 'it@acme.example')
    await u.type(screen.getByLabelText('Password'), 'vedette-demo')
    await u.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText(/^Too many failed sign-in attempts\. Try again in \d+ seconds\.$/)).toBeInTheDocument()
    expect(sessionStore.get().userId).toBeNull()
  })

  it('login: an authenticator-app user still sees the authenticator copy and no resend button', async () => {
    const u = user()
    setUser('u-op', { twofa: true })
    renderApp('/login', { role: null })
    await u.type(await screen.findByLabelText('Email'), 'it@acme.example')
    await u.type(screen.getByLabelText('Password'), 'vedette-demo')
    await u.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByText(/Enter the 6-digit code your authenticator app shows/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Send a new code/ })).not.toBeInTheDocument()
    expect(screen.queryByTestId('preview-code')).not.toBeInTheDocument()
  })

  it('turning two-step off (with the password) works for the email method too', async () => {
    const u = user()
    setUser('u-admin', { twofa: true, twofa_method: 'email' })
    renderApp('/settings/account?tab=sign-in')
    expect(await screen.findByText(/Vedette emails to a•••@acme\.example/)).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Turn off two-step sign-in' }))
    await u.type(screen.getByLabelText('Current password', { selector: '#twofa-off-pw' }), 'vedette-demo')
    await u.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Turn off' }))
    await waitFor(() => expect(usersStore.get().find((x) => x.id === 'u-admin')).toMatchObject({ twofa: false, twofa_method: null }))
  })
})

describe('core: admin reset of two-step sign-in', () => {
  it('users list shows the method; reset asks first, turns it off and writes an audit entry', async () => {
    const u = user()
    setUser('u-op', { twofa: true, twofa_method: 'email' })
    setUser('u-view', { twofa: true })
    renderApp('/settings/users')
    const text = (await screen.findByRole('list', { name: 'Users' })).textContent ?? ''
    expect(text).toContain('Email code')
    expect(text).toContain('Authenticator app')
    await u.click(screen.getByRole('button', { name: 'More actions for Director' }))
    expect(await screen.findByRole('menuitem', { name: 'Reset two-step sign-in…' })).toBeInTheDocument()
    await u.keyboard('{Escape}')
    await u.click(screen.getByRole('button', { name: 'More actions for IT Operator' }))
    await u.click(await screen.findByRole('menuitem', { name: 'Reset two-step sign-in…' }))
    const dlg = await screen.findByRole('dialog', { name: 'Reset two-step sign-in for IT Operator?' })
    expect(usersStore.get().find((x) => x.id === 'u-op')!.twofa).toBe(true)
    await u.click(within(dlg).getByRole('button', { name: 'Reset two-step sign-in' }))
    await waitFor(() => expect(usersStore.get().find((x) => x.id === 'u-op')).toMatchObject({ twofa: false, twofa_method: null }))
    const entry = auditStore.get().find((r) => r.action === 'user.2fa_reset')!
    expect(entry).toMatchObject({ user: 'admin@acme.example', target: 'it@acme.example', detail: 'was email code' })
    expect(await screen.findByText('Two-step sign-in was reset.')).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'More actions for IT Operator' }))
    expect(screen.queryByRole('menuitem', { name: 'Reset two-step sign-in…' })).not.toBeInTheDocument()
    await u.keyboard('{Escape}')
    // the reset user signs in with the password alone again
    expect((await loginAs('it@acme.example')).status).toBe(200)
  })

  it('an administrator cannot reset their own; non-admins are refused; users without two-step have no reset', async () => {
    const u = user()
    setUser('u-admin', { twofa: true })
    renderApp('/settings/users')
    await u.click(await screen.findByRole('button', { name: 'More actions for Admin' }))
    expect(await screen.findByRole('menuitem', { name: 'Reset two-step sign-in…' })).toHaveAttribute('aria-disabled', 'true')
    await u.keyboard('{Escape}')
    await u.click(screen.getByRole('button', { name: 'More actions for IT Operator' }))
    expect(screen.queryByRole('menuitem', { name: 'Reset two-step sign-in…' })).not.toBeInTheDocument()
    await u.keyboard('{Escape}')
    const self = await call('/core/users/u-admin/2fa/reset')
    expect(self.status).toBe(400)
    expect(await errCode(self)).toBe('self_reset')
    expect(await errCode(await call('/core/users/u-op/2fa/reset'))).toBe('not_on')
    sessionStore.set({ userId: 'u-op' })
    expect((await call('/core/users/u-view/2fa/reset')).status).toBe(403)
  })
})

describe('core: turning off Notifications warns about email-code users', () => {
  it('the module dialog says how many users will be locked out; no warning when there are none', async () => {
    const u = user()
    renderApp('/settings/modules')
    await u.click(await screen.findByRole('switch', { name: 'Turn off module Notifications' }))
    const none = await screen.findByRole('dialog', { name: 'Turn off Notifications?' })
    expect(within(none).queryByText(/sign in with email codes/)).not.toBeInTheDocument()
    await u.click(within(none).getByRole('button', { name: 'Cancel' }))
    setUser('u-op', { twofa: true, twofa_method: 'email' })
    setUser('u-view', { twofa: true, twofa_method: 'email' })
    await u.click(screen.getByRole('switch', { name: 'Turn off module Notifications' }))
    const dlg = await screen.findByRole('dialog', { name: 'Turn off Notifications?' })
    expect(await within(dlg).findByText('2 users sign in with email codes and will be locked out.')).toBeInTheDocument()
    // A sentence title is not repeated in the ⓘ's name (#824 L1): the ⓘ next to it reads "More about this".
    expect(within(within(dlg).getByText('2 users sign in with email codes and will be locked out.').parentElement!).getByRole('button', { name: 'More about this' })).toHaveAccessibleDescription('They will not be able to sign in until the email channel is back on or an admin resets their two-step sign-in.')
  })
})

describe('core: operating system of the box (S-CORE-7)', () => {
  const BASE = `${location.origin}/api/v1/core/updates/os`
  const post = (path: string, body?: unknown) => fetch(`${BASE}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) })
  const patch = (body: unknown) => fetch(`${BASE}/settings`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  const T = { timeout: 8000 }
  const asAdmin = () => sessionStore.set({ userId: 'u-admin' })
  const osSection = () => within(document.getElementById('os') ?? document.body)

  it('shows the operating system part even when the software part is not built yet (501, issue #230)', async () => {
    server.use(http.get('*/api/v1/core/updates', () => HttpResponse.json({ error: { code: 'not_implemented', message: 'Not built yet.' } }, { status: 501 })))
    renderApp('/settings/updates?tab=os')
    expect(await screen.findByText('Ubuntu 24.04.3 LTS: 5 security updates waiting', undefined, T)).toBeInTheDocument()
    expect(osSection().getByRole('button', { name: 'Check for OS updates' })).toBeInTheDocument()
    await user().click(screen.getByRole('tab', { name: /^Vedette/ }))
    expect(await screen.findByText('Not built yet.')).toBeInTheDocument()
  })

  it('a box that has not checked yet shows its message and Check now, which loads the page (issue #231)', async () => {
    collection<{ on: boolean }>('core_os_never_checked', () => ({ on: false })).set({ on: true })
    asAdmin()
    const r = await fetch(BASE)
    expect([r.status, (await r.json()).os]).toEqual([200, null]) // not a 409 in the console on every open
    const u = user()
    renderApp('/settings/updates?tab=os')
    expect(await screen.findByText('The box has not looked for operating system updates yet. Click Check now.', undefined, T)).toBeInTheDocument()
    await u.click(osSection().getByRole('button', { name: 'Check for OS updates' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Updates' }, T)).toBeInTheDocument()
    expect(osSection().getByRole('table', { name: 'Pending operating system updates' })).toBeInTheDocument()
  })

  it('says "1 security update" in the singular (issue #240)', async () => {
    asAdmin()
    const os = await (await fetch(BASE)).json()
    server.use(http.get('*/api/v1/core/updates/os', () => HttpResponse.json({ ...os, pending: os.pending.slice(0, 1).map((p: object) => ({ ...p, security: true })) })))
    renderApp('/settings/updates?tab=os')
    expect(await screen.findByText(/: 1 security update waiting$/, undefined, T)).toBeInTheDocument()
  })

  it('a container-only install: the 409 is titled for what it is and the heading stays (issues #239, #241)', async () => {
    server.use(http.get('*/api/v1/core/updates/os', () => HttpResponse.json({ error: { code: 'not_appliance', message: 'This install has no operating system helper (container-only install).' } }, { status: 409 })))
    renderApp('/settings/updates?tab=os')
    expect(await screen.findByText('Not available on this install', undefined, T)).toBeInTheDocument()
    expect(screen.queryByText('Invalid request')).not.toBeInTheDocument()
    expect(screen.getByText('This install has no operating system helper (container-only install).')).toBeInTheDocument()
    expect(osSection().getByRole('heading', { level: 2, name: 'Operating system of this box' })).toBeInTheDocument()
    expect(Array.from(document.querySelectorAll('span[aria-hidden="true"]')).map((n) => n.textContent).filter((x) => /^[123]$/.test(x ?? ''))).toEqual([]) // each part is a tab now: no band numbers
  })

  it('a failed install says Failed with the reason and no success toast (issue #238)', async () => {
    collection<{ on: boolean }>('core_os_install_fails', () => ({ on: false })).set({ on: true })
    const u = user()
    renderApp('/settings/updates?tab=os')
    await u.click(await screen.findByRole('button', { name: /^Install security updates/ }, T))
    const log = await screen.findByRole('log', { name: 'apt output' })
    expect(await within(log.parentElement!).findByText('Failed', undefined, { timeout: 8000 })).toBeInTheDocument()
    expect(within(log.parentElement!).getByRole('alert')).toHaveTextContent(/package manager failed/)
    expect(log).toHaveTextContent('run failed: apt_failed')
    expect(within(log.parentElement!).queryByText('Finished')).not.toBeInTheDocument()
    expect(screen.queryByText(/^Finished: /)).not.toBeInTheDocument()
    toast.dismiss()
  })

  it('shows the release, kernel, support end, auto updates, pending packages with security and CVEs, and guidance for a release upgrade', async () => {
    renderApp('/settings/updates?tab=os')
    expect(await screen.findByText('Ubuntu 24.04.3 LTS: 5 security updates waiting', undefined, T)).toBeInTheDocument()
    const os = osSection()
    expect(await os.findByText('6.8.0-71-generic')).toBeInTheDocument()
    expect(os.getByText('Until May 2029')).toBeInTheDocument()
    expect(os.getByText('Supported')).toBeInTheDocument()
    expect(os.getByRole('switch', { name: 'Automatic security updates' })).toBeChecked()
    const table = os.getByRole('table', { name: 'Pending operating system updates' })
    for (const n of ['openssh-server', 'openssl', 'linux-image-6.8.0-87-generic', 'libc6', 'curl', 'tzdata']) expect(within(table).getByText(n)).toBeInTheDocument()
    expect(within(table).getByText('CVE-2025-26465')).toBeInTheDocument()
    expect(within(table).getAllByText('Yes')).toHaveLength(5)
    // release upgrade: guidance only, no button that does it
    expect(os.getByText('Release upgrade to Ubuntu 26.04 LTS is available')).toBeInTheDocument()
    expect(os.getByText(/sudo do-release-upgrade/)).toBeInTheDocument()
    expect(os.queryByRole('button', { name: /^(?!About ).*upgrade/i })).toBeNull() // the ⓘ next to the notice title only explains
    expect(os.getByText(/vedette-host, runs a fixed list of apt commands/)).toBeInTheDocument()
    await expectNoA11yViolations()
  })

  it('the release upgrade notice can be skipped for that release and brought back', async () => {
    const u = user()
    renderApp('/settings/updates?tab=os')
    const title = 'Release upgrade to Ubuntu 26.04 LTS is available'
    expect(await screen.findByText(title, undefined, T)).toBeInTheDocument()
    await u.click(osSection().getByRole('button', { name: 'Skip' }))
    await waitFor(() => expect(screen.queryByText(title)).toBeNull())
    await u.click(await osSection().findByRole('button', { name: 'Undo skip' }))
    expect(await screen.findByText(title)).toBeInTheDocument()
  })

  it('Debian 12: standard support has ended, LTS runs to June 2028', async () => {
    const debian = { os: { distro: 'debian', name: 'Debian GNU/Linux 12 (bookworm)', release: '12', kernel: '6.1.0-37-amd64', support_end: '2026-06-10', extended_end: '2028-06-30', booted_at: new Date().toISOString(), last_check: new Date().toISOString(), mirrors: ['deb.debian.org', 'security.debian.org'] }, pending: [], reboot_required: false, reboot_reasons: [], reboot_scheduled_at: null, auto_security: false, window: { mode: 'always', days: [7], from: '02:00', to: '05:00' }, release_upgrade: { to: 'Debian 13 (trixie)', steps: ['Take a snapshot.'] }, busy: false }
    server.use(http.get('*/api/v1/core/updates/os', () => HttpResponse.json(debian)))
    renderApp('/settings/updates?tab=os')
    const os = osSection
    expect(await screen.findByText('Debian GNU/Linux 12 (bookworm): no security updates waiting', undefined, T)).toBeInTheDocument()
    expect(os().getByText('Standard support ended')).toBeInTheDocument()
    expect(os().getByText('Extended (LTS) support until June 2028')).toBeInTheDocument()
    expect(await os().findByText('Release upgrade to Debian 13 (trixie) is available')).toBeInTheDocument()
    expect(os().getByRole('switch', { name: 'Automatic security updates' })).not.toBeChecked()
    expect(os().getByText('Nothing waiting. The operating system is up to date.')).toBeInTheDocument()
    // Nothing to install, so no install button
    expect(os().queryByRole('button', { name: /^Install security updates/ })).toBeNull()
    expect(os().queryByRole('button', { name: 'Install all updates' })).toBeNull()
  })

  it('support ended: the release upgrade notice shows even when it was skipped, and offers no skip', async () => {
    const ended = { os: { distro: 'debian', name: 'Debian GNU/Linux 12 (bookworm)', release: '12', kernel: '6.1.0-37-amd64', support_end: '2024-06-10', extended_end: '2025-06-30', booted_at: new Date().toISOString(), last_check: new Date().toISOString(), mirrors: ['deb.debian.org'] }, pending: [], reboot_required: false, reboot_reasons: [], reboot_scheduled_at: null, auto_security: false, window: { mode: 'always', days: [7], from: '02:00', to: '05:00' }, release_upgrade: { to: 'Debian 13 (trixie)', steps: ['Take a snapshot.'] }, busy: false }
    server.use(http.get('*/api/v1/core/updates/os', () => HttpResponse.json(ended)), http.get('*/api/v1/core/skips', () => HttpResponse.json({ keys: ['os_upgrade:Debian 13 (trixie)'] })))
    renderApp('/settings/updates?tab=os')
    expect(await screen.findByText('Release upgrade to Debian 13 (trixie) is available', undefined, T)).toBeInTheDocument()
    expect(osSection().queryByRole('button', { name: 'Skip' })).toBeNull()
  })

  it('install security updates: live log, backup, health check, reboot required, then the security rows are gone; a second run is refused meanwhile', async () => {
    const u = user()
    renderApp('/settings/updates?tab=os')
    await u.click(await screen.findByRole('button', { name: /^Install security updates/ }, T))
    expect(await screen.findByText('Install started. Watch the progress below.')).toBeInTheDocument()
    const log = await screen.findByRole('log', { name: 'apt output' })
    expect(await within(log.parentElement!).findByText('Running')).toBeInTheDocument()
    // a second run while the first is going: refused with a clear message, nothing started
    const second = await post('/install', { scope: 'all' })
    expect(second.status).toBe(409)
    expect((await second.json()).error.message).toMatch(/already in progress/)
    expect(await within(log.parentElement!).findByText('Finished', undefined, { timeout: 8000 })).toBeInTheDocument()
    expect(log).toHaveTextContent('pre-update backup of the Vedette database: vedette-pre-update-')
    expect(log).toHaveTextContent('Unpacking openssh-server')
    expect(log).toHaveTextContent('archive.ubuntu.com')
    const panel = log.parentElement!
    expect(within(panel).getByText('5 packages, 5 security')).toBeInTheDocument()
    expect(within(panel).getByText(/^vedette-pre-update-.*\.db\.gz \(4\.2 MB\)$/)).toBeInTheDocument()
    for (const n of ['vedette-api', 'database', 'sensor', 'web interface']) expect(within(panel).getByText(n)).toBeInTheDocument()
    // no security update waits, but the installed ones need a reboot: the headline says that, not "nothing waiting"
    await waitFor(() => expect(screen.getByRole('heading', { level: 1 }).closest('header')).toHaveTextContent('Ubuntu 24.04.3 LTS: updates installed, a reboot is needed to use them'), T)
    const os = osSection()
    expect(os.getAllByText('Reboot required').length).toBeGreaterThan(0)
    expect(os.getByText(/Needed by: linux-image-6.8.0-87-generic .*libc6/)).toBeInTheDocument()
    const table = os.getByRole('table', { name: 'Pending operating system updates' })
    expect(within(table).queryByText('openssl')).toBeNull()
    expect(within(table).getByText('tzdata')).toBeInTheDocument()
    expect(auditStore.get().some((a) => a.action === 'os.install' && a.target === 'security')).toBe(true)
    expect(auditStore.get().some((a) => a.action === 'os.install_done')).toBe(true)
    // nothing to install now
    const again = await post('/install', { scope: 'security' })
    expect(again.status).toBe(409)
    expect((await again.json()).error.code).toBe('nothing_to_install')
  })

  it('reboot now asks first, then clears the reboot-required state; the update history gets the run', async () => {
    const u = user()
    asAdmin()
    await post('/install', { scope: 'security' })
    renderApp('/settings/updates?tab=os')
    await waitFor(() => expect(osSection().getByText('Reboot required')).toBeInTheDocument(), T)
    await u.click(osSection().getByRole('button', { name: 'Reboot now' }))
    const dlg = await screen.findByRole('dialog', { name: 'Reboot the box now?' })
    await u.click(within(dlg).getByRole('button', { name: 'Reboot now' }))
    await waitFor(() => expect(osSection().getByText('No reboot needed')).toBeInTheDocument(), T)
    expect(osSection().getByText('6.8.0-87-generic')).toBeInTheDocument()
    await user().click(screen.getByRole('tab', { name: 'Settings' }))
    const hist = await screen.findByRole('table', { name: 'Update history' })
    expect(within(hist).getByText('Operating system')).toBeInTheDocument()
  })

  it('viewer sees everything read-only: every action is disabled with the reason', async () => {
    renderApp('/settings/updates?tab=os', { role: 'viewer' })
    const os = osSection
    await waitFor(() => expect(screen.getByRole('heading', { level: 1, name: 'Updates' }).closest('header')).toHaveTextContent(/security updates waiting/), T)
    for (const n of [/^Install security updates/, 'Install all updates', 'Reboot now', 'Schedule reboot', 'Check for OS updates']) expect(os().getByRole('button', { name: n })).toBeDisabled()
    expect(os().getByRole('switch', { name: 'Automatic security updates' })).toBeDisabled()
    expect(os().getByRole('button', { name: 'Save window' })).toBeDisabled()
    expect(os().getByRole('button', { name: 'Install all updates' })).toHaveAttribute('title', expect.stringMatching(/admin/i))
    expect((await post('/install', { scope: 'security' })).status).toBe(403)
    await expectNoA11yViolations()
  })

  it('operator can check but not install, reboot or change settings', async () => {
    sessionStore.set({ userId: 'u-op' })
    expect((await post('/check')).status).toBe(200)
    for (const r of [post('/install', { scope: 'all' }), post('/reboot', { when: 'now' }), patch({ auto_security: false })]) expect((await r).status).toBe(403)
  })

  it('check now refreshes the time; refused when update checks are off under Privacy', async () => {
    const u = user()
    renderApp('/settings/updates?tab=os')
    await u.click(await screen.findByRole('button', { name: 'Check for OS updates' }, T))
    expect(await screen.findByText('Checked the package mirrors.', undefined, T)).toBeInTheDocument()
    asAdmin()
    await fetch(`${location.origin}/api/v1/core/privacy`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ update_check: false }) })
    const r = await post('/check')
    expect(r.status).toBe(409)
    expect((await r.json()).error.code).toBe('check_off')
  })

  it('automatic security updates switch is saved and audited', async () => {
    const u = user()
    renderApp('/settings/updates?tab=os')
    await screen.findByRole('button', { name: 'Check for OS updates' }, T)
    const sw = await osSection().findByRole('switch', { name: 'Automatic security updates' }, T)
    await u.click(sw)
    expect(await screen.findByText('Automatic security updates are off.')).toBeInTheDocument()
    await waitFor(() => expect(osSection().getByRole('switch', { name: 'Automatic security updates' })).not.toBeChecked())
    expect(auditStore.get().some((a) => a.action === 'os.settings')).toBe(true)
  })

  describe('form matrix: maintenance window', () => {
    it('every mode shows only its own fields and rejects bad input', async () => {
      const u = user()
      renderApp('/settings/updates?tab=os')
      await screen.findByRole('button', { name: 'Save window' }, T)
      const os = osSection()
      const group = () => os.getByRole('group', { name: 'Window mode' })
      const dayFields = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday', 'From', 'Until']
      await eachOption([
        { option: 'Only in a window', shown: dayFields, hidden: [/any time of day/] },
        { option: 'Any time', shown: [/any time of day/], hidden: dayFields },
        { option: 'Only in a window', shown: dayFields, hidden: [/any time of day/] }, // going back restores the fields
      ], async (o) => { await u.click(within(group()).getByRole('button', { name: o })) }, document.getElementById('os')!)
      // the saved days survive the round trip
      expect(os.getByLabelText('Sunday')).toBeChecked()
      expect(os.getByLabelText('Monday')).not.toBeChecked()
      // no days: error, Save locked; same start and end: error
      await u.click(os.getByLabelText('Sunday'))
      expect(os.getByRole('alert')).toHaveTextContent('Pick at least one day.')
      expect(os.getByRole('button', { name: 'Save window' })).toBeDisabled()
      await u.click(os.getByLabelText('Monday'))
      fireEvent.change(os.getByLabelText('Until'), { target: { value: '02:00' } })
      expect(os.getByRole('alert')).toHaveTextContent('The start and the end are the same')
      fireEvent.change(os.getByLabelText('Until'), { target: { value: '04:00' } })
      await u.click(os.getByRole('button', { name: 'Save window' }))
      expect(await screen.findByText('Maintenance window saved.')).toBeInTheDocument()
      // the form itself shows the saved window (it is not repeated as a summary line above): nothing left to save
      await waitFor(() => expect(os.getByRole('button', { name: 'Save window' })).toBeDisabled())
      expect(os.getByLabelText('Monday')).toBeChecked()
      expect(os.getByLabelText('Until')).toHaveValue('04:00')
      // the server checks too
      asAdmin()
      expect((await patch({ window: { mode: 'window', days: [], from: '02:00', to: '04:00' } })).status).toBe(400)
      expect((await patch({ window: { mode: 'window', days: [1], from: '02:00', to: '02:00' } })).status).toBe(400)
      expect((await patch({ window: { mode: 'window', days: [8], from: '02:00', to: '04:00' } })).status).toBe(400)
      expect((await patch({ window: { mode: 'weekly', days: [1], from: '02:00', to: '04:00' } })).status).toBe(400)
      expect((await patch({ window: { mode: 'window', days: [1], from: '25:00', to: '04:00' } })).status).toBe(400)
    })
  })

  it('saving a window warns first and says so when it cancelled the scheduled reboot (QA b3)', async () => {
    const u = user()
    renderApp('/settings/updates?tab=os')
    await screen.findByRole('button', { name: 'Check for OS updates' }, T)
    const os = osSection()
    await u.click(await os.findByRole('button', { name: 'Schedule reboot' }, T))
    const d = within(await screen.findByRole('dialog', { name: 'Schedule a reboot' }))
    await u.click(d.getByRole('radio', { name: 'At the start of the next maintenance window' }))
    await u.click(d.getByRole('button', { name: /^Schedule/ }))
    await os.findByText(/Reboot scheduled for/)
    await u.click(os.getByLabelText('Sunday'))
    await u.click(os.getByLabelText('Monday'))
    expect(os.getByText(/saving cancels the reboot/)).toBeInTheDocument()
    await u.click(os.getByRole('button', { name: 'Save window' }))
    expect(await screen.findByText(/it was cancelled\. Schedule it again/)).toBeInTheDocument()
    toast.dismiss()
  })

  describe('form matrix: schedule a reboot', () => {
    const open = async (u: ReturnType<typeof user>) => {
      await screen.findByRole('button', { name: 'Check for OS updates' }, T)
      await u.click(await osSection().findByRole('button', { name: 'Schedule reboot' }, T))
      return screen.findByRole('dialog', { name: 'Schedule a reboot' })
    }

    it('with a maintenance window: both choices usable, the time field only for "a time I choose"', async () => {
      const u = user()
      renderApp('/settings/updates?tab=os')
      const dlg = await open(u)
      const d = within(dlg)
      expect(d.getByRole('radio', { name: 'At the start of the next maintenance window' })).toBeEnabled()
      await eachOption([
        { option: 'At a time I choose', shown: ['Time', /inside the maintenance window/], hidden: [/no maintenance window yet/] },
        { option: 'At the start of the next maintenance window', hidden: ['Time'] },
        { option: 'At a time I choose', shown: ['Time'] },
      ], async (o) => { await u.click(d.getByRole('radio', { name: o })) }, dlg)
      expect(d.getByLabelText('Time')).toHaveValue('') // going back does not keep an earlier value
      // outside the window (window is Sunday 02:00 to 05:00, so 12:00 is outside)
      await u.type(d.getByLabelText('Time'), '12:00')
      await u.click(d.getByRole('button', { name: 'Schedule reboot' }))
      expect(await screen.findByText(/12:00 is outside the maintenance window/)).toBeInTheDocument()
      fireEvent.change(d.getByLabelText('Time'), { target: { value: '03:30' } })
      await u.click(d.getByRole('button', { name: 'Schedule reboot' }))
      expect(await screen.findByText('Reboot scheduled.')).toBeInTheDocument()
      const note = await osSection().findByText(/^Reboot scheduled for /)
      expect(note).toBeInTheDocument()
      const when = await (await fetch(BASE)).json()
      expect(new Date(when.reboot_scheduled_at).getDay()).toBe(0) // a Sunday
      expect(new Date(when.reboot_scheduled_at).getHours()).toBe(3)
      // cancel
      await u.click(osSection().getByRole('button', { name: 'Cancel reboot' }))
      await waitFor(() => expect(osSection().queryByText(/^Reboot scheduled for /)).toBeNull())
    })

    it('without a window ("any time"): the window choice is locked with the reason, any time is accepted, and the server refuses "window"', async () => {
      const u = user()
      asAdmin()
      expect((await patch({ window: { mode: 'always', days: [7], from: '02:00', to: '05:00' } })).status).toBe(200)
      renderApp('/settings/updates?tab=os')
      const dlg = await open(u)
      const d = within(dlg)
      await eachOption([
        { option: 'At a time I choose', shown: ['Time', /next time this clock time comes/], hidden: [/inside the maintenance window/], locked: ['At the start of the next maintenance window'] },
      ], async (o) => { await u.click(d.getByRole('radio', { name: o })) }, dlg)
      expect(d.getByText(/There is no maintenance window yet/)).toBeInTheDocument()
      expect((await post('/reboot', { when: 'window' })).status).toBe(400)
      fireEvent.change(d.getByLabelText('Time'), { target: { value: '12:00' } })
      await u.click(d.getByRole('button', { name: 'Schedule reboot' }))
      expect((await screen.findAllByText('Reboot scheduled.')).length).toBeGreaterThan(0)
    })

    it('server side: bad time, wrong choice, window shrinking drops a schedule that no longer fits', async () => {
      asAdmin()
      expect((await post('/reboot', { when: 'custom', at: '7pm' })).status).toBe(400)
      expect((await post('/reboot', { when: 'soon' })).status).toBe(400)
      expect((await post('/reboot', { when: 'window' })).status).toBe(200)
      expect((await (await fetch(BASE)).json()).reboot_scheduled_at).not.toBeNull()
      await patch({ window: { mode: 'window', days: [3], from: '10:00', to: '11:00' } })
      expect((await (await fetch(BASE)).json()).reboot_scheduled_at).toBeNull()
      expect((await fetch(`${BASE}/reboot`, { method: 'DELETE' })).status).toBe(409)
    })
  })

  it('privacy flow 6 names the distribution mirrors and the local mirror option', async () => {
    renderApp('/settings/privacy')
    const row = (await screen.findByText(/^6\. Update checks/)).closest('tr')!
    for (const h of ['archive.ubuntu.com', 'security.ubuntu.com', 'deb.debian.org', 'security.debian.org', 'local mirror']) expect(row).toHaveTextContent(h)
  })

  it('privacy flow 6 says the scan image build contacts deb.debian.org from inside the build container, ignoring the local mirror', async () => {
    renderApp('/settings/privacy')
    const row = (await screen.findByText(/^6\. Update checks/)).closest('tr')!
    expect(row).toHaveTextContent('builds the `scan` image on the box')
    expect(row).toHaveTextContent(/at install on every box \(whether or not active scanning is turned on\) and again whenever the `scan` image is pulled or updated/)
    expect(row).toHaveTextContent(/There is no setting that skips the `scan` image build/)
    expect(row).toHaveTextContent(/installs without active scanning/)
    expect(row).toHaveTextContent(/nmap from the Debian package repository/)
    expect(row).toHaveTextContent(/it contacts Debian's `deb\.debian\.org` from inside the build container, also on an Ubuntu box/)
    expect(row).toHaveTextContent(/does not apply to it/)
  })
})

describe('core: two-step setup form matrix', () => {
  it('app and email each show only their own setup steps, and Cancel returns to the choice from either', async () => {
    const u = user()
    renderApp('/settings/account?tab=sign-in')
    const APP = 'Set up authenticator app', EMAIL = 'Set up email code'
    const QR = 'QR code for your authenticator app', RESEND = /^Send a new code/
    await u.type(await screen.findByLabelText('Your current password'), 'vedette-demo')
    await eachOption([
      { option: 'choice', shown: [APP, EMAIL], hidden: [QR, RESEND, '6-digit code'] },
      { option: 'app', shown: [QR, '6-digit code', 'Confirm and turn on'], hidden: [RESEND, APP, EMAIL, /We sent a 6-digit code/] },
      { option: 'choice', shown: [APP, EMAIL], hidden: [QR, '6-digit code'] },
      { option: 'email', shown: [/We sent a 6-digit code/, RESEND, '6-digit code'], hidden: [QR, 'Manual key', APP, EMAIL] },
      { option: 'choice', shown: [APP, EMAIL], hidden: [RESEND, /We sent a 6-digit code/] },
    ], async (o) => {
      if (o === 'choice') {
        const cancel = screen.queryByRole('button', { name: 'Cancel' })
        if (cancel) await u.click(cancel)
        await screen.findByRole('button', { name: APP })
      } else await u.click(await screen.findByRole('button', { name: o === 'app' ? APP : EMAIL }))
      if (o === 'email') await screen.findByText(/We sent a 6-digit code/)
      if (o === 'app') await screen.findByRole('img', { name: QR })
    })
  })
})
