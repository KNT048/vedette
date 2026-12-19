import { useEffect, useRef, useState } from 'react'
import { Navigate, useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Check, Plus, Trash2 } from 'lucide-react'
import { ErrorState, Loading } from '@/components/common/States'
import { InfoTip } from '@/components/common/InfoTip'
import { Card } from '@/components/common/Card'
import { Notice } from '@/components/common/PageHeader'
import { StandalonePage } from '@/components/common/StandalonePage'
import { Button } from '@/components/ui/button'
import { Checkbox, RadioGroup, RadioItem } from '@/components/ui/checkbox'
import { CommunityExample, ShareDestination } from './CommunitySection'
import { COMMUNITY_EXAMPLE, COMMUNITY_IDENTITY_EXAMPLE } from './communityExample'
import { Field, Input } from '@/components/ui/input'
import { toast } from 'sonner'
import type { ModuleId } from '@/lib/modules'
import { ApiError } from '@/lib/api'
import { cn } from '@/lib/utils'
import { saveInventoryScope, useBoxNetwork, useSetupModules, useSetupStatus, useSubmitSetup } from './api'
import { BUNDLES, closure, without, type ModuleDef } from './bundles'
import { notOffered, scopeOf } from '@/lib/v1'
import { ScopeBadge } from '@/components/common/V1Scope'
import { browserTimeZone, EMAIL_RE, isBareIp, isPrivateCidr, MIN_PASSWORD, normaliseCidr, timeZoneOptions, validTimeZone } from './util'
import { Combobox } from '@/components/ui/combobox'
import type { BundleId, SetupPayload } from './types'
import { SetupRestore } from './SetupRestore'
import { TermsText } from './TermsText'
import { SetupExtras } from './SetupExtras'
import { SetupData } from './SetupData'
import { errorText } from '@/lib/errorText'

// The last step comes after the box is set up, and every item on it is optional: a VulnCheck key, an AI profile and an alert channel
// need credentials the admin often lacks at install time, so "Skip for now" goes on and Settings keeps each of them. Then "Load data"
// (SetupData) shows the first load of the feeds, which began when the box started, and never holds the administrator back.
// The terms of use come first, before anything is typed, as UniFi OS, Synology DSM and the pfSense installer do; the
// restore from a backup is offered on the Account step, so it is reached only after the tick too.
const STEPS = ['terms', 'account', 'network', 'modules', 'extras', 'data'] as const
type Step = (typeof STEPS)[number]

interface State {
  terms: boolean
  org: string; timezone: string; name: string; email: string; password: string; again: string; code: string
  lan: string[]; commitment: boolean; notes: { to: string; text: string }[]
  share: boolean // shared research (Privacy flow 17): ticked by default, with an example of what is sent
  // picked: Custom's modules; null until the administrator changes one, which means every module (everyModule)
  bundle: BundleId; picked: Set<ModuleId> | null
}
/** Server codes about the ranges (POST /core/setup): shown on the Network step. */
const LAN_ERRORS = new Set(['invalid_lan', 'public_range', 'overlap_range'])
const noRepeat = (e: React.MouseEvent) => { if (e.detail > 1) e.preventDefault() }

const INIT: State = {
  // the box's one time zone: this browser's (under its current name), as the reader's own clock is the likeliest
  terms: false, org: '', timezone: browserTimeZone() ?? 'Asia/Ho_Chi_Minh', name: '', email: '', password: '', again: '', code: '', lan: [''], commitment: false, notes: [], share: true,
  bundle: 'custom', picked: null,
}

export default function SetupPage() {
  const { t } = useTranslation('core')
  const navigate = useNavigate()
  const status = useSetupStatus()
  const submit = useSubmitSetup()
  const setupModules = useSetupModules().data
  const install = setupModules?.install // The setup code hint names the log of this install
  const boxLan = setupModules?.lan ?? null // The box's own network, offered as the first range
  const [step, setStep] = useState<Step>('terms')
  const [s, setS] = useState<State>(INIT)
  const hasNetwork = s.lan.some((x) => x.trim())
  const picked = s.picked ?? (setupModules ? everyModule(setupModules.modules) : null) // Custom's modules as shown
  useEffect(() => { if (boxLan) setS((x) => (x.lan.length === 1 && !x.lan[0]?.trim() ? { ...x, lan: [boxLan] } : x)) }, [boxLan])
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [formError, setFormError] = useState<string | null>(null)
  const [finished, setFinished] = useState(false)
  const [restoring, setRestoring] = useState(false) // Restore from a backup instead of a new organization
  const heading = useRef<HTMLHeadingElement>(null)
  const idx = STEPS.indexOf(step)
  const stepInfo = t(`setup.${step}.descInfo`, { defaultValue: '' })
  useEffect(() => { heading.current?.focus() }, [step])

  if (status.isPending) return <div className="p-8"><Loading /></div>
  if (status.error) return <div className="p-8"><ErrorState error={status.error} onRetry={() => void status.refetch()} /></div>
  // Setup is done on this box: Home, which asks a person who is not signed in to sign in first (and comes back to Home after).
  if (status.data?.complete && !finished && !restoring) return <Navigate to="/" replace />

  const set = (patch: Partial<State>) => setS((x) => ({ ...x, ...patch }))

  function validate(which: Step): boolean {
    const e: Record<string, string> = {}
    if (which === 'terms' && !s.terms) e.terms = t('setup.terms.needTick')
    if (which === 'account') {
      if (!s.code.trim()) e.code = t('setup.account.codeError')
      if (s.org.trim().length < 2) e.org = t('setup.account.orgError')
      if (!validTimeZone(s.timezone.trim())) e.timezone = t('setup.account.timezoneError')
      if (!s.name.trim()) e.name = t('setup.account.nameError')
      if (!EMAIL_RE.test(s.email.trim())) e.email = t('setup.account.emailError')
      if (s.password.length < MIN_PASSWORD) e.password = t('setup.account.passwordError', { min: MIN_PASSWORD, count: s.password.length })
      else if (s.password !== s.again) e.again = t('setup.account.againError')
    }
    if (which === 'network') {
      // networks are optional: a blank row is left out, none at all is valid (devices are included one by one later)
      const rows = s.lan.map((x) => x.trim())
      const filled = rows.filter(Boolean)
      const seen = new Set<string>()
      if (filled.length > 16) e.lanAll = t('setup.network.lanMany')
      rows.forEach((raw, i) => {
        if (!raw) return
        const n = normaliseCidr(raw)
        if (!n) e[`lan${i}`] = isBareIp(raw) ? t('setup.network.lanNoPrefix', { value: raw.trim() }) : t('setup.network.lanBad', { value: raw })
        else if (!isPrivateCidr(n.value)) e[`lan${i}`] = t('setup.network.lanPublic', { value: raw })
        else if (seen.has(n.value)) e[`lan${i}`] = t('setup.network.lanDup', { value: n.value })
        else seen.add(n.value)
      })
    }
    if (which === 'modules' && s.bundle === 'custom' && (picked?.size ?? 0) < 2) e.modules = t('setup.modules.customEmpty')
    setErrors(e)
    return Object.keys(e).length === 0
  }

  function next() {
    if (!validate(step)) return
    if (step === 'network') {
      const notes: State['notes'] = []
      const lan = s.lan.filter((x) => x.trim()).map((x) => {
        const n = normaliseCidr(x)!
        if (n.note) notes.push({ to: n.value, text: t(`setup.network.note.${n.note}`, { from: x.trim(), to: n.value }) })
        return n.value
      })
      set({ lan, notes })
    }
    setStep(STEPS[idx + 1] ?? step)
  }

  async function finish() {
    if (!validate('modules')) return
    setFormError(null)
    setFinished(true)
    const p: SetupPayload = {
      org: s.org.trim(),
      timezone: s.timezone.trim(),
      admin: { name: s.name.trim(), email: s.email.trim(), password: s.password },
      lan: s.lan.map((x) => x.trim()).filter(Boolean),
      commitment: s.commitment,
      bundle: s.bundle,
      modules: s.bundle === 'custom' ? [...(picked ?? [])] : undefined,
      setup_code: s.code.trim(),
      accept_terms: s.terms,
      community_share: s.share,
    }
    try { await submit.mutateAsync(p) } catch (err) {
      setFinished(false)
      // A wrong setup code belongs on the first step, next to its field.
      if (err instanceof ApiError && err.code === 'invalid_setup_code') { setErrors({ code: errorText(err) }); setStep('account'); return }
      // The terms the box says were not accepted belong on their step, next to the tick.
      if (err instanceof ApiError && err.code === 'terms_not_accepted') { setErrors({ terms: errorText(err) }); set({ terms: false }); setStep('terms'); return }
      // So does a password the box refuses (too easy to guess), next to the password field.
      if (err instanceof ApiError && err.code === 'weak_password') { setErrors({ password: errorText(err) }); setStep('account'); return }
      // And a zone the box does not know, next to its field.
      if (err instanceof ApiError && err.code === 'invalid_timezone') { setErrors({ timezone: errorText(err) }); setStep('account'); return }
      // Ranges the box refuses belong on the Network step, under the list.
      if (err instanceof ApiError && LAN_ERRORS.has(err.code)) { setErrors({ lanAll: errorText(err) }); setStep('network'); return }
      setFormError(errorText(err)); return
    }
    // Signed in with the admin account: write the scan scope into the inventory module (where the scope confirmation and who confirmed it are stored).
    try {
      await saveInventoryScope(s.lan.map((x) => x.trim()).filter(Boolean), s.commitment)
    } catch (err) { toast.error(t('setup.network.saveFailed', { message: errorText(err) })) }
    setStep('extras')
  }

  async function startWithSample() {
    setFormError(null)
    setFinished(true)
    try { await submit.mutateAsync({ sample: true }); navigate('/', { replace: true }) } catch (err) { setFinished(false); setFormError(errorText(err)) }
  }

  if (restoring) {
    return (
      <StandalonePage size="lg" title={t('setup.title')} aside={<SetupSteps idx={1} restoring />} asideFoot={t('setup.asideFoot')}>
        <StepBar idx={1} />
        <Card>
          <div className="flex items-center gap-1">
            <h2 id="restore-title" className="text-base font-semibold">{t('setup.restore.title')}</h2>
            <InfoTip topic={t('setup.restore.title')}><p>{t('setup.restore.descInfo')}</p><p>{t('setup.restore.terms')}</p></InfoTip>
          </div>
          <p className="mt-1 text-sm text-muted">{t('setup.restore.desc')}</p>
          <SetupRestore install={install} termsAccepted={s.terms} onBack={() => setRestoring(false)} />
        </Card>
      </StandalonePage>
    )
  }

  return (
    // UI.md §3: a standalone page (outside the shell). From lg the steps run down the brand panel; on a phone a "Step n of 6" bar.
    <StandalonePage size="lg" title={t('setup.title')} subtitle={<span className="inline-flex items-center gap-1">{t('setup.subtitle')}<InfoTip topic={t('setup.title')}>{t('setup.subtitleInfo')}</InfoTip></span>}
      aside={<SetupSteps idx={idx} />} asideFoot={t('setup.asideFoot')}>
      <StepBar idx={idx} />
      {step === 'account' ? (
        // Other ways to start than a new organization: look around with sample data (preview build), or bring a backup over.
        <Card flush>
          <ul aria-label={t('setup.other.label')} className="grid divide-y divide-rule">
            {import.meta.env.VITE_API_MOCK !== 'off' ? (
              <li className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5 sm:px-5">
                <div className="grid max-w-md gap-0.5">
                  <div className="flex items-center gap-1">
                    <h2 id="sample-title" className="text-sm font-semibold">{t('setup.sample.title')}</h2>
                    <InfoTip topic={t('setup.sample.title')}>{t('setup.sample.descInfo')}</InfoTip>
                  </div>
                  <p className="text-meta text-muted">{t('setup.sample.desc')}</p>
                </div>
                <Button onClick={() => void startWithSample()} busy={submit.isPending} busyLabel={t('common:busy.starting')}>{t('setup.sample.button')}</Button>
              </li>
            ) : null}
            <li className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5 sm:px-5">
              <div className="grid max-w-md gap-0.5">
                <div className="flex items-center gap-1">
                  <h2 id="restore-entry" className="text-sm font-semibold">{t('setup.restore.entryTitle')}</h2>
                  <InfoTip topic={t('setup.restore.entryTitle')}>{t('setup.restore.entryInfo')}</InfoTip>
                </div>
                <p className="text-meta text-muted">{t('setup.restore.entryDesc')}</p>
              </div>
              <Button onClick={() => setRestoring(true)}>{t('setup.restore.entryButton')}</Button>
            </li>
          </ul>
        </Card>
      ) : null}
      {step === 'extras' ? <SetupExtras onDone={() => setStep('data')} /> : step === 'data' ? <SetupData onDone={() => navigate('/', { replace: true })} /> : (
      <Card>
        <form noValidate onSubmit={(e) => { e.preventDefault(); if (step === 'modules') void finish(); else next() }}>
        <div className="flex items-center gap-1">
          <h2 id="step-title" ref={heading} tabIndex={-1} className="text-base font-semibold outline-none">{t(`setup.${step}.title`)}</h2>
          {stepInfo ? <InfoTip topic={t(`setup.${step}.title`)}>{stepInfo}</InfoTip> : null}
        </div>
        <p className="mt-1 text-sm text-muted">{t(`setup.${step}.desc`)}</p>

        {step === 'terms' ? (
          <div className="mt-4 grid gap-4">
            <TermsText />
            <div className="grid gap-1">
              <div className="flex items-start gap-2.5">
                <Checkbox id="s-terms" checked={s.terms} aria-invalid={!!errors.terms}
                  onCheckedChange={(v) => { set({ terms: v === true }); setErrors({}) }} className="mt-0.5" />
                <label htmlFor="s-terms" className="text-sm font-medium">{t('setup.terms.agree')}</label>
              </div>
              {errors.terms ? <p role="alert" className="text-meta text-danger">{errors.terms}</p> : null}
            </div>
          </div>
        ) : null}

        {step === 'account' ? (
          <div className="mt-5 grid gap-6">
            <section aria-labelledby="s-org-group" className="grid gap-4">
              <h3 id="s-org-group" className="text-caption font-medium text-faint">{t('setup.account.orgGroup')}</h3>
              <Field label={t('setup.account.code')} hint={t('setup.account.codeHint')} info={t(install === 'container' ? 'setup.account.codeInfoContainer' : install === 'appliance' ? 'setup.account.codeInfoAppliance' : 'setup.account.codeInfo')} htmlFor="s-code" error={errors.code}><Input id="s-code" autoComplete="off" spellCheck={false} value={s.code} aria-invalid={!!errors.code} onChange={(e) => set({ code: e.target.value })} className="font-mono sm:max-w-xs" /></Field>
              <Field label={t('setup.account.org')} htmlFor="s-org" error={errors.org}><Input id="s-org" autoComplete="organization" value={s.org} aria-invalid={!!errors.org} onChange={(e) => set({ org: e.target.value })} /></Field>
              <Field label={t('setup.account.timezone')} hint={t('setup.account.timezoneHint')} htmlFor="s-tz" error={errors.timezone}>
                <Combobox id="s-tz" allowCustom options={timeZoneOptions()} listLabel={t('common:combobox.zones')} value={s.timezone} aria-invalid={!!errors.timezone} onChange={(z) => set({ timezone: z })} />
              </Field>
            </section>
            <section aria-labelledby="s-admin-group" className="grid gap-4 border-t border-rule pt-5">
              <h3 id="s-admin-group" className="text-caption font-medium text-faint">{t('setup.account.adminGroup')}</h3>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={t('setup.account.name')} htmlFor="s-name" error={errors.name}><Input id="s-name" autoComplete="name" value={s.name} aria-invalid={!!errors.name} onChange={(e) => set({ name: e.target.value })} /></Field>
                <Field label={t('setup.account.email')} htmlFor="s-email" error={errors.email}><Input id="s-email" type="email" autoComplete="username" value={s.email} aria-invalid={!!errors.email} onChange={(e) => set({ email: e.target.value })} /></Field>
                <Field label={t('setup.account.password')} hint={t('setup.account.passwordHint', { min: MIN_PASSWORD })} info={t('setup.account.passwordInfo')} htmlFor="s-pw" error={errors.password}><Input id="s-pw" type="password" autoComplete="new-password" value={s.password} aria-invalid={!!errors.password} onChange={(e) => set({ password: e.target.value })} /></Field>
                <Field label={t('setup.account.again')} htmlFor="s-again" error={errors.again}><Input id="s-again" type="password" autoComplete="new-password" value={s.again} aria-invalid={!!errors.again} onChange={(e) => set({ again: e.target.value })} /></Field>
              </div>
            </section>
          </div>
        ) : null}

        {step === 'network' ? (
          <div className="mt-4 grid gap-4">
            <BoxNetworkBlock />
            <fieldset className="grid gap-2">
              <legend className="flex items-center gap-1 text-sm font-medium">{t('setup.network.lan')}<InfoTip topic={t('setup.network.lan')}><p>{t('setup.network.lanInfo')}</p>{boxLan && s.lan[0] === boxLan ? <p>{t('setup.network.lanFromBoxInfo', { lan: boxLan })}</p> : null}</InfoTip></legend>
              <p className="text-meta text-muted">{t('setup.network.lanHint')}{boxLan && s.lan[0] === boxLan ? ` ${t('setup.network.lanFromBox', { lan: boxLan })}` : ''}</p>
              {s.lan.map((v, i) => (
                <div key={i} className="grid gap-1">
                  <div className="flex items-center gap-2">
                    <Input aria-label={t('setup.network.lanRow', { n: i + 1 })} aria-invalid={!!errors[`lan${i}`]} className="max-w-xs font-mono" value={v} placeholder={i === 0 ? '192.168.10.0/24' : '10.0.0.0/16'} inputMode="decimal"
                      onChange={(e) => set({ lan: s.lan.map((x, k) => (k === i ? e.target.value : x)) })}
                      onBlur={() => {
                        const n = normaliseCidr(v)
                        if (!n?.note) return
                        set({ lan: s.lan.map((x, k) => (k === i ? n.value : x)), notes: [...s.notes.filter((x) => x.to !== n.value), { to: n.value, text: t(`setup.network.note.${n.note}`, { from: v.trim(), to: n.value }) }] })
                      }} />
                    <Button variant="ghost" size="icon" aria-label={t('setup.network.lanRemove', { n: i + 1 })}
                      onClick={() => set({ lan: s.lan.filter((_, k) => k !== i) })}><Trash2 /></Button>
                  </div>
                  {errors[`lan${i}`] ? <p role="alert" className="text-meta text-danger">{errors[`lan${i}`]}</p> : null}
                </div>
              ))}
              {s.lan.length === 0 ? <p className="text-meta text-muted" data-testid="setup-no-network">{t('setup.network.lanNone')}</p> : null}
              {errors.lanAll ? <p role="alert" className="text-meta text-danger">{errors.lanAll}</p> : null}
              <div><Button size="sm" onClick={() => set({ lan: [...s.lan, ''] })} disabled={s.lan.length >= 16}><Plus />{t('setup.network.lanAdd')}</Button></div>
              {s.notes.some((n) => s.lan.includes(n.to)) ? <ul className="grid gap-1 text-meta text-muted" aria-label={t('setup.network.noteLabel')}>{s.notes.filter((n) => s.lan.includes(n.to)).map((n) => <li key={n.to}>{n.text}</li>)}</ul> : null}
            </fieldset>
            <div className="grid gap-3 border-t border-rule pt-4">
              <div className="flex items-start gap-2.5">
                <Checkbox id="s-commit" checked={s.commitment} onCheckedChange={(v) => set({ commitment: v === true })} className="mt-0.5" />
                <label htmlFor="s-commit" className="text-sm">{t('setup.network.commitment')}</label>
              </div>
              <div className="flex items-center gap-1">
                {/* what the tick does with the networks as typed: a first pass and the window, only included devices, or listening only */}
                <p className="text-meta text-muted" data-testid="setup-scan-help">{t(!s.commitment ? 'setup.network.passiveOnly' : hasNetwork ? 'setup.network.firstPass' : 'setup.network.devicesOnly')}</p>
                <InfoTip topic={t('setup.network.scanTopic')}>{t(!s.commitment ? 'setup.network.passiveOnlyInfo' : hasNetwork ? 'setup.network.firstPassInfo' : 'setup.network.devicesOnlyInfo')}</InfoTip>
              </div>
              <p className="text-meta text-muted">{t('setup.network.license')}</p>
            </div>
          </div>
        ) : null}

        {step === 'modules' ? <ModulesStep s={s} set={set} error={errors.modules} /> : null}
        {step === 'modules' ? (
          <div className="mt-4 grid gap-2 border-t border-rule pt-4">
            <div className="flex items-start gap-2.5">
              <Checkbox id="s-share" checked={s.share} onCheckedChange={(v) => set({ share: v === true })} className="mt-0.5" />
              <label htmlFor="s-share" className="text-sm">{t('setup.share.label')}</label>
              <InfoTip topic={t('setup.share.label')}>{t('setup.share.hint')}</InfoTip>
            </div>
            <ShareDestination relay={setupModules?.community_relay} />
            <CommunityExample example={COMMUNITY_EXAMPLE} identity={COMMUNITY_IDENTITY_EXAMPLE} />
          </div>
        ) : null}

        {formError ? <Notice tone="danger" role="alert" className="mb-0 mt-4" title={formError} /> : null}

        <div className="mt-6 flex flex-wrap items-center justify-between gap-2">
          {/* The first step has nowhere to go back to, so it has no Back (the span keeps Continue on the right). */}
          {idx === 0 ? <span /> : <Button onClick={() => { setErrors({}); setStep(STEPS[idx - 1] ?? step) }} disabled={finished}>{t('setup.back')}</Button>}
          {/* Different keys: Continue and Finish are separate buttons. A click that is the 2nd or 3rd of a double/triple click
              (detail > 1, counted by the browser whichever button is under the pointer) never submits, so a double-click on
              Continue cannot skip a step or finish setup with the default bundle. Keyboard submits have detail 0. */}
          {step === 'modules'
            ? <Button key="finish" type="submit" variant="primary" busy={finished} busyLabel={t('setup.finishing')} onClick={noRepeat}>{t('setup.finish')}</Button>
            : <div className="flex flex-wrap items-center justify-end gap-x-3 gap-y-1">
                {/* Continue waits for the tick, and says so next to it. */}
                {step === 'terms' && !s.terms ? <p id="s-terms-why" className="text-meta text-muted">{t('setup.terms.needTick')}</p> : null}
                {/* busy-guard: Continue only moves to the next step; Finish (busy) is the step that calls the server */}
                <Button key="next" type="submit" variant="primary" onClick={noRepeat} disabled={step === 'terms' && !s.terms} aria-describedby={step === 'terms' && !s.terms ? 's-terms-why' : undefined}>{t('setup.next')}</Button>
              </div>}
        </div>
        </form>
      </Card>
      )}
    </StandalonePage>
  )
}

function ModulesStep({ s, set, error }: { s: State; set: (p: Partial<State>) => void; error?: string }) {
  const { t } = useTranslation('core')
  const q = useSetupModules()
  const name = (id: ModuleId) => t(`modules.${id}.name`, { ns: 'common' })
  if (q.isPending) return <Loading />
  if (q.error) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const all = q.data.modules.filter((m) => !notOffered(m.id)) // #819: not offered in this build
  // A bundle leaves out what this install cannot run (the honeypot on a container-only install), as the box does.
  const here = (id: ModuleId) => all.find((m) => m.id === id)?.available !== false
  const bundle = (b: Exclude<BundleId, 'custom'>) => BUNDLES[b].filter(here)
  const notHere = all.filter((m) => !m.available).map((m) => m.id)
  // Custom keeps what the administrator ticked there; until they change something it is every module (everyModule)
  const picked = s.picked ?? everyModule(q.data.modules)
  const choose = (b: BundleId) => set({ bundle: b })
  const toggle = (id: ModuleId, on: boolean) => set({ picked: on ? closure(id, all, picked) : without(id, all, picked) })
  return (
    <div className="mt-4 grid gap-4">
      <RadioGroup value={s.bundle} onValueChange={(v) => choose(v as BundleId)} aria-label={t('setup.modules.title')}>
        {(['smb', 'mid', 'custom'] as const).map((b) => (
          <div key={b} className={cn('flex items-start gap-3 rounded-md border p-3', s.bundle === b ? 'border-accent bg-accent-soft' : 'border-rule')}>
            <RadioItem id={`bundle-${b}`} value={b} className="mt-0.5" />
            <label htmlFor={`bundle-${b}`} className="grid flex-1 gap-0.5 text-sm">
              <span className="font-medium">{t(`setup.modules.${b}.name`)}</span>
              <span className="text-meta text-muted">{t(`setup.modules.${b}.desc`)}</span>
              {b !== 'custom' ? <span className="text-meta text-muted">{bundle(b).filter((m) => m !== 'core').map(name).join(', ')}</span> : null}
            </label>
            {b !== 'custom' ? <InfoTip topic={t(`setup.modules.${b}.name`)}>{t(`setup.modules.${b}.descInfo`)}</InfoTip> : null}
          </div>
        ))}
      </RadioGroup>
      {notHere.length ? <div className="flex items-center gap-1"><p className="text-meta text-muted">{t('setup.modules.notHere', { list: notHere.map(name).join(', ') })}</p><InfoTip topic={t('setup.modules.notHereOne')}>{t('setup.modules.notHereInfo')}</InfoTip></div> : null}
      {s.bundle === 'custom' ? (
        <fieldset className="grid gap-2 border-t border-rule pt-3">
          <legend className="flex items-center gap-1 text-sm font-medium">{t('setup.modules.pick')}<InfoTip topic={t('setup.modules.pick')}>{t('setup.modules.pickInfo')}</InfoTip></legend>
          <p className="text-meta text-muted">{t('setup.modules.pickHint')}</p>
          {all.filter((m) => m.tier !== 'core').map((m) => (
            <div key={m.id} className="flex items-start gap-2.5">
              <Checkbox id={`m-${m.id}`} checked={picked.has(m.id)} disabled={!m.available} onCheckedChange={(v) => toggle(m.id, v === true)} className="mt-0.5" />
              <label htmlFor={`m-${m.id}`} className="grid text-sm"><span className="flex items-center gap-1.5">{name(m.id)}{' '}<ScopeBadge scope={scopeOf(m.id, false)} className="h-5 px-1.5 text-caption" /></span>{m.available ? null : <span className="text-caption text-muted">{t('setup.modules.notHereOne')}</span>}{m.depends.filter((d) => d !== 'core').length ? <span className="text-caption text-muted">{t('setup.modules.needs', { list: m.depends.filter((d) => d !== 'core').map(name).join(', ') })}</span> : null}</label>
            </div>
          ))}
        </fieldset>
      ) : null}
      {error ? <p role="alert" className="text-meta text-danger">{error}</p> : null}
    </div>
  )
}

const STEP_COUNT = STEPS.length

/** The steps down the brand panel (from lg): done ones ticked, the current one ringed, each with its one line. */
function SetupSteps({ idx, restoring = false }: { idx: number; restoring?: boolean }) {
  const { t } = useTranslation('core')
  return (
    <div className="grid gap-8 pt-16">
      <p className="max-w-xs text-lg font-semibold text-ink">{t(restoring ? 'setup.restore.title' : 'setup.asideTitle')}</p>
      <ol aria-label={t('setup.steps')} className="grid">
        {STEPS.map((k, i) => {
          const done = i < idx
          const now = i === idx
          return (
            <li key={k} aria-current={now ? 'step' : undefined} className="relative grid grid-cols-[1.5rem_minmax(0,1fr)] gap-x-3 pb-6 last:pb-0">
              {/* the line to the next step: accent once this step is done */}
              {i < STEP_COUNT - 1 ? <span aria-hidden className={cn('absolute top-7 bottom-1 left-2.75 w-px', done ? 'bg-accent' : 'bg-rule-strong')} /> : null}
              <span className={cn('relative grid size-6 place-items-center rounded-full text-caption font-semibold tabular-nums',
                done ? 'bg-accent text-accent-ink' : now ? 'bg-surface text-accent ring-2 ring-accent' : 'bg-surface text-faint ring-1 ring-rule-strong')}>
                {done ? <Check aria-hidden className="size-3.5" strokeWidth={3} /> : i + 1}
                {done ? <span className="sr-only">{t('setup.stepDone')}</span> : null}
              </span>
              <span className="grid gap-0.5 pt-0.5">
                <span className={cn('text-sm', now ? 'font-semibold text-ink' : done ? 'font-medium text-muted' : 'font-medium text-faint')}>{t(`setup.step.${k}`)}</span>
                {now ? <span className="text-meta text-muted">{t(`setup.stepLine.${k}`)}</span> : null}
              </span>
            </li>
          )
        })}
      </ol>
    </div>
  )
}

/** Below lg: "Step 2 of 6 · Account" and a thin bar of the steps. */
function StepBar({ idx }: { idx: number }) {
  const { t } = useTranslation('core')
  const k = STEPS[idx] ?? STEPS[0]
  return (
    <div className="grid gap-2 lg:hidden">
      <p className="flex items-baseline justify-between gap-3 text-meta">
        <span className="font-medium text-ink">{t(`setup.step.${k}`)}</span>
        <span className="tabular-nums text-muted">{t('setup.stepOf', { n: idx + 1, total: STEP_COUNT })}</span>
      </p>
      <div role="progressbar" aria-label={t('setup.steps')} aria-valuemin={1} aria-valuemax={STEP_COUNT} aria-valuenow={idx + 1} className="grid grid-flow-col gap-1">
        {STEPS.map((x, i) => <i key={x} className={cn('h-1 rounded-full', i <= idx ? 'bg-accent' : 'bg-rule-strong')} />)}
      </div>
    </div>
  )
}

/** Custom's starting choice at setup: every module this build offers and this install can run, preview modules included; a module
 *  whose dependency is left out is left out too. The administrator turns off what they do not need, here or later in Settings. */
function everyModule(all: (ModuleDef & { available?: boolean })[]): Set<ModuleId> {
  let picked = new Set<ModuleId>(all.map((m) => m.id))
  for (const m of all) if (notOffered(m.id) || m.available === false) picked = without(m.id, all, picked)
  picked.add('core')
  return picked
}

/** What Vedette does with the box's own connection, above the ranges of the network step: read again every time the step shows.
 *  Nothing on a container-only install or a box that was not installed with install.sh. */
function BoxNetworkBlock() {
  const { t } = useTranslation('core')
  const q = useBoxNetwork(true)
  const state = q.data
  if (!state) return null
  return (
    <div className="rounded-md border border-rule bg-surface p-3" data-testid="setup-box-network">
      <p className="text-sm font-medium">{t('setup.network.box.title')}</p>
      <p className="mt-1 text-meta text-muted">{t(`setup.network.box.${state}`)}</p>
    </div>
  )
}
