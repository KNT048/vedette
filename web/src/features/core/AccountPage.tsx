import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronRight } from 'lucide-react'
import { Link, useLocation, useSearchParams } from 'react-router'
import { ApiError } from '@/lib/api'
import { useCan } from '@/lib/session'
import { useInstallKind, useModuleEnabled } from '@/lib/modules'
import { ApproverIdentities } from '@/features/response/ApproverIdentities'
import { toast } from 'sonner'
import { PageHeader, Section, KeyValue } from '@/components/common/PageHeader'
import { SettingsGroup, SettingsGroups } from '@/components/common/SettingsLayout'
import { StateDot } from '@/components/common/StateDot'
import { Tag } from '@/components/common/Tag'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { CodeBlock } from '@/components/common/CodeBlock'
import { InfoTip } from '@/components/common/InfoTip'
import { QueryState } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input } from '@/components/ui/input'
import { fmtAgo, fmtDateTime } from '@/lib/format'
import { useAccount, useAccountMutations } from './api'
import { FormSaveBar, PreviewCode } from './parts'
import { useCountdown } from './useCountdown'
import { QrCode } from '@/components/common/QrCode'
import { deviceLabel, MIN_PASSWORD, shellQuote } from './util'
import type { Account, AccountSession, TotpStart } from './types'
import { errorText } from '@/lib/errorText'

function Profile({ a }: { a: Account }) {
  const { t } = useTranslation('core')
  const m = useAccountMutations()
  const [name, setName] = useState(a.user.name)
  const [error, setError] = useState<string | null>(null)
  const [failed, setFailed] = useState<string | null>(null)
  async function save(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setFailed(null)
    if (!name.trim()) { setError(t('account.profile.nameError')); return }
    try { await m.rename.mutateAsync(name.trim()); toast.success(t('common:saved')) } catch (err) { setFailed(errorText(err)) }
  }
  return (
    <SettingsGroup id="profile" title={t('account.profile.title')} description={t('account.profile.desc')}>
      <form onSubmit={(e) => void save(e)} className="grid gap-4" noValidate>
        <Field label={t('account.profile.name')} htmlFor="acc-name" error={error ?? undefined}><Input id="acc-name" value={name} maxLength={80} aria-invalid={!!error} onChange={(e) => setName(e.target.value)} className="max-w-sm" /></Field>
        <KeyValue items={[{ label: t('account.profile.email'), value: a.user.email }, { label: t('account.profile.role'), value: t(`common:role.${a.user.role}`) }, { label: t('account.profile.lastLogin'), value: a.user.last_login ? <span title={fmtDateTime(a.user.last_login)}>{fmtAgo(a.user.last_login)}</span> : t('account.profile.never') }]} />
        <FormSaveBar error={failed} dirty={name !== a.user.name} busy={m.rename.isPending} onDiscard={() => { setName(a.user.name); setError(null); setFailed(null) }} />
      </form>
    </SettingsGroup>
  )
}

function Password() {
  const { t } = useTranslation('core')
  const m = useAccountMutations()
  const [v, setV] = useState({ current: '', next: '', again: '' })
  const [err, setErr] = useState<{ current?: string; next?: string; again?: string }>({})
  async function save(e: React.FormEvent): Promise<boolean> {
    e.preventDefault()
    const n: typeof err = {}
    if (!v.current) n.current = t('account.password.currentError')
    if (v.next.length < MIN_PASSWORD) n.next = t('account.password.shortError', { min: MIN_PASSWORD })
    else if (v.next !== v.again) n.again = t('account.password.mismatch')
    setErr(n)
    if (n.current || n.next || n.again) return false
    try {
      await m.password.mutateAsync({ current: v.current, next: v.next })
      toast.success(t('account.password.done'))
      return true
    } catch (e2) {
      // A refused new password belongs under the new password, not under the current one.
      if (e2 instanceof ApiError && (e2.code === 'weak_password' || e2.code === 'same_password')) setErr({ next: errorText(e2) })
      else setErr({ current: errorText(e2) })
      return false
    }
  }
  const [open, setOpen] = useState(false)
  const close = (o: boolean) => { setOpen(o); if (!o) { setV({ current: '', next: '', again: '' }); setErr({}) } }
  return (
    <SettingsGroup id="password" title={t('account.password.title')} description={t('account.password.desc', { min: MIN_PASSWORD })} info={t('account.password.descInfo')}>
      {/* An edit form opens in a dialog, never inline: the row holds the one button. */}
      <div><Button onClick={() => setOpen(true)}>{t('account.password.submit')}</Button></div>
      <Dialog open={open} onOpenChange={close}>
        <DialogContent title={t('account.password.submit')} description={t('account.password.desc', { min: MIN_PASSWORD })}>
          <form id="pw-form" onSubmit={(e) => void save(e).then((ok) => ok && close(false))} className="grid gap-4" noValidate>
            <Field label={t('account.password.current')} htmlFor="pw-current" error={err.current}><Input id="pw-current" type="password" autoComplete="current-password" autoFocus value={v.current} aria-invalid={!!err.current} onChange={(e) => setV({ ...v, current: e.target.value })} /></Field>
            <Field label={t('account.password.next')} htmlFor="pw-next" error={err.next}><Input id="pw-next" type="password" autoComplete="new-password" value={v.next} aria-invalid={!!err.next} onChange={(e) => setV({ ...v, next: e.target.value })} /></Field>
            <Field label={t('account.password.again')} htmlFor="pw-again" error={err.again}><Input id="pw-again" type="password" autoComplete="new-password" value={v.again} aria-invalid={!!err.again} onChange={(e) => setV({ ...v, again: e.target.value })} /></Field>
          </form>
          <DialogFooter>
            <Button onClick={() => close(false)}>{t('common:cancel')}</Button>
            <Button type="submit" form="pw-form" variant="primary" busy={m.password.isPending} busyLabel={t('common:busy.saving')}>{t('account.password.submit')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </SettingsGroup>
  )
}

type Setup = { kind: 'app'; start: TotpStart } | { kind: 'email'; sentTo: string; preview?: string }

function TwoFactor({ a }: { a: Account }) {
  const { t } = useTranslation('core')
  const m = useAccountMutations()
  const isAdmin = useCan('admin')
  const [setup, setSetup] = useState<Setup | null>(null)
  const [code, setCode] = useState('')
  const [codeErr, setCodeErr] = useState<string | null>(null)
  const [askOff, setAskOff] = useState(false)
  const installKind = useInstallKind()
  const [pw, setPw] = useState('')
  const [pwErr, setPwErr] = useState<string | null>(null)
  // The current password, asked once on the choice screen and sent with either start call (and with "send a new code").
  const [startPw, setStartPw] = useState('')
  const [startPwErr, setStartPwErr] = useState<string | null>(null)
  const cooldown = useCountdown()
  const method = a.user.twofa_method
  const email = a.twofa_email

  /** Both ways start with the current password: a click without it says so under the field. */
  const needPw = () => { if (startPw) return false; setStartPwErr(t('account.twofa.startPasswordNeeded')); document.getElementById('twofa-start-pw')?.focus(); return true }
  async function startApp() {
    if (needPw()) return
    setStartPwErr(null)
    try { setSetup({ kind: 'app', start: await m.start2fa.mutateAsync(startPw) }); setCode(''); setCodeErr(null) } catch (e) { setStartPwErr(errorText(e)) }
  }
  async function sendEmail() {
    if (!setup && needPw()) return
    try {
      setStartPwErr(null)
      const r = await m.startEmail2fa.mutateAsync(startPw)
      setSetup({ kind: 'email', sentTo: r.sent_to, preview: (r as { preview_code?: string }).preview_code }); setCode(''); setCodeErr(null); cooldown.start(r.resend_after)
    } catch (e) {
      // 429 resend_too_soon: the code already sent is still valid, so keep the form and just show the wait
      if (e instanceof ApiError && e.code === 'resend_too_soon') cooldown.start(Number(e.details.retry_after ?? 60))
      if (setup) setCodeErr(errorText(e)); else setStartPwErr(errorText(e))
    }
  }
  async function confirm(e: React.FormEvent) {
    e.preventDefault()
    setCodeErr(null)
    try {
      if (setup?.kind === 'email') await m.confirmEmail2fa.mutateAsync(code.trim()); else await m.confirm2fa.mutateAsync(code.trim())
      setSetup(null); setStartPw('')
      toast.success(t('account.twofa.enabled'))
    } catch (err) { setCodeErr(errorText(err)) }
  }
  async function off() {
    setPwErr(null)
    try { await m.disable2fa.mutateAsync(pw); setAskOff(false); setPw(''); toast.success(t('account.twofa.disabled')) } catch (err) { setPwErr(errorText(err)) }
  }
  const busy = m.confirm2fa.isPending || m.confirmEmail2fa.isPending
  const reason = email.reason === 'module_off' ? t('account.twofa.email.moduleOff') : t('account.twofa.email.notReady')
  return (
    <SettingsGroup id="two-step" title={t('account.twofa.title')} description={t('account.twofa.desc')} info={t('account.twofa.descInfo')}
      aside={method ? <StateDot tone="ok">{t('account.twofa.onWith', { method: t(`account.twofa.method.${method}`) })}</StateDot> : <StateDot tone="warn">{t('account.twofa.off')}</StateDot>}>
      {method ? (
        <div className="grid gap-4">
          <p className="text-sm">{method === 'email' ? t('account.twofa.emailActive', { to: email.sent_to }) : t('account.twofa.appActive')}</p>
          {/* The way back in without the phone or mailbox; for the sole admin, the box console. */}
          {isAdmin ? (
            // Folded: the way back in without the phone or mailbox; for the sole admin, the box console.
            <details className="group text-meta">
              <summary className="flex w-fit cursor-pointer list-none items-center gap-1 text-muted hover:text-ink [&::-webkit-details-marker]:hidden"><ChevronRight aria-hidden className="size-3.5 transition-transform duration-(--motion-fast) group-open:rotate-90" />{t('account.twofa.lostTitle')}</summary>
              <div className="mt-2 grid gap-2">
                <div className="flex items-center gap-1">
                  <p className="text-muted">{t('account.twofa.lostAdmin')}</p>
                  <InfoTip topic={t('account.twofa.lostAdminCommand')}>{t('account.twofa.lostAdminInfo')}</InfoTip>
                </div>
                {installKind ? (
                  <CodeBlock label={t('account.twofa.lostAdminCommand')} code={`${installKind === 'container' ? 'docker' : 'sudo podman'} exec vedette-core /vedette reset-admin ${shellQuote(a.user.email)}`} wrapOnPhone />
                ) : null}
                {installKind === 'container' ? <p className="text-muted">{t('account.twofa.lostAdminPodman')}</p> : null}
              </div>
            </details>
          ) : <p className="text-meta text-muted">{t('account.twofa.lostUser')}</p>}
          <div><Button className="text-danger" onClick={() => { setPw(''); setPwErr(null); setAskOff(true) }}>{t('account.twofa.turnOff')}</Button></div>
        </div>
      ) : setup ? (
        <form onSubmit={(e) => void confirm(e)} className="grid gap-4" noValidate>
          {setup.kind === 'app' ? (
            <>
              <p className="text-sm">{t('account.twofa.app.scan')}</p>
              <QrCode value={setup.start.otpauth} label={t('account.twofa.app.qrLabel')} />
              <AuthenticatorGuide />
              <CodeBlock label={t('account.twofa.key')} code={setup.start.secret} />
              <CodeBlock label={t('account.twofa.uri')} code={setup.start.otpauth} />
              <p className="text-sm">{t('account.twofa.app.enter')}</p>
            </>
          ) : (
            <>
              <div className="flex items-center gap-1">
                <p className="text-sm" role="status">{t('account.twofa.email.sent', { to: setup.sentTo })}</p>
                <InfoTip topic={t('account.twofa.code')}>{t('account.twofa.email.sentInfo')}</InfoTip>
              </div>
              <PreviewCode code={setup.preview} />
            </>
          )}
          <Field label={t('account.twofa.code')} info={setup.kind === 'app' ? t('account.twofa.codeHint') : t('account.twofa.email.codeHint')} htmlFor="totp-code" error={codeErr ?? undefined}>
            <Input id="totp-code" inputMode="numeric" autoComplete="one-time-code" maxLength={7} value={code} aria-invalid={!!codeErr} onChange={(e) => setCode(e.target.value)} className="max-w-40" />
          </Field>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" variant="primary" busy={busy} busyLabel={t('common:busy.verifying')}>{t('account.twofa.confirm')}</Button>
            {setup.kind === 'email' ? <Button disabled={cooldown.left > 0} busy={m.startEmail2fa.isPending} busyLabel={t('common:busy.sending')} onClick={() => void sendEmail()}>{cooldown.left > 0 ? t('account.twofa.email.resendIn', { s: cooldown.left }) : t('account.twofa.email.resend')}</Button> : null}
            <Button onClick={() => setSetup(null)}>{t('common:cancel')}</Button>
          </div>
        </form>
      ) : (
        <div className="grid gap-4">
          <Field label={t('account.twofa.startPassword')} hint={t('account.twofa.startPasswordHint')} htmlFor="twofa-start-pw" error={startPwErr ?? undefined}>
            <Input id="twofa-start-pw" type="password" autoComplete="current-password" value={startPw} aria-invalid={!!startPwErr} onChange={(e) => { setStartPw(e.target.value); setStartPwErr(null) }} className="max-w-sm" />
          </Field>
          {/* Two ways, one row each: what it is on the left, its button on the right. */}
          <ul aria-label={t('account.twofa.methods')} className="grid divide-y divide-rule border-y border-rule">
            <li className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 py-3.5">
              <div className="grid max-w-md gap-0.5">
                <h3 className="text-sm font-medium">{t('account.twofa.method.app')}</h3>
                <p className="text-meta text-muted">{t('account.twofa.app.desc')}</p>
              </div>
              <Button variant="primary" onClick={() => void startApp()} busy={m.start2fa.isPending} busyLabel={t('common:busy.starting')}>{t('account.twofa.app.setup')}</Button>
            </li>
            <li className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 py-3.5">
              <div className="grid max-w-md gap-0.5">
                <h3 className="text-sm font-medium">{t('account.twofa.method.email')}</h3>
                <p className="text-meta text-muted">{t('account.twofa.email.desc', { to: email.sent_to })}</p>
                {email.available ? null : (
                  <p id="twofa-email-why" className="text-meta text-warn">
                    {reason}{' '}
                    {isAdmin
                      ? <Link className="link" to={email.reason === 'module_off' ? '/settings/modules#module-notify' : '/settings/channels'}>{email.reason === 'module_off' ? t('account.twofa.email.openModules') : t('account.twofa.email.openChannels')}</Link>
                      : t('account.twofa.email.askAdmin')}
                  </p>
                )}
              </div>
              <Button disabled={!email.available} busy={m.startEmail2fa.isPending} busyLabel={t('common:busy.sending')} aria-describedby={email.available ? undefined : 'twofa-email-why'} onClick={() => void sendEmail()}>{t('account.twofa.email.setup')}</Button>
            </li>
          </ul>
        </div>
      )}
      <Dialog open={askOff} onOpenChange={setAskOff}>
        <DialogContent title={t('account.twofa.offAsk.title')} description={t('account.twofa.offAsk.body')}>
          <Field label={t('account.twofa.offAsk.password')} htmlFor="twofa-off-pw" error={pwErr ?? undefined}><Input id="twofa-off-pw" type="password" autoComplete="current-password" value={pw} aria-invalid={!!pwErr} onChange={(e) => setPw(e.target.value)} /></Field>
          <DialogFooter><Button onClick={() => setAskOff(false)}>{t('common:cancel')}</Button><Button variant="danger" disabled={!pw} busy={m.disable2fa.isPending} busyLabel={t('common:busy.turningOff')} onClick={() => void off()}>{t('account.twofa.offAsk.confirm')}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </SettingsGroup>
  )
}

// Google Authenticator first (as GitHub's and Google's own 2FA steps do), any TOTP app works. Plain links: nothing is loaded from them.
const STORE = { ios: 'https://apps.apple.com/app/google-authenticator/id388497605', android: 'https://play.google.com/store/apps/details?id=com.google.android.apps.authenticator2' }

/** Three steps under the QR code (S-CORE-3): install, + then Scan a QR code, type the 6-digit code. */
function AuthenticatorGuide() {
  const { t } = useTranslation('core')
  const store = (href: string, label: string) => <a className="link" href={href} target="_blank" rel="noreferrer">{label}</a>
  return (
    <div className="grid gap-1.5 border-y border-rule py-3">
      <div className="flex items-center gap-1">
        <p className="text-sm font-medium">{t('account.twofa.guide.title')}</p>
        {/* #824: the how-to steps sit behind ⓘ; the store links stay visible. */}
        <InfoTip topic={t('account.twofa.method.app')}>
          <ol className="grid list-decimal gap-1 pl-5"><li>{t('account.twofa.guide.scan')}</li><li>{t('account.twofa.guide.type')}</li></ol>
          <p>{t('account.twofa.guide.other')}</p>
        </InfoTip>
      </div>
      <p className="text-meta">{t('account.twofa.guide.install')} {store(STORE.ios, t('account.twofa.guide.appStore'))} · {store(STORE.android, t('account.twofa.guide.googlePlay'))}</p>
    </div>
  )
}

/** An SSO account has no Vedette password and no Vedette two-step sign-in; the identity provider handles both. */
function SsoNote() {
  const { t } = useTranslation('core')
  return (
    <SettingsGroup id="password" title={t('account.signIn')} description={t('account.sso.body')} info={t('account.sso.bodyInfo')}>
      <p className="text-sm text-muted">{t('account.sso.where')}</p>
    </SettingsGroup>
  )
}

function Sessions({ a }: { a: Account }) {
  const { t } = useTranslation('core')
  const m = useAccountMutations()
  const columns: ColumnDef<AccountSession>[] = [
    // The stored User-Agent is long and unreadable: a short "Browser on OS", the raw text in the tooltip, the badge apart from it.
    { id: 'device', header: t('account.sessions.device'), accessorFn: (s) => deviceLabel(s.device), cell: ({ row }) => (
      <span className="flex flex-wrap items-center gap-x-2 gap-y-1"><span className="font-medium" title={row.original.device}>{deviceLabel(row.original.device) || '–'}</span>{row.original.current ? <Tag tone="accent">{t('account.sessions.current')}</Tag> : null}</span>
    ) },
    { id: 'ip', header: t('account.sessions.ip'), accessorFn: (s) => s.ip },
    { id: 'started', header: t('account.sessions.started'), accessorFn: (s) => s.started_at, cell: ({ row }) => <span title={fmtDateTime(row.original.started_at)}>{fmtAgo(row.original.started_at)}</span> },
    { id: 'last', header: t('account.sessions.last'), accessorFn: (s) => s.last_seen, cell: ({ row }) => <span title={fmtDateTime(row.original.last_seen)}>{fmtAgo(row.original.last_seen)}</span> },
    { id: 'end', header: t('account.sessions.end'), enableSorting: false, accessorFn: () => '', cell: ({ row }) => (row.original.current ? <span className="text-muted">–</span> : (
      <Button size="sm" aria-label={t('account.sessions.endOf', { device: deviceLabel(row.original.device), ip: row.original.ip })} disabled={m.revoke.isPending} busy={m.revoke.isPending && m.revoke.variables === row.original.id} busyLabel={t('account.sessions.ending')} onClick={() => void m.revoke.mutateAsync(row.original.id).then(() => toast.success(t('account.sessions.ended'))).catch((e) => toast.error(errorText(e)))}>{t('account.sessions.endBtn')}</Button>
    )) },
  ]
  const others = a.sessions.filter((s) => !s.current).length
  return (
    <Section id="sessions" title={t('account.sessions.title')} description={t('account.sessions.desc')} actions={others ? <Button busy={m.revokeOthers.isPending} busyLabel={t('account.sessions.ending')} onClick={() => void m.revokeOthers.mutateAsync().then(() => toast.success(t('account.sessions.endedAll'))).catch((e) => toast.error(errorText(e)))}>{t('account.sessions.endOthers')}</Button> : undefined}>
      <DataTable urlKey="sessions" data={a.sessions} columns={columns} caption={t('account.sessions.title')} search={a.sessions.length > 8}
        mobileRow={(x) => (
          <div className="flex items-start justify-between gap-3">
            <div className="grid min-w-0 gap-0.5">
              <span className="flex flex-wrap items-center gap-2 font-medium" title={x.device}>{deviceLabel(x.device) || '–'}{x.current ? <Tag tone="accent">{t('account.sessions.current')}</Tag> : null}</span>
              <span className="text-meta text-muted" title={fmtDateTime(x.last_seen)}>{x.ip} · {fmtAgo(x.last_seen)}</span>
            </div>
            {x.current ? null : <Button size="sm" aria-label={t('account.sessions.endOf', { device: deviceLabel(x.device), ip: x.ip })} disabled={m.revoke.isPending} busy={m.revoke.isPending && m.revoke.variables === x.id} busyLabel={t('account.sessions.ending')} onClick={() => void m.revoke.mutateAsync(x.id).then(() => toast.success(t('account.sessions.ended'))).catch((e) => toast.error(errorText(e)))}>{t('account.sessions.endBtn')}</Button>}
          </div>
        )} />
    </Section>
  )
}

// The page was four tabs; it is one page now. An old `?tab=` scrolls to its part; an old anchor (`#two-step` from the two-step prompt,
// `#approver-identities` from the chat link page, `#twofa-start-pw`) is an id on this page, so the shell's deep link finds it.
const TAB_TO_PART: Record<string, string> = { profile: 'profile', 'sign-in': 'password', sessions: 'sessions', approvers: 'approver-identities' }

function useOldTab(ready: boolean) {
  const [params] = useSearchParams()
  const { hash } = useLocation()
  const tab = params.get('tab')
  useEffect(() => {
    if (!ready || !tab || hash) return
    document.getElementById(TAB_TO_PART[tab] ?? '')?.scrollIntoView({ block: 'start' })
  }, [ready, tab, hash])
}

export default function AccountPage() {
  const { t } = useTranslation('core')
  const q = useAccount()
  const operator = useCan('operator')
  const responseOn = useModuleEnabled('response') === true
  const approver = operator && responseOn // S-RESP-2: approvers prove their approval channel addresses
  useOldTab(!!q.data)
  return (
    <div className="mx-auto max-w-4xl">
      <PageHeader title={t('settings.myAccount')} meta={t('account.meta')} stories={['S-CORE-3']} />
      {/* As GitHub's account settings: profile and how I sign in as rows, then where I am signed in, then (approvers) my approval
          channels; a part the person cannot use is left out. */}
      <QueryState query={q}>{(a) => (
        <div className="grid gap-8">
          <SettingsGroups>
            <Profile a={a} />
            {a.user.sso ? <SsoNote /> : <><Password /><TwoFactor a={a} /></>}
          </SettingsGroups>
          <Sessions a={a} />
          {approver ? <ApproverIdentities /> : null}
        </div>
      )}</QueryState>
    </div>
  )
}
