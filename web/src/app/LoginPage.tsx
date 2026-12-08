import { useEffect, useState, type FormEvent } from 'react'
import { useNavigate, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { useQueryClient } from '@tanstack/react-query'
import { api, ApiError } from '@/lib/api'
import { useSetup } from './RequireSession'
import { Button } from '@/components/ui/button'
import { Field, Input } from '@/components/ui/input'
import { StandalonePage } from '@/components/common/StandalonePage'
import { Crosshair, KeyRound, Radar, ShieldCheck, Wrench } from 'lucide-react'
import { Notice } from '@/components/common/PageHeader'
import { useAuthOptions } from '@/features/core/api'
import { PreviewCode } from '@/features/core/parts'
import { useCountdown } from '@/features/core/useCountdown'
import { saveSsoFlow, safeNext } from '@/features/core/ssoFlow'
import type { LoginResult, OidcStart } from '@/features/core/types'

export default function LoginPage() {
  const { t } = useTranslation()
  const [params] = useSearchParams()
  const navigate = useNavigate()
  const qc = useQueryClient()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [code, setCode] = useState('')
  const [needCode, setNeedCode] = useState(false)
  // Second step: an authenticator app or a code sent by email; with email, the user is told where the code was sent.
  const [second, setSecond] = useState<{ method: 'app' | 'email'; sentTo?: string; preview?: string; resent?: boolean }>({ method: 'app' })
  const cooldown = useCountdown()
  // Which request is waiting on the box: signing in, sending a new code, or starting single sign-on (one at a time).
  const [wait, setWait] = useState<'signIn' | 'resend' | 'sso' | null>(null)
  const busy = wait !== null
  const [ssoError, setSsoError] = useState<string | null>(null)
  // Back from the identity provider through the browser cache: the page comes back as it was left, still "busy".
  useEffect(() => {
    const back = (e: PageTransitionEvent) => { if (e.persisted) setWait(null) }
    window.addEventListener('pageshow', back)
    return () => window.removeEventListener('pageshow', back)
  }, [])
  // Hint the sample accounts only when running on sample data (a clean install does not have these accounts).
  const setup = useSetup()
  const mock = import.meta.env.VITE_API_MOCK !== 'off' && setup.data?.data_mode === 'sample'
  const sso = useAuthOptions().data?.oidc === true
  // A page that waited for Vedette to restart (useRestartWait) sends the person here when the session did not survive it.
  const after = params.get('after')
  const afterNote = after === 'restore' ? t('core:login.afterRestore') : after === 'update' ? t('core:login.afterUpdate') : null

  async function submit(e: FormEvent) {
    e.preventDefault()
    // An empty field is said on the form, not by a faded button
    if (!email.trim() || !password || (needCode && !code.trim())) { setError(t(needCode ? 'core:login.needCode' : 'core:login.needBoth')); return }
    setWait('signIn')
    setError(null)
    try {
      const r = await api.post<LoginResult>('/auth/login', needCode ? { email, password, code } : { email, password })
      // The password was right and the account has two-step sign-in: a normal step (200, no session yet), not an error.
      if (!r.ok && r.twofa) {
        const d = r.twofa
        setNeedCode(true)
        setSecond({ method: d.method, sentTo: d.sent_to, preview: d.preview_code })
        if (d.method === 'email') cooldown.start(d.resend_after ?? 60)
        return
      }
      // Not signed in and no code step: never treat it as a session.
      if (!r.ok) { setError(t('error.unknown')); return }
      qc.removeQueries({ queryKey: ['me'] }) // /me was cached as "not signed in"; drop it entirely so the target page waits for fresh data instead of bouncing back to /login
      await qc.invalidateQueries()
      navigate(safeNext(params.get('next')), { replace: true })
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('error.unknown'))
    } finally {
      setWait(null)
    }
  }

  async function resend() {
    setWait('resend')
    setError(null)
    try {
      const r = await api.post<{ sent_to: string; resend_after: number; preview_code?: string }>('/auth/login/resend-code', { email, password })
      setSecond({ method: 'email', sentTo: r.sent_to, preview: r.preview_code, resent: true })
      setCode('')
      cooldown.start(r.resend_after)
    } catch (err) {
      if (err instanceof ApiError && err.code === 'resend_too_soon') cooldown.start(Number(err.details.retry_after ?? 60))
      setError(err instanceof ApiError ? err.message : t('error.unknown'))
    } finally {
      setWait(null)
    }
  }

  // The box returns the identity provider's address and a binding; the binding stays in this tab's session storage until
  // /sso/callback posts it back, so a sign-in can only finish in the tab that started it. No cookie is added.
  async function signInSso() {
    setWait('sso')
    setSsoError(null)
    try {
      const r = await api.post<OidcStart>('/auth/oidc/start')
      saveSsoFlow({ binding: r.binding, next: safeNext(params.get('next')) })
      window.location.assign(r.authorize_url)
    } catch (err) {
      setSsoError(err instanceof ApiError ? err.message : t('error.unknown'))
      setWait(null)
    }
  }

  return (
    <StandalonePage title={t('login.title')} subtitle={t('login.lead')} aside={<Promise />} asideFoot={t('login.foot')}
      footer={mock ? <p className="rounded-md bg-sunken px-3 py-2">{t('login.demoHint')}</p> : undefined}>
      {afterNote ? <Notice tone="accent" role="status" className="mb-0" title={afterNote} /> : null}
      <form onSubmit={(e) => void submit(e)} className="grid gap-4" noValidate>
        {needCode ? (
          // The second step: the password was right, now the code. Email and password stay in the form (sent again with the code).
          <div className="grid gap-4">
            <div className="flex items-start gap-3 rounded-lg border border-rule bg-surface p-3.5">
              <span className="grid size-8 shrink-0 place-items-center rounded-md bg-accent-soft text-accent [&_svg]:size-4"><ShieldCheck aria-hidden /></span>
              <div className="grid gap-0.5">
                <p className="text-sm font-medium">{t('core:login.codeTitle')}</p>
                <p className="text-meta text-muted">{second.method === 'email' ? t('core:login.codeHintEmail', { to: second.sentTo }) : t('core:login.codeHint')}</p>
              </div>
            </div>
            <Field label={t('core:login.code')} htmlFor="code" error={error ?? undefined}>
              <Input id="code" inputMode="numeric" autoComplete="one-time-code" autoFocus maxLength={7} value={code} onChange={(e) => setCode(e.target.value)} aria-invalid={!!error}
                className="h-11 text-center font-mono text-lg tracking-widest sm:h-11" />
            </Field>
            {second.method === 'email' ? (
              <>
                <PreviewCode code={second.preview} />
                {second.resent ? <p role="status" className="text-meta">{t('core:login.resent', { to: second.sentTo })}</p> : null}
              </>
            ) : null}
          </div>
        ) : (
          <>
            <Field label={t('login.email')} htmlFor="email">
              <Input id="email" type="email" autoComplete="username" required autoFocus value={email} onChange={(e) => setEmail(e.target.value)} aria-invalid={!!error} className="h-10 sm:h-10" />
            </Field>
            <Field label={t('login.password')} htmlFor="password" error={error ?? undefined}>
              <Input id="password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} aria-invalid={!!error} aria-describedby={error ? 'password-error' : undefined} className="h-10 sm:h-10" />
            </Field>
          </>
        )}
        <Button type="submit" variant="primary" size="lg" disabled={busy} busy={wait === 'signIn'} busyLabel={t('busy.signingIn')}>{needCode ? t('core:login.verify') : t('login.signIn')}</Button>
        {needCode && second.method === 'email' ? (
          <Button variant="ghost" disabled={busy || cooldown.left > 0} busy={wait === 'resend'} busyLabel={t('busy.sending')} onClick={() => void resend()}>{cooldown.left > 0 ? t('core:login.resendIn', { s: cooldown.left }) : t('core:login.resend')}</Button>
        ) : null}
        {needCode ? <button type="button" className="link-action justify-self-center text-meta" onClick={() => { setNeedCode(false); setCode(''); setError(null) }}>{t('core:login.back')}</button> : null}
        {sso && !needCode ? (
          <>
            <div className="flex items-center gap-3 text-caption text-faint" aria-hidden><span className="h-px flex-1 bg-rule" />{t('core:login.or')}<span className="h-px flex-1 bg-rule" /></div>
            <Button size="lg" onClick={() => void signInSso()} disabled={busy} busy={wait === 'sso'} busyLabel={t('core:login.ssoStarting')}><KeyRound />{t('core:login.sso')}</Button>
          </>
        ) : null}
        {ssoError ? <p role="alert" className="text-meta text-danger">{ssoError}</p> : null}
      </form>
    </StandalonePage>
  )
}

/** The brand panel of the sign-in pages: what Vedette does, in three lines. */
export function Promise() {
  const { t } = useTranslation()
  const lines = [
    { icon: Radar, key: 'early' },
    { icon: Crosshair, key: 'exactly' },
    { icon: Wrench, key: 'todo' },
  ] as const
  return (
    <div className="grid content-center gap-8 pt-24">
      <p className="max-w-sm text-display font-semibold text-balance text-ink">{t('login.subtitle')}</p>
      <ul className="grid gap-5">
        {lines.map(({ icon: I, key }) => (
          <li key={key} className="flex items-start gap-3">
            <span className="grid size-8 shrink-0 place-items-center rounded-md bg-accent-soft text-accent [&_svg]:size-4"><I aria-hidden /></span>
            <span className="grid gap-0.5"><span className="text-sm font-medium text-ink">{t(`login.promise.${key}.title`)}</span><span className="text-meta text-muted">{t(`login.promise.${key}.body`)}</span></span>
          </li>
        ))}
      </ul>
    </div>
  )
}
