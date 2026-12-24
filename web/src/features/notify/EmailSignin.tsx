// The user sign-in of the email channel (S-NOT-1): Microsoft's device code (the box polls at Microsoft's interval) or Google's
// consent page with the customer's own Desktop client, whose loopback address the admin pastes back. The refresh token stays on the
// box: the dialog only keeps the sign-in id, which the save sends.
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { BusyNote } from '@/components/common/BusyNote'
import { Field, Input } from '@/components/ui/input'
import { SecretInput } from '@/components/ui/secret-input'
import { ApiError } from '@/lib/api'
import { useCheckEmailSignin, useStartEmailSignin } from './api'
import type { EmailProvider } from './emailProviders'
import type { EmailSignin as Signin } from './types'
import { errorText } from '@/lib/errorText'

/** Where a refusal of the sign-in routes go: the field its code names, else under the sign-in. */
const SIGNIN_FIELD: Record<string, string> = { bad_tenant_id: 'tenant_id', bad_client_id: 'client_id' }

export function EmailSignin({ prov, fields, saved, error, onSignedIn, onFieldError, onTyped }: {
  prov: EmailProvider
  fields: Record<string, string>
  /** The mailbox the saved channel is signed in as, when the saved sign-in fits these settings. */
  saved: string | null
  error?: string
  onSignedIn: (id: string | null, mailbox: string) => void
  onFieldError: (field: string, message: string) => void
  /** Whether a client secret or a pasted address is typed here: the channel form asks before losing it. */
  onTyped: (typed: boolean) => void
}) {
  const { t } = useTranslation('notify')
  const start = useStartEmailSignin()
  const check = useCheckEmailSignin()
  const [s, setS] = useState<Signin | null>(null)
  const [clientSecret, setClientSecret] = useState('')
  const [pasted, setPasted] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const google = prov.auth === 'google_user'
  const who = t(google ? 'signin.google' : 'signin.microsoft')
  // #930 review r1 M5: the timer's own checks of a device sign-in run quietly; only a check the person asked for shows the busy state
  const [manual, setManual] = useState(false)
  const checking = check.isPending && manual
  const busy = start.isPending || checking

  const fail = (e: unknown) => {
    const field = e instanceof ApiError ? SIGNIN_FIELD[e.code] : undefined
    const msg = errorText(e)
    if (field) onFieldError(field, msg)
    else setErr(msg)
  }
  const got = (v: Signin) => {
    setS(v)
    if (v.status === 'signed_in' && v.mailbox) onSignedIn(v.id, v.mailbox)
  }
  const begin = () => {
    setErr(null)
    onSignedIn(null, '')
    start.mutate({ provider: prov.id as Signin['provider'], client_id: (fields.client_id ?? '').trim(), ...(google ? { client_secret: clientSecret.trim() } : { tenant_id: (fields.tenant_id ?? '').trim() }) }, { onSuccess: got, onError: fail })
  }
  const poll = (url?: string, byHand = true) => {
    if (!s) return
    // #930 review r2: a check is already running (the timer's): a press joins it (shows its busy state) instead of starting a
    // second one on the same mutation; the timer never starts one over a press. A pasted address always goes (it is new input).
    if (check.isPending && !url) { if (byHand) setManual(true); return }
    setErr(null)
    setManual(byHand)
    check.mutate({ id: s.id, url }, { onSuccess: got, onError: fail })
  }

  // A device sign-in is checked at Microsoft's interval while it waits (the box never asks Microsoft sooner).
  const pollRef = useRef(() => poll(undefined, false))
  useEffect(() => { pollRef.current = () => poll(undefined, false) })
  useEffect(() => {
    if (s?.flow !== 'device' || s.status !== 'waiting') return
    const h = setTimeout(() => pollRef.current(), Math.max(s.interval ?? 5, 5) * 1000)
    return () => clearTimeout(h)
  }, [s])

  const status = s ? t(`signin.status.${s.status}`, { mailbox: s.mailbox, who }) : saved ? t('signin.saved', { mailbox: saved }) : t('signin.none', { who })
  return (
    <div className="grid gap-3 rounded-md border border-rule p-3">
      <span className="text-sm font-medium">{t('signin.title', { who })}</span>
      {google ? (
        <Field label={t('signin.clientSecret')} hint={t('signin.clientSecretHint')} info={t('signin.clientSecretInfo')} htmlFor="ch-email-client_secret">
          <SecretInput id="ch-email-client_secret" value={clientSecret} onChange={(e) => { setClientSecret(e.target.value); onTyped(!!(e.target.value || pasted)) }} autoComplete="new-password" />
        </Field>
      ) : null}
      <p role="status" className="text-meta">{status}</p>
      {s?.flow === 'device' && s.status === 'waiting' ? (
        <div className="grid gap-1.5 text-meta">
          <p>{t('signin.deviceOpen')} <a className="text-accent underline underline-offset-4" href={s.verification_uri} target="_blank" rel="noopener noreferrer">{s.verification_uri}</a></p>
          <p>{t('signin.deviceCode')} <code aria-label={t('signin.codeLabel')} className="rounded-sm bg-sunken px-2 py-1 font-mono text-base tracking-widest">{s.user_code}</code></p>
          <div><Button size="sm" disabled={start.isPending} busy={checking} busyLabel={t('common:busy.checking')} onClick={() => poll()}>{t('signin.checkNow')}</Button></div>
        </div>
      ) : null}
      {s?.flow === 'paste' && s.status === 'waiting' ? (
        <div className="grid gap-2 text-meta">
          <ol className="list-decimal pl-5">
            <li><a className="text-accent underline underline-offset-4" href={s.consent_url} target="_blank" rel="noopener noreferrer">{t('signin.pasteOpen')}</a></li>
            <li>{t('signin.pasteStep2')}</li>
            <li>{t('signin.pasteStep3')}</li>
          </ol>
          <Field label={t('signin.pasteLabel')} htmlFor="ch-email-pasted">
            <Input id="ch-email-pasted" value={pasted} onChange={(e) => { setPasted(e.target.value); onTyped(!!(e.target.value || clientSecret)) }} placeholder="http://127.0.0.1:…/?state=…&code=…" autoComplete="off" />
          </Field>
          <div><Button size="sm" disabled={start.isPending || !pasted.trim()} busy={checking} busyLabel={t('common:busy.signingIn')} onClick={() => poll(pasted)}>{t('signin.finish')}</Button></div>
        </div>
      ) : null}
      {err || error ? <p role="alert" className="text-meta text-danger [overflow-wrap:anywhere]">{err ?? error}</p> : null}
      <div>
        <Button id="ch-email-secret" disabled={checking} busy={start.isPending} busyLabel={t('common:busy.starting')} onClick={begin}>
          {s || saved ? t('signin.again', { who }) : t('signin.start', { who })}
        </Button>
      </div>
      {/* Each step asks Microsoft or Google (15 s per request at most) */}
      <BusyNote busy={busy}>{t('signin.waiting', { who })}</BusyNote>
    </div>
  )
}
