import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Notice } from '@/components/common/PageHeader'
import { SettingsGroup, SettingsGroups } from '@/components/common/SettingsLayout'
import { StateDot } from '@/components/common/StateDot'
import { Button } from '@/components/ui/button'
import { Collapse } from '@/components/ui/collapse'
import { ExpandToggle } from '@/components/common/ListParts'
import { Field, Input, Textarea } from '@/components/ui/input'
import { SecretInput } from '@/components/ui/secret-input'
import { Segmented } from '@/components/ui/segmented'
import { api, ApiError } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import { fmtDate } from '@/lib/format'
import { FormSaveBar, useGate } from './parts'
import type { InternetAccess, InternetAccessSave, InternetTest } from './types'

export const useInternet = (enabled = true) => useQuery({ queryKey: ['core', 'internet'], queryFn: () => api.get<InternetAccess>('/core/internet'), enabled })

type Draft = { on: boolean; host: string; port: string; username: string; password: string; bypass: string; ca_pem: string }
type FieldName = 'host' | 'port' | 'username' | 'password' | 'bypass' | 'ca_pem'
const draftOf = (d: InternetAccess, on = d.on): Draft => ({ on, host: d.host, port: d.port ? String(d.port) : '', username: d.username, password: '', bypass: d.bypass.join('\n'), ca_pem: d.ca_pem })
const saveOf = (v: Draft, d: InternetAccess): InternetAccessSave => v.on
  ? {
      on: true, host: v.host.trim(), port: Number(v.port) || 0, username: v.username.trim(), bypass: v.bypass.split(/[\n,\s]+/).filter(Boolean), ca_pem: v.ca_pem,
      // an empty field keeps the saved password; without a user name there is none
      ...(v.password ? { password: v.password } : v.username.trim() && d.password_saved ? {} : { password: '' }),
    }
  : { on: false, host: '', port: 0, username: '', bypass: [], ca_pem: '' }

/** Whether the sites answered, in one line; every site is one click away. A proxy that is itself the problem is one cause, no list. */
function TestResult({ r }: { r: InternetTest }) {
  const { t } = useTranslation('internet')
  const [open, setOpen] = useState(false)
  const failed = r.sites.filter((s) => !s.ok)
  const list = r.ok ? (open ? r.sites : []) : failed
  return (
    <Notice role="status" tone={r.ok ? 'accent' : 'danger'} className="mb-0" title={r.ok ? t('test.ok') : r.cause || failed.length === r.sites.length ? t('test.failed') : t('test.some', { count: failed.length })}>
      {r.cause ? <p>{r.cause.message}</p> : null}
      {!r.ok && !r.cause && failed.some((s) => s.error?.code === 'site_blocked') ? <p>{t('test.allow')}</p> : null}
      {r.opens_encrypted ? <p>{t('test.opens', { by: r.opens_encrypted })}</p> : null}
      {r.ok ? <ExpandToggle open={open} onToggle={() => setOpen((o) => !o)} controls="internet-sites">{t('test.show')}</ExpandToggle> : null}
      <Collapse id="internet-sites" open={!r.cause && list.length > 0}>
        <ul aria-label={t('test.list')} className="grid gap-1 pt-1.5">
          {list.map((s) => (
            <li key={s.host} className="grid gap-0.5">
              <StateDot tone={s.ok ? 'ok' : 'danger'}>{t('test.site', { host: s.host, use: s.use })}</StateDot>
              {s.error ? <span className="pl-4 text-meta">{s.error.message}</span> : null}
            </li>
          ))}
        </ul>
      </Collapse>
    </Notice>
  )
}

/** The proxy of the box: the form of Settings, Internet access, and of the dialog a page opens where the missing connection shows. */
export function InternetForm({ initial, startOn, onSaved }: { initial: InternetAccess; startOn?: boolean; onSaved?: () => void }) {
  const { t } = useTranslation(['internet', 'common'])
  const gate = useGate('admin')
  const qc = useQueryClient()
  const start = draftOf(initial, startOn || initial.on)
  const [v, setV] = useState<Draft>(start)
  const [bad, setBad] = useState<{ field?: FieldName; text: string } | null>(null)
  const set = (p: Partial<Draft>) => { setV((x) => ({ ...x, ...p })); setBad(null); test.reset() }
  const failed = (e: unknown) => {
    const f = e instanceof ApiError ? (e.details.field as FieldName | undefined) : undefined
    setBad({ field: f, text: errorText(e) })
    if (f) document.getElementById(`internet-${f}`)?.focus()
  }
  const test = useMutation({ mutationFn: (b: InternetAccessSave) => api.post<InternetTest>('/core/internet/test', b), onError: failed })
  const save = useMutation({
    mutationFn: (b: InternetAccessSave) => api.put<InternetAccess>('/core/internet', b),
    onSuccess: (d) => {
      qc.setQueryData(['core', 'internet'], d)
      void qc.invalidateQueries({ queryKey: ['feeds'] }) // the sources that waited are pulled now
      toast.success(t(d.on ? 'saved' : 'savedDirect'))
      setV(draftOf(d))
      if (onSaved) onSaved()
      else test.mutate(saveOf(draftOf(d), d)) // the saved way is proved at once
    },
    onError: failed,
  })
  const dirty = JSON.stringify(v) !== JSON.stringify(draftOf(initial))
  const err = (f: FieldName) => (bad?.field === f ? bad.text : undefined)
  // the box never sends a saved password to another proxy or for another user name
  const other = initial.password_saved && (v.host.trim() !== initial.host || v.port !== String(initial.port) || v.username.trim() !== initial.username)
  const busy = save.isPending || test.isPending

  // the test stands under what it tests
  const prove = (
    <>
      <div><Button disabled={gate.disabled || busy} title={gate.title} busy={test.isPending} busyLabel={t('test.busy')} onClick={() => test.mutate(saveOf(v, initial))}>{t('test.button')}</Button></div>
      {test.data ? <TestResult r={test.data} /> : null}
      {bad && !bad.field ? <p role="alert" className="text-meta text-danger">{bad.text}</p> : null}
    </>
  )

  return (
    <form noValidate className="grid gap-3" aria-label={t('title')} onSubmit={(e) => { e.preventDefault(); save.mutate(saveOf(v, initial)) }}>
      <SettingsGroups>
        <SettingsGroup id="internet-way" title={t('way.title')} description={t('way.desc')}>
          <Segmented label={t('way.title')} value={v.on ? 'proxy' : 'direct'} onChange={(w) => { if (!gate.disabled) set({ on: w === 'proxy' }) }} options={[{ value: 'direct', label: t('way.direct') }, { value: 'proxy', label: t('way.proxy') }]} />
          {v.on ? null : prove}
        </SettingsGroup>
        {v.on ? (
          <>
            <SettingsGroup id="internet-proxy" title={t('proxy.title')} description={t('proxy.desc')}>
              <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_7rem]">
                <Field label={t('proxy.host')} hint={t('proxy.hostHint')} htmlFor="internet-host" error={err('host')}>
                  <Input id="internet-host" value={v.host} disabled={gate.disabled} autoComplete="off" spellCheck={false} maxLength={253} onChange={(e) => set({ host: e.target.value })} />
                </Field>
                <Field label={t('proxy.port')} htmlFor="internet-port" error={err('port')}>
                  <Input id="internet-port" inputMode="numeric" placeholder="3128" value={v.port} disabled={gate.disabled} maxLength={5} onChange={(e) => set({ port: e.target.value.replace(/\D/g, '') })} />
                </Field>
              </div>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={t('proxy.user')} hint={t('proxy.userHint')} info={t('proxy.userInfo')} htmlFor="internet-username" error={err('username')}>
                  <Input id="internet-username" value={v.username} disabled={gate.disabled} autoComplete="off" spellCheck={false} maxLength={128} onChange={(e) => set({ username: e.target.value })} />
                </Field>
                <Field label={t('proxy.password')} hint={initial.password_saved ? t(other ? 'proxy.passwordAgain' : 'proxy.passwordSaved') : undefined} htmlFor="internet-password" error={err('password')}>
                  <SecretInput id="internet-password" value={v.password} disabled={gate.disabled || !v.username.trim()} autoComplete="new-password" maxLength={256} onChange={(e) => set({ password: e.target.value })} />
                </Field>
              </div>
              {prove}
            </SettingsGroup>
            <SettingsGroup id="internet-bypass-group" title={t('bypass.title')} description={t('bypass.desc')} info={t('bypass.info')}>
              <Field label={t('bypass.label')} hint={t('bypass.hint')} htmlFor="internet-bypass" error={err('bypass')}>
                <Textarea id="internet-bypass" rows={3} spellCheck={false} value={v.bypass} disabled={gate.disabled} onChange={(e) => set({ bypass: e.target.value })} />
              </Field>
            </SettingsGroup>
            <SettingsGroup id="internet-ca" title={t('ca.title')} description={t('ca.desc')} info={t('ca.info')}>
              <Field label={t('ca.label')} htmlFor="internet-ca_pem" error={err('ca_pem')}>
                <Textarea id="internet-ca_pem" className="font-mono text-caption" rows={v.ca_pem ? 6 : 2} spellCheck={false} autoComplete="off" placeholder="-----BEGIN CERTIFICATE-----" value={v.ca_pem} disabled={gate.disabled} onChange={(e) => set({ ca_pem: e.target.value })} />
                {v.ca_pem === initial.ca_pem ? initial.ca_certs.map((c) => {
                  const over = Date.parse(c.expires_at) < Date.now()
                  return <p key={c.subject + c.expires_at} className={over ? 'text-meta text-danger' : 'text-meta text-muted'}>{t(over ? 'ca.expired' : 'ca.saved', { subject: c.subject, date: fmtDate(c.expires_at) })}</p>
                }) : null}
              </Field>
              {v.ca_pem ? <div><Button size="sm" variant="ghost" disabled={gate.disabled} onClick={() => set({ ca_pem: '' })}>{t('ca.remove')}</Button></div> : null}
            </SettingsGroup>
          </>
        ) : null}
      </SettingsGroups>
      <FormSaveBar dirty={dirty && !gate.disabled} busy={save.isPending} disabled={test.isPending} title={gate.title} onDiscard={() => { setV(draftOf(initial)); setBad(null); test.reset() }} />
    </form>
  )
}
