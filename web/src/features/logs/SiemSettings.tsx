import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Send } from 'lucide-react'
import { Notice, PageHeader } from '@/components/common/PageHeader'
import { BusyNote } from '@/components/common/BusyNote'
import { CodeBlock } from '@/components/common/CodeBlock'
import { SaveBar, SettingsGroup, SettingsGroups } from '@/components/common/SettingsLayout'
import { QueryState, RequireModule } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, Input, Label, Select } from '@/components/ui/input'
import { SecretInput } from '@/components/ui/secret-input'
import { Segmented } from '@/components/ui/segmented'
import { Switch } from '@/components/ui/switch'
import { ApiError } from '@/lib/api'
import { fmtDateTime } from '@/lib/format'
import { useModules } from '@/lib/modules'
import { useCan } from '@/lib/session'
import { useSaveSiem, useSiem, useTestSiem } from './api'
import { siemSample } from './snippets'
import { SIEM_EVENTS } from './types'
import type { Proto, SiemConfig, SiemEvent, SiemFormat } from './types'
import { errorText } from '@/lib/errorText'

// #847: the saved signing key was not restored; the key is entered again right here, in its field.
const focusSecretField = () => document.getElementById('siem-secret')?.focus()
const focusSecret = (e: unknown) => { if (e instanceof ApiError && e.code === 'secret_lost') focusSecretField() }

function randomKey() {
  const b = new Uint8Array(24)
  crypto.getRandomValues(b)
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
}

function SiemForm({ cfg }: { cfg: SiemConfig }) {
  const { t } = useTranslation('logs')
  const isAdmin = useCan('admin')
  const save = useSaveSiem()
  const test = useTestSiem()
  const [enabled, setEnabled] = useState(cfg.enabled)
  const [format, setFormat] = useState<SiemFormat>(cfg.format)
  const [host, setHost] = useState(cfg.host)
  const [port, setPort] = useState(String(cfg.port))
  const [proto, setProto] = useState<Proto>(cfg.proto)
  const [url, setUrl] = useState(cfg.url)
  const [secret, setSecret] = useState('')
  const [events, setEvents] = useState<SiemEvent[]>(cfg.events)
  const [error, setError] = useState<string | null>(null)
  // Which button started the save: Save and send test stays busy through the save and the test that follows it
  const [withTest, setWithTest] = useState(false)
  const testing = test.isPending || (save.isPending && withTest)
  // A container-only install has no honeypot (available false), so it has no touches to forward.
  const noHoneypot = useModules().data?.modules.find((m) => m.id === 'honeypot')?.available === false
  const shown = (ev: SiemEvent) => !(noHoneypot && ev === 'honeypot')

  // #847: only the JSON webhook signs with the key, so only then does a key that was not restored stop forwarding.
  const lost = cfg.secret_lost && format === 'json'
  // What is saved decides whether forwarding is stopped now: a saved, switched-on webhook. A JSON switch not saved yet, or a webhook
  // saved off, only needs the key entered again before it can send (own wording, review r1 L3).
  const stopped = cfg.secret_lost && cfg.format === 'json' && cfg.enabled
  // The page opens on the field to fill (the fieldset is enabled once the role is known)
  useEffect(() => { if (stopped && isAdmin) focusSecretField() }, [stopped, isAdmin])
  const body = () => ({ enabled, format, host: host.trim(), port: Number(port), proto, url: url.trim(), events: events.filter(shown), secret: secret || undefined })
  function onSave(e: { preventDefault(): void }, thenTest = false) {
    e.preventDefault()
    setError(null)
    setWithTest(thenTest)
    save.mutate(body(), {
      onSuccess: () => {
        setSecret('')
        toast.success(t('siem.saved'))
        if (thenTest) test.mutate(undefined, { onSuccess: (r) => (r.ok ? toast.success(t('siem.testOk')) : toast.error(r.detail)), onError: (er) => { setError(errorText(er)); focusSecret(er) } })
      },
      onError: (er) => { setError(errorText(er)); focusSecret(er) },
    })
  }
  const toggleEvent = (ev: SiemEvent, on: boolean) => setEvents((l) => (on ? [...l, ev] : l.filter((x) => x !== ev)))
  const last = cfg.last_test

  const dirty = enabled !== cfg.enabled || format !== cfg.format || host !== cfg.host || port !== String(cfg.port) || proto !== cfg.proto || url !== cfg.url
    || secret !== '' || [...events].sort().join() !== [...cfg.events].sort().join()
  const adminOnly = isAdmin ? undefined : t('siem.adminOnly')

  // The settings template (as AI and Threat data): one group per question, title and line on the left, controls on the right; Save and
  // Save and send test in the one save bar under the groups, which sticks to the bottom of the view while something changed.
  return (
    <form onSubmit={onSave} className="grid gap-3" noValidate aria-label={t('common:shell.siem')}>
      {error ? <Notice tone="danger" role="alert" title={error} className="mb-0" /> : null}
      {stopped && !error ? <Notice tone="danger" role="status" title={t('siem.lostTitle')} className="mb-0">{t('siem.lostBody')}</Notice>
        : lost && !error ? <Notice tone="warn" role="status" title={t('siem.lostKeyTitle')} className="mb-0">{t('siem.lostKeyBody')}</Notice> : null}
      <SettingsGroups label={t('common:shell.siem')}>
        <SettingsGroup id="siem-forwarding" title={t('siem.groupOn')} description={t('siem.groupOnLine')}>
          <div className="flex items-center gap-3">
            <Switch id="siem-enabled" checked={enabled} onCheckedChange={setEnabled} disabled={!isAdmin} />
            <Label htmlFor="siem-enabled">{t('siem.enabled')}</Label>
          </div>
          <Segmented label={t('siem.format')} value={format} onChange={setFormat} options={(['syslog', 'cef', 'json'] as const).map((f) => ({ value: f, label: t(`siem.formats.${f}`) }))} />
        </SettingsGroup>
        <SettingsGroup id="siem-destination" title={t('siem.groupDest')} description={format === 'json' ? t('siem.groupDestLineJson') : t('siem.groupDestLine')}>
          <fieldset disabled={!isAdmin} className="m-0 grid min-w-0 gap-4 border-0 p-0">
            {format === 'json' ? (
              <>
                <Field label={t('siem.url')} hint={t('siem.urlHint')} htmlFor="siem-url"><Input id="siem-url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://siem.acme.example/hooks/vedette" autoComplete="off" aria-describedby="siem-url-hint" /></Field>
                <Field label={t('siem.secret')} hint={lost ? t('siem.secretLost') : cfg.secret_last4 ? t('siem.secretSaved', { last4: cfg.secret_last4 }) : t('siem.secretHint')} info={t('siem.secretHintInfo')} htmlFor="siem-secret">
                  <div className="flex gap-2">
                    <SecretInput id="siem-secret" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="new-password" aria-invalid={lost && !secret ? true : undefined} aria-describedby="siem-secret-hint" />
                    <Button onClick={() => setSecret(randomKey())}>{t('siem.generate')}</Button>
                  </div>
                </Field>
              </>
            ) : (
              <div className="grid gap-4 sm:grid-cols-[1fr_120px_120px]">
                <Field label={t('siem.host')} hint={t('siem.hostHint')} htmlFor="siem-host"><Input id="siem-host" value={host} onChange={(e) => setHost(e.target.value)} autoComplete="off" aria-describedby="siem-host-hint" /></Field>
                <Field label={t('siem.port')} htmlFor="siem-port"><Input id="siem-port" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} /></Field>
                <Field label={t('siem.proto')} htmlFor="siem-proto"><Select id="siem-proto" value={proto} onChange={(e) => setProto(e.target.value as Proto)}>{(['udp', 'tcp', 'tls'] as const).map((p) => <option key={p} value={p}>{p.toUpperCase()}</option>)}</Select></Field>
              </div>
            )}
          </fieldset>
        </SettingsGroup>
        <SettingsGroup id="siem-events" title={t('siem.events')} description={t('siem.groupEventsLine')}>
          <fieldset disabled={!isAdmin} aria-labelledby="siem-events-title" className="m-0 grid min-w-0 gap-2 border-0 p-0">
            {SIEM_EVENTS.map((ev) => (
              <div key={ev} className="flex flex-wrap items-center gap-x-2">
                <Checkbox id={`siem-ev-${ev}`} checked={shown(ev) && events.includes(ev)} disabled={!shown(ev)} aria-describedby={shown(ev) ? undefined : 'siem-ev-honeypot-why'} onCheckedChange={(c) => toggleEvent(ev, c === true)} />
                <Label htmlFor={`siem-ev-${ev}`} className={shown(ev) ? 'font-normal' : 'font-normal text-muted'}>{t(`siem.event.${ev}`)}</Label>
                {shown(ev) ? null : <span id="siem-ev-honeypot-why" className="text-meta text-muted">{t('siem.noHoneypot')}</span>}
              </div>
            ))}
          </fieldset>
        </SettingsGroup>
        <SettingsGroup id="siem-sample" title={t('siem.groupSample')} description={t('siem.groupSampleLine')}>
          <CodeBlock label={t('siem.sample')} code={siemSample(format)} />
        </SettingsGroup>
      </SettingsGroups>
      <SaveBar dirty={dirty} status={dirty ? t('siem.unsaved') : null} actions={<>
        <Button disabled={!isAdmin || (save.isPending && !withTest)} busy={testing} busyLabel={t('siem.testing')} title={adminOnly}
          aria-describedby="siem-test-wait" onClick={(e) => onSave(e, true)}><Send />{t('siem.saveTest')}</Button>
        <Button type="submit" variant="primary" disabled={!isAdmin || testing} busy={save.isPending && !withTest} busyLabel={t('common:busy.saving')} title={adminOnly}>{t('siem.save')}</Button>
      </>} />
      {/* The test connects to the SIEM and waits for it, up to 30 s (siemTimeout × 3 on the box) */}
      <BusyNote id="siem-test-wait" busy={testing}>{t('siem.testWaiting')}</BusyNote>
      {last ? <p role="status" className={last.ok ? 'px-4 text-sm text-ok' : 'px-4 text-sm text-danger'}>{t(last.ok ? 'siem.lastOk' : 'siem.lastFail', { time: fmtDateTime(last.at), detail: last.detail })}</p> : null}
    </form>
  )
}

export default function SiemSettings() {
  const { t } = useTranslation('logs')
  const q = useSiem()
  return (
    <RequireModule module="logs">
      <PageHeader title={t('common:shell.siem')} meta={t('siem.description')} info={t('siem.descriptionInfo')} stories={['S-LOG-3']} />
      <QueryState query={q}>{(cfg) => <SiemForm cfg={cfg} />}</QueryState>
    </RequireModule>
  )
}
