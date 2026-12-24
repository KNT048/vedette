import { useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Link } from 'react-router'
import { Card } from '@/components/common/Card'
import { CodeBlock } from '@/components/common/CodeBlock'
import { InfoTip } from '@/components/common/InfoTip'
import { Notice } from '@/components/common/PageHeader'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter, useChanged } from '@/components/ui/dialog'
import { Field, Input, Select } from '@/components/ui/input'
import { ApiError } from '@/lib/api'
import { useCan } from '@/lib/session'
import { useAddSource, useDeleteSource, useEditSource } from './api'
import { CATALOG, GROUP_LABEL, GROUPS, searchCatalog } from './catalog'
import { LAN_RANGE } from './places'
import { BOX_PLACEHOLDER } from './snippets'
import { defaultPort } from './types'
import { fmtDate } from '@/lib/format'
import type { BoxTls, LogSource, Proto, SourceKind } from './types'
import { errorText } from '@/lib/errorText'

type FormField = 'name' | 'ip' | 'proto' | 'port' | 'cert'
// The box names the wrong field by its code: the message goes under that field (a phone may have the top of the dialog scrolled away).
const FIELD_OF: Record<string, FormField> = { bad_name: 'name', bad_ip: 'ip', duplicate: 'ip', bad_proto: 'proto', tls_unavailable: 'proto', bad_port: 'port', bad_client_cert: 'cert' }

/** Pick the device type: a search box + a list by group. Enter picks the first result when only one is left. */
function KindPicker({ find, setFind, onPick }: { find: string; setFind: (v: string) => void; onPick: (k: SourceKind) => void }) {
  const { t } = useTranslation('logs')
  const hits = searchCatalog(find)
  return (
    <div className="grid gap-2">
      <Field label={t('form.kindSearch')} htmlFor="ls-find">
        <Input id="ls-find" type="search" autoFocus value={find} placeholder={t('form.kindPlaceholder')} autoComplete="off"
          onChange={(e) => setFind(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); if (hits.length === 1) onPick(hits[0]!.id) } }} />
      </Field>
      <p role="status" className="text-meta text-muted">{hits.length ? t('form.matches', { count: hits.length }) : t('form.noMatch', { q: find })}</p>
      <div className="max-h-72 overflow-y-auto rounded-md border border-rule" tabIndex={-1}>
        {GROUPS.map((g) => {
          const list = hits.filter((e) => e.group === g)
          if (!list.length) return null
          return (
            <section key={g} aria-label={GROUP_LABEL[g]}>
              <h3 className="sticky top-0 border-b border-rule bg-sunken px-3 py-1 text-caption font-medium uppercase tracking-wide text-muted">{GROUP_LABEL[g]}</h3>
              <ul>
                {list.map((e) => (
                  <li key={e.id}>
                    <button type="button" onClick={() => onPick(e.id)} className="flex min-h-9 w-full items-center justify-between gap-3 px-3 py-1.5 text-left text-sm hover:bg-sunken focus-visible:bg-sunken">
                      <span>{e.name}</span>
                      <span className="shrink-0 text-caption text-muted">{e.reads === 'parsed' ? t('config.parsed') : e.logins ? t('config.logins') : t('config.stored')}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          )
        })}
      </div>
    </div>
  )
}

// sender pre-fills a new source with the address and protocol of a sender the box dropped (the unknown-sender hint, S-LOG-1).
export function SourceFormDialog({ open, onOpenChange, source, sender, onAdded }: { open: boolean; onOpenChange: (o: boolean) => void; source?: LogSource; sender?: { ip: string; proto: Proto }; onAdded?: (s: LogSource) => void }) {
  const { t } = useTranslation('logs')
  const add = useAddSource()
  const edit = useEditSource()
  const [kind, setKind] = useState<SourceKind | null>(source?.kind ?? null)
  const [find, setFind] = useState('')
  const [name, setName] = useState(source?.name ?? '')
  const [ip, setIp] = useState(source?.sender_ip ?? sender?.ip ?? '')
  const [proto, setProto] = useState<Proto>(source?.proto ?? sender?.proto ?? 'udp')
  const [port, setPort] = useState(String(source?.port ?? defaultPort(sender?.proto ?? 'udp')))
  const [cert, setCert] = useState(source?.client_cert_sha256 ?? '')
  const [error, setError] = useState<{ field?: FormField; message: string } | null>(null)
  const changed = useChanged(...(source ? [kind, name, ip, proto, port, cert] : [name, ip, cert]))
  const pending = add.isPending || edit.isPending
  const fieldErr = (f: FormField) => (error?.field === f ? error.message : undefined)
  const fixed = (f: FormField) => { if (error?.field === f) setError(null) }
  const aria = (f: FormField, hint: boolean) => ({ 'aria-invalid': fieldErr(f) ? true : undefined, 'aria-describedby': fieldErr(f) ? `ls-${f}-error` : hint ? `ls-${f}-hint` : undefined })
  const fail = (er: unknown) => {
    const field = er instanceof ApiError ? FIELD_OF[er.code] : undefined
    setError({ field, message: errorText(er) })
    // Focus after React has drawn the error, so a screen reader reads the field with its message (ConnectionsSection does the same).
    if (field) setTimeout(() => document.getElementById(`ls-${field}`)?.focus(), 0)
  }

  function pickKind(k: SourceKind) {
    setKind(k)
    setError(null)
    const protos = CATALOG[k].protos
    if (!protos.includes(proto)) { setProto(protos[0]!); setPort(String(defaultPort(protos[0]!))) }
  }
  function changeProto(p: Proto) {
    fixed('proto')
    if (Number(port) === defaultPort(proto)) setPort(String(defaultPort(p)))
    setProto(p)
  }
  function submit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    if (!kind) return
    // A fingerprint is pasted the way tools print it (AB:CD:..., spaces, upper case): normalised here, validated again by the box.
    const pin = proto === 'tls' ? cert.replace(/[\s:]/g, '').toLowerCase() : ''
    if (pin && !/^[0-9a-f]{64}$/.test(pin)) { fail(new ApiError(400, 'bad_client_cert', t('form.certBad'))); return }
    const v = { kind, name: name.trim(), sender_ip: ip.trim(), proto, port: Number(port), client_cert_sha256: pin || null }
    if (source) {
      edit.mutate({ ...v, id: source.id }, { onSuccess: () => { toast.success(t('form.edited')); onOpenChange(false) }, onError: fail })
    } else {
      add.mutate(v, { onSuccess: (s) => { toast.success(t('form.added')); onOpenChange(false); onAdded?.(s) }, onError: fail })
    }
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent dirty={changed} title={source ? t('form.editTitle') : t('form.addTitle')} description={source ? undefined : t('form.addDesc')} info={source ? undefined : t('form.addDescInfo')}>
        <form onSubmit={submit} className="grid gap-4" noValidate>
          {error && !error.field ? <Notice tone="danger" role="alert" title={error.message} /> : null}
          {kind ? (
            <div className="flex flex-wrap items-start justify-between gap-2 rounded-md border border-rule bg-sunken px-3 py-2">
              <div className="grid gap-0.5 text-sm">
                <span className="font-medium">{t('form.chosen', { name: CATALOG[kind].name })}</span>
                <span className="text-meta text-muted">{t('form.reads')}: {CATALOG[kind].readsNote}</span>
              </div>
              <Button size="sm" onClick={() => setKind(null)}>{t('form.change')}</Button>
            </div>
          ) : (
            <KindPicker find={find} setFind={setFind} onPick={pickKind} />
          )}
          {kind ? (<>
          <Field label={t('form.name')} hint={t('form.nameHint')} info={t('form.nameHintInfo')} htmlFor="ls-name" error={fieldErr('name')}>
            <Input id="ls-name" value={name} onChange={(e) => { setName(e.target.value); fixed('name') }} autoComplete="off" required {...aria('name', true)} />
          </Field>
          <Field label={t('form.ip')} hint={t('form.ipHint')} htmlFor="ls-ip" error={fieldErr('ip')}>
            <Input id="ls-ip" value={ip} onChange={(e) => { setIp(e.target.value); fixed('ip') }} inputMode="decimal" autoComplete="off" required {...aria('ip', true)} />
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            {/* What the box keeps from this IP over each protocol: it listens on UDP and TCP with or without sources. */}
            <Field label={t('form.proto')} hint={t(`form.protoHint.${proto}`)} info={proto === 'tls' ? undefined : t(`form.protoInfo.${proto}`)} htmlFor="ls-proto" error={fieldErr('proto')}>
              <Select id="ls-proto" value={proto} onChange={(e) => changeProto(e.target.value as Proto)} {...aria('proto', true)}>
                {CATALOG[kind].protos.map((p) => <option key={p} value={p}>{p.toUpperCase()}</option>)}
              </Select>
            </Field>
            <Field label={t('form.port')} hint={t('form.portHint')} htmlFor="ls-port" error={fieldErr('port')}>
              <Input id="ls-port" type="number" min={1} max={65535} value={port} onChange={(e) => { setPort(e.target.value); fixed('port') }} {...aria('port', true)} />
            </Field>
          </div>
          {proto === 'tls' ? (
            <Field label={t('form.cert')} hint={t('form.certHint')} info={t('form.certHintInfo')} htmlFor="ls-cert" error={fieldErr('cert')}>
              <Input id="ls-cert" value={cert} onChange={(e) => { setCert(e.target.value); fixed('cert') }} autoComplete="off" spellCheck={false} className="font-mono" {...aria('cert', true)} />
            </Field>
          ) : null}
          </>) : null}
          <DialogFooter>
            <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
            {kind ? <Button type="submit" variant="primary" busy={pending} busyLabel={t(source ? 'common:busy.saving' : 'common:busy.adding')}>{source ? t('common:save') : t('form.submitAdd')}</Button> : null}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function ConfigDialog({ source, boxIp, lan, onClose }: { source: LogSource | null; boxIp: string | null; lan: string | null; onClose: () => void }) {
  const { t } = useTranslation('logs')
  const admin = useCan('admin') // /devices/setup is the admin's (#875 r1)
  return (
    <Dialog open={source !== null} onOpenChange={(o) => { if (!o) onClose() }}>
      {source ? (() => {
        const e = CATALOG[source.kind]
        const ip = boxIp ?? BOX_PLACEHOLDER
        const ctx = { ip, port: source.port, proto: source.proto }
        return (
          <DialogContent wide title={t('config.title', { name: source.name })} description={t('config.target', { ip, port: source.port, proto: source.proto.toUpperCase(), sender: source.sender_ip })}>
            {boxIp ? null : <Notice tone="warn" role="alert" title={lan ? t('config.noIpLan', { lan, placeholder: BOX_PLACEHOLDER }) : t('config.noIp', { placeholder: BOX_PLACEHOLDER })}
              info={lan ? t('config.noIpLanInfo', { lan, placeholder: BOX_PLACEHOLDER }) : t('config.noIpInfo', { placeholder: BOX_PLACEHOLDER })}
              actions={lan ? undefined : admin ? <Link to={LAN_RANGE} className="text-sm font-medium text-accent underline underline-offset-4">{t('sources.noIpLink')}</Link> : <span className="text-sm text-muted">{t('sources.noIpAskAdmin')}</span>} />}
            {source.proto === 'tls' ? (
              <div className="flex items-start gap-1 rounded-md border border-rule bg-sunken px-3 py-2 text-meta">
                <p>{t(source.client_cert_sha256 ? 'config.tlsTrustPinned' : 'config.tlsTrust')}</p>
                <InfoTip topic={t('boxCert.title')}>{t(source.client_cert_sha256 ? 'config.tlsTrustPinnedInfo' : 'config.tlsTrustInfo')}</InfoTip>
              </div>
            ) : null}
            <p className="text-sm">{e.intro}</p>
            <p className="rounded-md border border-rule bg-sunken px-3 py-2 text-meta"><span className="font-medium">{t('config.reads')}: </span>{e.readsNote}</p>
            <h3 className="text-sm font-medium">{t('config.steps')}</h3>
            <ol className="ml-5 grid list-decimal gap-1 text-sm">{e.steps(ctx).map((x) => <li key={x}>{x}</li>)}</ol>
            {e.snippets(ctx).map((x) => <CodeBlock key={x.label} label={x.label} code={x.code} />)}
            {e.notes.length ? <><h3 className="text-sm font-medium">{t('config.notes')}</h3><ul className="ml-5 grid list-disc gap-1 text-meta text-muted">{e.notes.map((x) => <li key={x}>{x}</li>)}</ul></> : null}
            <p className="text-sm font-medium">{t('config.verify')}</p>
            <DialogFooter><Button variant="primary" onClick={onClose}>{t('common:close')}</Button></DialogFooter>
          </DialogContent>
        )
      })() : null}
    </Dialog>
  )
}

export function DeleteDialog({ source, onClose }: { source: LogSource | null; onClose: () => void }) {
  const { t } = useTranslation('logs')
  const del = useDeleteSource()
  return (
    <Dialog open={source !== null} onOpenChange={(o) => { if (!o) onClose() }}>
      {source ? (
        <DialogContent title={t('form.deleteTitle', { name: source.name })} description={t('form.deleteBody')} info={t('form.deleteBodyInfo')}>
          <DialogFooter error={del}>
            <Button onClick={onClose}>{t('common:cancel')}</Button>
            <Button variant="danger" busy={del.isPending} busyLabel={t('common:busy.deleting')} onClick={() => del.mutate(source.id, { onSuccess: () => { toast.success(t('form.deleted')); onClose() } })}>{t('common:delete')}</Button>
          </DialogFooter>
        </DialogContent>
      ) : null}
    </Dialog>
  )
}

/** The certificate the box presents on the syslog TLS port (S-LOG-1): what a device must trust or pin, with a download. */
export function BoxCertificate({ tls }: { tls: BoxTls }) {
  const { t } = useTranslation('logs')
  function download() {
    const url = URL.createObjectURL(new Blob([tls.pem], { type: 'application/x-pem-file' }))
    const a = document.createElement('a')
    a.href = url
    a.download = tls.kind === 'box_ca' ? 'vedette-box-ca.pem' : 'vedette-syslog-tls.pem'
    a.click()
    URL.revokeObjectURL(url)
  }
  return (
    <Card id="box-cert" level={3} title={t('boxCert.title')} className="mt-4 text-sm">
      <div className="grid gap-2">
      <div className="flex items-start gap-1">
        <p className="text-meta text-muted">{t(`boxCert.${tls.kind}`, { port: tls.port, issuer: tls.issuer })}</p>
        <InfoTip topic={t('boxCert.title')}>{t(`boxCert.${tls.kind}Info`, { port: tls.port, issuer: tls.issuer })}</InfoTip>
      </div>
      <dl className="grid gap-1 text-meta">
        <div className="flex flex-wrap gap-x-2"><dt className="text-muted">{t(`boxCert.fingerprint_${tls.kind}`)}</dt><dd><code className="break-all font-mono">{tls.fingerprint_sha256}</code></dd></div>
        <div className="flex flex-wrap gap-x-2"><dt className="text-muted">{t('boxCert.subject')}</dt><dd>{tls.subject}</dd></div>
        <div className="flex flex-wrap gap-x-2"><dt className="text-muted">{t('boxCert.expires')}</dt><dd>{fmtDate(tls.not_after)}</dd></div>
      </dl>
      <div><Button size="sm" onClick={download}>{t('boxCert.download')}</Button></div>
      </div>
    </Card>
  )
}
