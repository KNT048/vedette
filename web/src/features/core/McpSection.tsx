import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Plus } from 'lucide-react'
import { Notice, PageHeader, Section, KeyValue } from '@/components/common/PageHeader'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { CodeBlock } from '@/components/common/CodeBlock'
import { Tag } from '@/components/common/Tag'
import { SettingsGroup, SettingsGroups } from '@/components/common/SettingsLayout'
import { Loading, QueryState } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { fmtAgo, fmtDateTime } from '@/lib/format'
import { useMcp, useMcpMutations, useToggleModule } from './api'
import { useInstallKind, useModuleEnabled } from '@/lib/modules'
import { useScope } from '@/lib/v1'
import { useGate } from './parts'
import type { McpState, McpToken } from './types'
import { errorText } from '@/lib/errorText'

/** The switch is the mcp-server module's own (PATCH /modules/mcp-server): the section reads /core/mcp only while it is on. */
function McpSwitch({ on }: { on: boolean }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const toggle = useToggleModule()
  const container = useInstallKind() === 'container'
  async function flip(v: boolean) {
    try { await toggle.mutateAsync({ id: 'mcp-server', enabled: v }) } catch (e) { toast.error(errorText(e)) } // the switch says it once the box shows it
  }
  return (
    <SettingsGroup id="mcp-server" title={t('mcp.serverTitle')} description={on ? t(container ? 'mcp.onHintContainer' : 'mcp.onHint') : t('mcp.offHint')} info={on && container ? t('mcp.onHintContainerInfo') : undefined}
      aside={on ? <Tag>{t('mcp.readOnly')}</Tag> : null}>
      <div><Switch id="mcp-switch" checked={on} disabled={gate.disabled} pending={toggle.isPending} failed={toggle.isError} title={gate.title} aria-label={on ? t('mcp.switchOff') : t('mcp.switch')} saved={(v) => (v ? t('mcp.enabledToast') : t('mcp.disabledToast'))} onCheckedChange={(v) => void flip(v)} /></div>
    </SettingsGroup>
  )
}

/** `locked` (#819: on here, not offered in v1): everything is shown and tokens can be revoked; no new token. */
function Body({ s, locked = false }: { s: McpState; locked?: boolean }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const m = useMcpMutations()
  const container = useInstallKind() === 'container' // The port is on the localhost of the machine that runs the container (S-CORE-9)
  const [name, setName] = useState('')
  const [scopes, setScopes] = useState<string[]>(['assets', 'findings', 'feeds'])
  const [formErr, setFormErr] = useState<string | null>(null)
  const [created, setCreated] = useState<{ token: string; name: string } | null>(null)
  const [adding, setAdding] = useState(false)
  const [askRevoke, setAskRevoke] = useState<McpToken | null>(null)

  async function create(e: React.FormEvent) {
    e.preventDefault()
    setFormErr(null)
    if (!name.trim()) { setFormErr(t('mcp.token.nameError')); return }
    if (!scopes.length) { setFormErr(t('mcp.token.scopeError')); return }
    try { const r = await m.create.mutateAsync({ name: name.trim(), scopes }); setName(''); setAdding(false); setCreated({ token: r.token, name: r.item.name }) } catch (err) { setFormErr(errorText(err)) }
  }
  function revoke(tk: McpToken) {
    m.revoke.mutate(tk.id, { onSuccess: () => { setAskRevoke(null); toast.success(t('mcp.token.revoked', { name: tk.name })) } })
  }

  const revokeButton = (x: McpToken) => <Button size="sm" aria-label={t('mcp.token.revokeOf', { name: x.name })} disabled={gate.disabled || m.revoke.isPending} busy={m.revoke.isPending && m.revoke.variables === x.id} busyLabel={t('mcp.token.revoking')} title={gate.title} onClick={() => setAskRevoke(x)}>{t('mcp.token.revoke')}</Button>
  const scopesOf = (x: McpToken) => x.scopes.map((s) => t(`mcp.scope.${s}`)).join(', ')
  const usedOf = (x: McpToken) => (x.last_used ? fmtAgo(x.last_used) : t('mcp.token.never'))
  const tokenCols: ColumnDef<McpToken>[] = [
    { id: 'name', header: t('mcp.token.col.name'), accessorFn: (x) => x.name, cell: ({ row }) => <span className="font-medium">{row.original.name}</span> },
    { id: 'scopes', header: t('mcp.token.col.scopes'), accessorFn: (x) => x.scopes.join(','), cell: ({ row }) => scopesOf(row.original) },
    { id: 'last4', header: t('mcp.token.col.last4'), accessorFn: (x) => x.last4, cell: ({ row }) => <span className="font-mono text-meta">…{row.original.last4}</span> },
    { id: 'created', header: t('mcp.token.col.created'), accessorFn: (x) => x.created_at, cell: ({ row }) => fmtDateTime(row.original.created_at) },
    { id: 'used', header: t('mcp.token.col.used'), accessorFn: (x) => x.last_used ?? '', cell: ({ row }) => usedOf(row.original) },
    { id: 'rev', header: t('mcp.token.col.revoke'), enableSorting: false, accessorFn: () => '', cell: ({ row }) => revokeButton(row.original) },
  ]
  const toolCols: ColumnDef<{ name: string; scope: string }>[] = [
    { id: 'name', header: t('mcp.tools.col.name'), accessorFn: (x) => x.name, cell: ({ row }) => <span className="font-mono text-meta">{row.original.name}</span> },
    { id: 'what', header: t('mcp.tools.col.what'), accessorFn: (x) => x.name, cell: ({ row }) => t(`mcp.tools.${row.original.name}`) },
    { id: 'scope', header: t('mcp.tools.col.scope'), accessorFn: (x) => x.scope, cell: ({ row }) => t(`mcp.scope.${row.original.scope}`) },
  ]

  return (
    <>
      {!s.listening && s.enabled ? <Notice tone="danger" role="alert" className="mb-6" title={s.listen_error ?? t('mcp.notListening')} info={t('mcp.notListeningInfo')}>{t('mcp.notListeningHint')}</Notice> : null}
      <SettingsGroups className="mb-8">
        <McpSwitch on />
        {s.enabled ? (
          <SettingsGroup id="mcp-connect" title={t('mcp.connect')} description={t('mcp.connectDesc')} info={<><p>{t(container ? 'mcp.remoteContainer' : 'mcp.remote')}</p><p>{t('mcp.verify')}</p></>}>
            <KeyValue items={[
              { label: t('mcp.bind'), value: <span><span className="font-mono text-meta">{s.bind}:{s.port}</span> {t('mcp.bindNote')}</span> },
              { label: t('mcp.endpoint'), value: <span className="font-mono text-meta break-all">{s.endpoint}</span> },
            ]} />
            <CodeBlock label={t('mcp.clientConfig')} code={JSON.stringify({ mcpServers: { vedette: { type: 'http', url: s.endpoint, headers: { Authorization: 'Bearer <token>' } } } }, null, 2)} />
          </SettingsGroup>
        ) : null}
      </SettingsGroups>
      {s.enabled ? (
        <>
          <Section title={t('mcp.token.title')} description={t('mcp.token.desc')}
            actions={locked ? undefined : <Button variant="primary" disabled={gate.disabled} title={gate.title} onClick={() => { setFormErr(null); setAdding(true) }}><Plus />{t('mcp.token.create')}</Button>}>
            <Dialog open={adding} onOpenChange={setAdding}>
              {adding ? (
                <DialogContent dirty={false} title={t('mcp.token.create')}>
                  <form onSubmit={(e) => void create(e)} className="grid gap-4" noValidate>
                    <Field label={t('mcp.token.name')} hint={t('mcp.token.nameHint')} htmlFor="mcp-name" error={formErr ?? undefined}><Input id="mcp-name" value={name} disabled={gate.disabled} aria-invalid={!!formErr} onChange={(e) => setName(e.target.value)} /></Field>
                    <fieldset className="grid gap-2">
                      <legend className="text-sm font-medium">{t('mcp.token.scopes')}</legend>
                      {s.scopes.map((sc) => (
                        <div key={sc} className="flex items-center gap-2">
                          <Checkbox id={`sc-${sc}`} checked={scopes.includes(sc)} disabled={gate.disabled} onCheckedChange={(v) => setScopes(v === true ? [...scopes, sc] : scopes.filter((x) => x !== sc))} />
                          <label htmlFor={`sc-${sc}`} className="text-sm">{t(`mcp.scope.${sc}`)}</label>
                        </div>
                      ))}
                    </fieldset>
                    <DialogFooter>
                      <Button type="button" onClick={() => setAdding(false)}>{t('common:cancel')}</Button>
                      <Button type="submit" variant="primary" disabled={gate.disabled} busy={m.create.isPending} busyLabel={t('common:busy.creating')} title={gate.title}>{t('mcp.token.create')}</Button>
                    </DialogFooter>
                  </form>
                </DialogContent>
              ) : null}
            </Dialog>
            <DataTable urlKey="mcp-tokens" data={s.tokens} search={s.tokens.length > 12} columns={tokenCols} caption={t('mcp.token.title')} empty={t('mcp.token.empty')}
              mobileRow={(x) => (
                <div className="flex items-start justify-between gap-3">
                  <div className="grid min-w-0 gap-0.5">
                    <span className="flex flex-wrap items-baseline gap-x-2"><span className="font-medium">{x.name}</span><span className="font-mono text-meta text-muted">…{x.last4}</span></span>
                    <span className="text-meta text-muted">{scopesOf(x)}</span>
                    <span className="text-meta text-muted">{t('mcp.token.col.created')}: {fmtDateTime(x.created_at)}</span>
                    <span className="text-meta text-muted">{t('mcp.token.col.used')}: {usedOf(x)}</span>
                  </div>
                  {revokeButton(x)}
                </div>
              )} />
          </Section>

          <Section title={t('mcp.tools.title')} description={t('mcp.tools.desc')} info={t('mcp.tools.info')}>
            <DataTable urlKey="mcp-tools" data={s.tools} search={s.tools.length > 12} columns={toolCols} caption={t('mcp.tools.title')} />
          </Section>
        </>
      ) : null}

      <Dialog open={!!askRevoke} onOpenChange={(o) => !o && setAskRevoke(null)}>
        <DialogContent title={t('mcp.token.revokeAsk.title', { name: askRevoke?.name ?? '' })} description={t('mcp.token.revokeAsk.body')} info={t('mcp.token.revokeAsk.info')}>
          <DialogFooter error={m.revoke}>
            <Button onClick={() => setAskRevoke(null)}>{t('common:cancel')}</Button>
            <Button variant="danger" busy={m.revoke.isPending} busyLabel={t('mcp.token.revoking')} onClick={() => askRevoke && revoke(askRevoke)}>{t('mcp.token.revoke')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!created} onOpenChange={(o) => !o && setCreated(null)}>
        <DialogContent title={t('mcp.token.createdTitle', { name: created?.name ?? '' })} description={t('mcp.token.createdBody')} info={t('mcp.token.createdInfo')}>
          {created ? <CodeBlock label={t('mcp.token.label')} code={created.token} /> : null}
          <DialogFooter><Button variant="primary" onClick={() => setCreated(null)}>{t('mcp.token.done')}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

export default function McpSection() {
  const { t } = useTranslation('core')
  const on = useModuleEnabled('mcp-server')
  // Left out of v1. A box that has it on keeps its tokens visible, Revoke and the off switch; no new token. The line
  // under the title says so (PageHeader, PageModule from the section).
  const leaving = useScope('mcp-server') === 'leaving'
  const q = useMcp(on === true)
  const status = on === false ? t('mcp.titleOff') : q.data ? t('mcp.titleOn', { count: q.data.tokens.length }) : null
  return (
    <>
      <PageHeader title={t('settings.mcp')} meta={status ? `${status}. ${t('mcp.meta')}` : t('mcp.meta')} info={t('mcp.metaInfo')} stories={['S-MCP-1']} />
      {on === undefined ? <Loading /> : on ? <QueryState query={q}>{(s) => <Body s={s} locked={leaving} />}</QueryState> : <SettingsGroups><McpSwitch on={false} /></SettingsGroups>}
    </>
  )
}
