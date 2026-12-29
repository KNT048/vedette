import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Plus, Trash2 } from 'lucide-react'
import { KeyValue, PageHeader } from '@/components/common/PageHeader'
import { SettingsGroup, SettingsGroups, Unsaved } from '@/components/common/SettingsLayout'
import { RowMenu } from '@/components/common/ResourceList'
import { StateDot } from '@/components/common/StateDot'
import { Tag } from '@/components/common/Tag'
import { ScopeLine } from '@/components/common/V1Scope'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { CodeBlock } from '@/components/common/CodeBlock'
import { InfoTip } from '@/components/common/InfoTip'
import { ListRow } from '@/components/common/ListParts'
import { QueryState, Loading, ErrorState } from '@/components/common/States'
import { BusyNote } from '@/components/common/BusyNote'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input, Select, focusFirstInvalid, useBlurCheck } from '@/components/ui/input'
import { SecretInput } from '@/components/ui/secret-input'
import { fmtAgo } from '@/lib/format'
import { useModuleEnabled } from '@/lib/modules'
import { useScope } from '@/lib/v1'
import { ApiError } from '@/lib/api'
import { useMe, type Role } from '@/lib/session'
import { useOidc, useOidcMutations, useToggleModule, useUserMutations, useUsers } from './api'
import { OidcCaField } from './OidcCaField'
import { EMAIL_RE } from './util'
import type { AdminUser, OidcConfig, OidcSave } from './types'
import { errorText } from '@/lib/errorText'

const ROLES: Role[] = ['viewer', 'operator', 'admin']

function AddDialog({ open, onOpenChange, onCreated }: { open: boolean; onOpenChange: (o: boolean) => void; onCreated: (u: AdminUser, temp: string) => void }) {
  const { t } = useTranslation('core')
  const m = useUserMutations()
  const [v, setV] = useState({ name: '', email: '', role: 'viewer' as Role })
  const [err, setErr] = useState<{ email?: string; name?: string; form?: string }>({})
  const emailBlur = useBlurCheck(v.email, (x) => (EMAIL_RE.test(x.trim()) ? null : t('users.add.emailError')))
  const emailErr = err.email ?? emailBlur.error ?? undefined
  // Closing drops the draft: the next Add user starts empty
  const toggle = (o: boolean) => { if (!o) { setV({ name: '', email: '', role: 'viewer' }); setErr({}) } onOpenChange(o) }
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault()
    const form = e.currentTarget
    const next: typeof err = {}
    if (!v.name.trim()) next.name = t('users.add.nameError')
    if (!EMAIL_RE.test(v.email.trim())) next.email = t('users.add.emailError')
    setErr(next)
    if (next.name || next.email) { focusFirstInvalid(form); return }
    try {
      const r = await m.create.mutateAsync({ ...v, name: v.name.trim(), email: v.email.trim() })
      setV({ name: '', email: '', role: 'viewer' })
      onOpenChange(false)
      onCreated(r.user, r.temp_password)
    } catch (e2) { // the message goes under the field it is about, so it does not wait for the user to look at the footer
      const code = e2 instanceof ApiError ? e2.code : ''
      const at = code === 'duplicate' || code === 'invalid_email' ? 'email' : code === 'invalid_name' ? 'name' : 'form'
      setErr({ [at]: errorText(e2) })
      if (at !== 'form') setTimeout(() => document.getElementById(at === 'email' ? 'u-email' : 'u-name')?.focus(), 0)
    }
  }
  return (
    <Dialog open={open} onOpenChange={toggle}>
      <DialogContent dirty={!!(v.name || v.email) || v.role !== 'viewer'} title={t('users.add.title')} description={t('users.add.body')} info={t('users.add.bodyInfo')}>
        <form onSubmit={(e) => void submit(e)} className="grid gap-4" noValidate>
          <Field label={t('users.add.name')} htmlFor="u-name" error={err.name}><Input id="u-name" value={v.name} maxLength={80} aria-invalid={!!err.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
          <Field label={t('users.add.email')} htmlFor="u-email" error={emailErr}><Input id="u-email" type="email" value={v.email} aria-invalid={!!emailErr} onBlur={emailBlur.onBlur} onChange={(e) => setV({ ...v, email: e.target.value })} /></Field>
          <Field label={t('users.add.role')} htmlFor="u-role" hint={t(`users.roleHint.${v.role}`)}>
            <Select id="u-role" value={v.role} onChange={(e) => setV({ ...v, role: e.target.value as Role })}>{ROLES.map((r) => <option key={r} value={r}>{t(`common:role.${r}`)}</option>)}</Select>
          </Field>
          {err.form ? <p role="alert" className="text-meta text-danger">{err.form}</p> : null}
          <DialogFooter><DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose><Button type="submit" variant="primary" busy={m.create.isPending} busyLabel={t('common:busy.creating')}>{t('users.add.submit')}</Button></DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function OidcPanel({ leaving }: { leaving: boolean }) {
  const { t } = useTranslation('core')
  const on = useModuleEnabled('auth-oidc')
  const toggle = useToggleModule()
  const q = useOidc(on === true)
  const [askOff, setAskOff] = useState(false)
  if (on === undefined) return <Loading />
  // Turning on is a button on the page: a failure toasts. Turning off is confirmed in a dialog, which shows a failure and stays open.
  function turnOn() {
    toggle.mutate({ id: 'auth-oidc', enabled: true }, { onSuccess: () => toast.success(t('oidc.enabledToast')), onError: (e) => toast.error(errorText(e)) })
  }
  function turnOff() {
    toggle.mutate({ id: 'auth-oidc', enabled: false }, { onSuccess: () => { setAskOff(false); toast.success(t('oidc.disabledToast')) } })
  }
  if (!on) {
    return (
      <div className="grid justify-items-start gap-3">
        <div className="flex items-center gap-1">
          <StateDot tone="off">{t('oidc.off')}</StateDot>
          <InfoTip topic={t('oidc.title')}>{t('oidc.offInfo')}</InfoTip>
        </div>
        <Button onClick={turnOn} busy={toggle.isPending} busyLabel={t('common:busy.turningOn')}>{t('oidc.enable')}</Button>
      </div>
    )
  }
  if (q.isPending) return <Loading />
  if (q.error) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const n = q.data.sso_users
  return (
    <>
      {leaving ? <OidcLocked cfg={q.data} onDisable={() => setAskOff(true)} busy={toggle.isPending} /> : <OidcForm cfg={q.data} onDisable={() => setAskOff(true)} />}
      {/* Turning SSO off locks out the people who only sign in through it, so say how many first. */}
      <Dialog open={askOff} onOpenChange={setAskOff}>
        <DialogContent title={t('oidc.offAsk.title')} info={t('oidc.offAsk.keptInfo')}
          description={leaving ? (n > 0 ? t('oidc.offAsk.bodyUsersHidden', { count: n }) : t('oidc.offAsk.bodyHidden')) : n > 0 ? t('oidc.offAsk.bodyUsers', { count: n }) : t('oidc.offAsk.body')}>
          <DialogFooter error={toggle}><Button onClick={() => setAskOff(false)}>{t('common:cancel')}</Button><Button variant="danger" busy={toggle.isPending} busyLabel={t('common:busy.turningOff')} onClick={turnOff}>{t('oidc.disable')}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}

/** SSO is left out of v1. A box that has it on keeps signing people in through it; the settings are shown, not
 *  edited, and the one action left is turning it off (with the same lock-out warning). */
function OidcLocked({ cfg, onDisable, busy }: { cfg: OidcConfig; onDisable: () => void; busy: boolean }) {
  const { t } = useTranslation('core')
  return (
    <div className="grid gap-3">
      <ScopeLine scope="leaving" />
      <KeyValue items={[{ label: t('oidc.issuer'), value: <span className="break-all font-mono text-meta">{cfg.issuer || '–'}</span> }, { label: t('oidc.clientId'), value: <span className="break-all font-mono text-meta">{cfg.client_id || '–'}</span> }]} />
      <div><Button variant="danger" onClick={onDisable} busy={busy} busyLabel={t('common:busy.turningOff')}>{t('oidc.disable')}</Button></div>
    </div>
  )
}

const NO_ACCESS = 'none'
type OidcField = 'issuer' | 'client' | 'secret' | 'scopes' | 'claim' | 'ca' | 'form'
const OIDC_FIELD: Record<string, OidcField | undefined> = { invalid_issuer: 'issuer', invalid_client: 'client', invalid_secret: 'secret', invalid_scopes: 'scopes', invalid_claim: 'claim', invalid_ca: 'ca' }

function OidcForm({ cfg, onDisable }: { cfg: OidcConfig; onDisable: () => void }) {
  const { t } = useTranslation('core')
  const m = useOidcMutations()
  const [v, setV] = useState<OidcSave>({ issuer: cfg.issuer, client_id: cfg.client_id, client_secret: '', scopes: cfg.scopes, groups_claim: cfg.groups_claim, default_role: cfg.default_role, role_map: cfg.role_map })
  // Each refusal of the server goes under the field it is about; the rest under the form.
  const [error, setError] = useState<Partial<Record<OidcField, string>>>({})
  const [endpoints, setEndpoints] = useState<Record<string, string> | null>(null)
  const errOf = (f: OidcField) => error[f]
  async function save(e: React.FormEvent) {
    e.preventDefault()
    // Missing required fields are all shown at once; the server then judges the values.
    const missing: Partial<Record<OidcField, string>> = {}
    if (!v.issuer.trim()) missing.issuer = t('oidc.err.issuer')
    if (!v.client_id.trim()) missing.client = t('oidc.err.client')
    if (!v.client_secret && !cfg.secret_last4) missing.secret = t('oidc.err.secret')
    setError(missing)
    if (Object.keys(missing).length) return
    try {
      const r = await m.save.mutateAsync(v)
      setV({ issuer: r.issuer, client_id: r.client_id, client_secret: '', scopes: r.scopes, groups_claim: r.groups_claim, default_role: r.default_role, role_map: r.role_map })
      toast.success(t('common:saved'))
    } catch (err) {
      setError({ [(err instanceof ApiError && OIDC_FIELD[err.code]) || 'form']: errorText(err) })
    }
  }
  // The test reads the saved configuration, so an edited issuer must be saved first.
  const dirty = v.issuer !== cfg.issuer
  // anything typed or chosen that Save would change
  const savable = (c: OidcSave | OidcConfig) => JSON.stringify([c.issuer, c.client_id, c.scopes, c.groups_claim, c.default_role, c.role_map])
  const unsaved = savable(v) !== savable(cfg) || !!v.client_secret || v.ca_pem !== undefined
  async function test() {
    setEndpoints(null)
    try { const r = await m.test.mutateAsync(); setEndpoints(r.endpoints); toast.success(t('oidc.testOk')) } catch (err) { toast.error(errorText(err)) }
  }
  const setMap = (i: number, patch: Partial<{ group: string; role: Role }>) => setV({ ...v, role_map: v.role_map.map((r, k) => (k === i ? { ...r, ...patch } : r)) })
  return (
    <form onSubmit={(e) => void save(e)} className="grid max-w-xl gap-4" noValidate>
      <div className="grid gap-1">
        <CodeBlock label={t('oidc.redirect')} code={cfg.redirect_uri} />
        <div className="flex items-center gap-1">
          <p className="text-meta text-muted">{t('oidc.redirectHint')}</p>
          <InfoTip topic={t('oidc.redirect')}>{t('oidc.redirectInfo')}</InfoTip>
        </div>
      </div>
      <Field label={t('oidc.issuer')} hint={t('oidc.issuerHint')} htmlFor="oidc-issuer" error={errOf('issuer')}><Input id="oidc-issuer" value={v.issuer} aria-invalid={!!errOf('issuer')} onChange={(e) => setV({ ...v, issuer: e.target.value })} placeholder="https://sso.acme.example/realms/main" /></Field>
      <Field label={t('oidc.clientId')} htmlFor="oidc-client" error={errOf('client')}><Input id="oidc-client" value={v.client_id} aria-invalid={!!errOf('client')} onChange={(e) => setV({ ...v, client_id: e.target.value })} /></Field>
      <Field label={t('oidc.secret')} hint={cfg.secret_last4 ? t('oidc.secretSaved', { last4: cfg.secret_last4 }) : t('oidc.secretHint')} htmlFor="oidc-secret" error={errOf('secret')}><SecretInput id="oidc-secret" autoComplete="new-password" value={v.client_secret} aria-invalid={!!errOf('secret')} onChange={(e) => setV({ ...v, client_secret: e.target.value })} /></Field>
      <Field label={t('oidc.scopes')} hint={t('oidc.scopesHint')} info={t('oidc.scopesInfo')} htmlFor="oidc-scopes" error={errOf('scopes')}><Input id="oidc-scopes" value={v.scopes} spellCheck={false} aria-invalid={!!errOf('scopes')} onChange={(e) => setV({ ...v, scopes: e.target.value })} /></Field>
      <Field label={t('oidc.claim')} hint={t('oidc.claimHint')} htmlFor="oidc-claim" error={errOf('claim')}><Input id="oidc-claim" className="max-w-56" value={v.groups_claim} spellCheck={false} aria-invalid={!!errOf('claim')} onChange={(e) => setV({ ...v, groups_claim: e.target.value })} /></Field>
      <OidcCaField cfg={cfg} value={v.ca_pem} error={errOf('ca')} onChange={(ca_pem) => setV({ ...v, ca_pem })} />
      <fieldset className="grid gap-2">
        <legend className="flex items-center gap-1 text-sm font-medium">{t('oidc.map')}<InfoTip topic={t('oidc.map')}>{t('oidc.mapInfo')}</InfoTip></legend>
        <p className="text-meta text-muted">{t('oidc.mapHint')}</p>
        {v.role_map.map((r, i) => (
          <div key={i} className="flex flex-wrap items-center gap-2">
            <Input className="max-w-56" aria-label={t('oidc.group', { n: i + 1 })} value={r.group} onChange={(e) => setMap(i, { group: e.target.value })} placeholder="vedette-admins" />
            <Select className="w-40" aria-label={t('oidc.mapRole', { n: i + 1 })} value={r.role} onChange={(e) => setMap(i, { role: e.target.value as Role })}>{ROLES.map((x) => <option key={x} value={x}>{t(`common:role.${x}`)}</option>)}</Select>
            <Button variant="ghost" size="icon" aria-label={t('oidc.mapRemove', { n: i + 1 })} onClick={() => setV({ ...v, role_map: v.role_map.filter((_, k) => k !== i) })}><Trash2 /></Button>
          </div>
        ))}
        {v.role_map.length < 10 ? <div><Button size="sm" onClick={() => setV({ ...v, role_map: [...v.role_map, { group: '', role: 'viewer' }] })}><Plus />{t('oidc.mapAdd')}</Button></div> : null}
      </fieldset>
      <Field label={t('oidc.defaultRole')} hint={t('oidc.defaultRoleHint')} info={t('oidc.defaultRoleInfo')} htmlFor="oidc-default">
        <Select id="oidc-default" className="max-w-56" value={v.default_role ?? NO_ACCESS} onChange={(e) => setV({ ...v, default_role: e.target.value === NO_ACCESS ? null : (e.target.value as Role) })}>
          <option value={NO_ACCESS}>{t('oidc.noAccess')}</option>
          {ROLES.map((r) => <option key={r} value={r}>{t(`common:role.${r}`)}</option>)}
        </Select>
      </Field>
      {errOf('form') ? <p role="alert" className="text-meta text-danger">{errOf('form')}</p> : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" disabled={m.test.isPending} busy={m.save.isPending} busyLabel={t('common:busy.saving')}>{t('common:save')}</Button>
        <Button onClick={() => void test()} disabled={!cfg.issuer || dirty || m.save.isPending} busy={m.test.isPending} busyLabel={t('common:busy.testing')} title={cfg.issuer && !dirty ? undefined : t('oidc.saveFirst')}>{t('oidc.test')}</Button>
        <Button variant="ghost" onClick={onDisable}>{t('oidc.disable')}</Button>
        {unsaved ? <Unsaved className="self-center">{t('form.unsaved')}</Unsaved> : null}
      </div>
      {!cfg.issuer || dirty ? <p className="text-meta text-muted">{t('oidc.saveFirst')}</p> : null}
      <BusyNote busy={m.test.isPending}>{t('oidc.testWaiting')}</BusyNote>
      {endpoints ? (
        <section className="grid gap-1 border-t border-rule pt-3 text-meta" aria-labelledby="oidc-endpoints">
          <h3 id="oidc-endpoints" className="text-sm font-medium">{t('oidc.endpoints')}</h3>
          <dl className="grid gap-1">
          {Object.entries(endpoints).map(([k, url]) => <div key={k} className="grid gap-x-3 sm:grid-cols-[110px_1fr]"><dt className="text-muted">{t(`oidc.endpoint.${k}`, { defaultValue: k })}</dt><dd className="break-all font-mono">{url}</dd></div>)}
          </dl>
        </section>
      ) : null}
    </form>
  )
}

export default function UsersSection() {
  const { t } = useTranslation('core')
  const me = useMe().data
  const q = useUsers()
  const m = useUserMutations()
  const oidcScope = useScope('auth-oidc')
  const [adding, setAdding] = useState(false)
  const [temp, setTemp] = useState<{ email: string; password: string; kind: 'create' | 'reset' } | null>(null)
  const [askReset, setAskReset] = useState<AdminUser | null>(null)
  const [askReset2fa, setAskReset2fa] = useState<AdminUser | null>(null)

  async function patch(u: AdminUser, p: { role?: Role; disabled?: boolean }) {
    try { await m.patch.mutateAsync({ id: u.id, ...p }); toast.success(t('common:saved')) } catch (e) { toast.error(errorText(e)) }
  }
  function reset(u: AdminUser) {
    m.reset.mutate(u.id, { onSuccess: (r) => { setAskReset(null); setTemp({ email: u.email, password: r.temp_password, kind: 'reset' }) } })
  }

  function reset2fa(u: AdminUser) {
    m.reset2fa.mutate(u.id, { onSuccess: () => { setAskReset2fa(null); toast.success(t('users.resetTwofaDone')) } })
  }

  return (
    <>
      {/* The title names the page; the count and Add user are the toolbar of the list they act on */}
      <PageHeader title={t('settings.users')} meta={t('users.meta')} info={t('users.metaInfo')} stories={['S-CORE-3']} />
      <QueryState query={q}>
        {({ items }) => {
          const isMe = (u: AdminUser) => u.id === me?.id
          const roleSelect = (u: AdminUser) => (u.sso ? (
            <span className="grid text-sm"><span>{t(`common:role.${u.role}`)}</span><span className="text-caption text-muted">{t('users.ssoRole')}</span></span>
          ) : (
            <Select className="h-8 w-32" aria-label={t('users.roleOf', { name: u.name })} value={u.role} onChange={(e) => void patch(u, { role: e.target.value as Role })}>{ROLES.map((r) => <option key={r} value={r}>{t(`common:role.${r}`)}</option>)}</Select>
          ))
          // The role is the one control in sight; the rarer actions sit in the row's "…" menu.
          const actions = (u: AdminUser) => (
            <div className="flex items-center gap-1.5">
              {roleSelect(u)}
              <RowMenu label={t('users.actionsOf', { name: u.name })} items={[
                ...(u.sso ? [] : [{ label: t('users.reset'), onSelect: () => setAskReset(u) }]),
                ...(u.twofa ? [{ label: t('users.resetTwofa'), onSelect: () => setAskReset2fa(u), disabled: isMe(u), title: isMe(u) ? t('users.resetTwofaSelf') : undefined }] : []),
                u.disabled
                  ? { label: t('users.enable'), onSelect: () => void patch(u, { disabled: false }) }
                  : { label: t('users.disable'), danger: true, onSelect: () => void patch(u, { disabled: true }), disabled: isMe(u), title: isMe(u) ? t('users.selfDisable') : undefined },
              ]} />
            </div>
          )
          // Colour only for what needs a look: a disabled account, two-step sign-in off
          const badges = (u: AdminUser) => (
            <>
              {u.disabled ? <Tag>{t('users.disabled')}</Tag> : null}
              {u.sso ? <Tag>{t('users.sso')}</Tag> : !u.twofa_method && !u.disabled ? <StateDot tone="warn">{t('users.twofaOff')}</StateDot> : null}
            </>
          )
          const twofaLine = (u: AdminUser) => (u.sso ? null : u.twofa_method ? t('users.twofaWith', { method: t(`users.method.${u.twofa_method}`) }) : null)
          // what the list's search reads: the name, the email and the role
          const searchCols: ColumnDef<AdminUser>[] = [{ id: 'text', accessorFn: (u) => [u.name, u.email, t(`common:role.${u.role}`)].join(' ') }]
          return (
            <DataTable urlKey="users" data={items} columns={searchCols} caption={t('users.caption')} filterPlaceholder={t('users.filter')}
              summary={t('users.count', { count: items.filter((u) => !u.disabled).length })}
              actions={<Button id="users-add" variant="primary" onClick={() => setAdding(true)}><Plus />{t('users.add.open')}</Button>}
              list={(u) => (
                <ListRow off={u.disabled} title={u.name} sub={isMe(u) ? t('users.you') : undefined} badges={badges(u)}
                  meta={[u.email, [twofaLine(u), u.last_login ? t('users.lastSignIn', { when: fmtAgo(u.last_login) }) : t('users.never')].filter(Boolean).join(' · ')]}
                  actions={actions(u)} />
              )} />
          )
        }}
      </QueryState>

      {oidcScope === 'hidden' ? null : (
        <SettingsGroups className="mt-8">
          <SettingsGroup id="sso" title={t('oidc.title')} description={t('oidc.desc')} info={t('oidc.descInfo')}><OidcPanel leaving={oidcScope === 'leaving'} /></SettingsGroup>
        </SettingsGroups>
      )}

      <AddDialog open={adding} onOpenChange={setAdding} onCreated={(u, p) => setTemp({ email: u.email, password: p, kind: 'create' })} />

      <Dialog open={!!askReset} onOpenChange={(o) => !o && setAskReset(null)}>
        <DialogContent title={t('users.resetAsk.title', { name: askReset?.name ?? '' })} description={t('users.resetAsk.body')} info={t('users.resetAsk.bodyInfo')}>
          <DialogFooter error={m.reset}><Button onClick={() => setAskReset(null)}>{t('common:cancel')}</Button><Button variant="danger" busy={m.reset.isPending} busyLabel={t('common:busy.resetting')} onClick={() => askReset && reset(askReset)}>{t('users.resetAsk.confirm')}</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!askReset2fa} onOpenChange={(o) => !o && setAskReset2fa(null)}>
        <DialogContent title={t('users.resetTwofaAsk.title', { name: askReset2fa?.name ?? '' })} description={t('users.resetTwofaAsk.body')} info={t('users.resetTwofaAsk.bodyInfo')}>
          <DialogFooter error={m.reset2fa}><Button onClick={() => setAskReset2fa(null)}>{t('common:cancel')}</Button><Button variant="danger" busy={m.reset2fa.isPending} busyLabel={t('common:busy.resetting')} onClick={() => askReset2fa && reset2fa(askReset2fa)}>{t('users.resetTwofaAsk.confirm')}</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!temp} onOpenChange={(o) => !o && setTemp(null)}>
        <DialogContent title={temp?.kind === 'reset' ? t('users.temp.titleReset') : t('users.temp.titleCreate')} description={t('users.temp.body', { email: temp?.email ?? '' })}>
          {temp ? <CodeBlock label={t('users.temp.label')} code={temp.password} /> : null}
          <DialogFooter><Button variant="primary" onClick={() => setTemp(null)}>{t('users.temp.done')}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
