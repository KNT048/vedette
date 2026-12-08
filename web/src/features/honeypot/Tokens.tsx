import { useEffect, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { FlaskConical, MoreHorizontal, Plus } from 'lucide-react'
import { InfoTip } from '@/components/common/InfoTip'
import { Section } from '@/components/common/PageHeader'
import { DataTable, type ColumnDef } from '@/components/common/DataTable'
import { Drawer, DrawerSection } from '@/components/common/Drawer'
import { EmptyState, QueryState } from '@/components/common/States'
import { Tag } from '@/components/common/Tag'
import { CodeBlock } from '@/components/common/CodeBlock'
import { ListRow } from '@/components/common/ListParts'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Field, Input, Select } from '@/components/ui/input'
import { fmtAgo, fmtDateTime } from '@/lib/format'
import { useCan } from '@/lib/session'
import { useAddToken, useDeleteToken, useOverview, useTestToken, useTokens, useTrapIps } from './api'
import { testAlertToast } from './testAlert'
import { TOKEN_PRESETS, tokenPresetName, type TokenPreset } from './presets'
import { TOKEN_TYPES, type OfferedTokenType, type Token } from './types'
import ReadyMade, { Blocked, blockedTypes, fixFor } from './ReadyMade'

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e))

/** S-HP-2: bait tokens. The list holds the tokens that exist (ready-made or custom), each with what triggers it, how to plant it,
 * its test and its removal. "Add a bait token" opens the catalogue in a drawer: the ready-made decoys switch on and off in one
 * click, "Create a custom token" fills a form from a preset. No DNS token is offered: the box answers no DNS, so it could never
 * alert; an older one still lists, saying so. */
export default function TokensSection() {
  const q = useTokens()
  return <QueryState query={q}>{(d) => <Inner items={d.items} />}</QueryState>
}

function Inner({ items }: { items: Token[] }) {
  const { t } = useTranslation('honeypot')
  const ov = useOverview().data
  const traps = useTrapIps().data?.items
  const admin = useCan('admin')
  // ?add=token opens the drawer on the custom form: the action of the bait coverage gap elsewhere
  const [params, setParams] = useSearchParams()
  const asked = params.get('add') === 'token'
  const [adding, setAdding] = useState<null | 'catalogue' | 'custom'>(admin && asked ? 'custom' : null)
  const [removing, setRemoving] = useState<Token | null>(null)
  useEffect(() => {
    if (asked) setParams((p) => { p.delete('add'); return p }, { replace: true })
  }, [asked, setParams])
  const blocked = blockedTypes(ov)
  const needAdmin = admin ? undefined : t('common:needRole', { role: t('common:role.admin') })
  // open to every role: the catalogue shows which ready-made decoys are on; its switches and the custom form are an admin's
  const addButton = <Button variant="primary" onClick={() => setAdding('catalogue')}><Plus />{t('token.add')}</Button>
  // a group whose tokens exist but cannot fire yet says why, once, with its one fix
  // what the list's search reads: the name, the type and where the token is planted
  const searchCols: ColumnDef<Token>[] = [{ id: 'text', accessorFn: (k) => [k.name, t(`token.type.${k.type}`), k.plant_at].join(' ') }]
  const stuck = TOKEN_TYPES.filter((x) => blocked[x] && items.some((k) => k.type === x))
  return (
    <Section id="tokens" label={t('token.title')} description={t('token.description')} info={t('token.descriptionInfo')}>
      {stuck.map((x) => <Blocked key={x} type={x} fix={fixFor(x, traps)} admin={admin} />)}
      <DataTable urlKey="honey-tokens" caption={t('token.listLabel')} data={items} columns={searchCols} pageSize={25} actions={addButton}
        summary={items.length ? t('token.summary', { count: items.length }) : undefined}
        empty={<EmptyState title={t('token.emptyTitle')}>{t('token.emptyBody')}</EmptyState>}
        list={(k) => <TokenRow k={k} smbName={ov?.smb_name ?? null} noSmb={!!ov && !ov.smb_name} onRemove={() => setRemoving(k)} />} />
      <Drawer open={!!adding} onOpenChange={(o) => { if (!o) setAdding(null) }} title={adding === 'custom' ? t('token.form.new') : t('token.add')}>
        {adding === 'custom' ? (
          <div className="px-5 py-4.5"><TokenForm items={items} onDone={() => setAdding(null)} onBack={() => setAdding('catalogue')} /></div>
        ) : adding ? (
          <>
            <DrawerSection title={t('token.ready.title')}><ReadyMade items={items} /></DrawerSection>
            <DrawerSection title={t('token.custom.title')}>
              <div className="grid justify-items-start gap-2">
                <p className="text-meta text-muted">{t('token.custom.body')}</p>
                <Button disabled={!admin} title={needAdmin} onClick={() => setAdding('custom')}><Plus />{t('token.form.new')}</Button>
              </div>
            </DrawerSection>
          </>
        ) : null}
      </Drawer>
      <RemoveToken item={removing} onClose={() => setRemoving(null)} />
    </Section>
  )
}

function TokenRow({ k, smbName, noSmb, onRemove }: { k: Token; smbName: string | null; noSmb: boolean; onRemove: () => void }) {
  const { t } = useTranslation('honeypot')
  const admin = useCan('admin')
  const operator = useCan('operator')
  const test = useTestToken()
  const [open, setOpen] = useState(false)
  return (
    <ListRow toggle={{ open, onToggle: () => setOpen((v) => !v), label: t('token.detailsLabel', { name: k.name }), controls: `token-${k.id}` }}
      title={k.name} badges={<><Tag>{t(`token.type.${k.type}`)}</Tag>{k.type === 'dns' ? <Tag tone="warn">{t('token.noAlert')}</Tag> : null}</>}
      meta={[<>{t('token.plantedAt', { where: k.plant_at })}<span aria-hidden>·</span>{k.last_triggered_at ? <span className="text-warn" title={fmtDateTime(k.last_triggered_at)}>{t('token.lastTriggered', { when: fmtAgo(k.last_triggered_at), count: k.triggers })}</span> : t('token.never')}</>]}
      actions={<>
        <Button size="sm" disabled={!operator || test.isPending} busy={test.isPending && test.variables === k.id} busyLabel={t('common:busy.testing')} title={operator ? undefined : t('common:needRole', { role: t('common:role.operator') })} aria-label={t('token.testLabel', { name: k.name })}
          onClick={() => test.mutate(k.id, { onSuccess: (hit) => testAlertToast(t, t('token.testToast', { name: k.name }), hit), onError: (e) => toast.error(errMsg(e)) })}><FlaskConical />{t('token.test')}</Button>
        <DropdownMenu>
          <DropdownMenuTrigger asChild><Button size="icon" variant="ghost" aria-label={t('token.menuLabel', { name: k.name })} title={t('token.menuLabel', { name: k.name })}><MoreHorizontal /></Button></DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            <DropdownMenuItem danger disabled={!admin} onSelect={onRemove} aria-label={t('token.deleteLabel', { name: k.name })}>{t('common:delete')}</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </>}>
      {open ? (
        <div id={`token-${k.id}`} className="grid gap-3 md:grid-cols-2">
          <CodeBlock code={k.type === 'credential' ? `user: ${k.value}\npassword: ${k.password ?? ''}` : k.value} label={t(`token.valueLabel.${k.type}`)} />
          <div className="grid content-start gap-1 text-meta">
            <div className="flex items-start gap-1">
              <p><span className="font-medium">{t('token.triggerLabel')}</span> {t(k.type === 'file' && noSmb ? 'token.trigger.fileNoSmb' : `token.trigger.${k.type}`, { name: smbName })}</p>
              {k.type === 'dns' ? <InfoTip topic={t('token.triggerLabel')}>{t('token.trigger.dnsInfo')}</InfoTip> : null}
            </div>
            <div className="flex items-start gap-1">
              <p><span className="font-medium">{t('token.howLabel')}</span> {t(k.type === 'file' && noSmb ? 'token.how.fileNoSmb' : `token.how.${k.type}`, { value: k.value })}</p>
              {k.type !== 'dns' ? <InfoTip topic={t('token.howLabel')}>{t(`token.how.${k.type}Info`)}</InfoTip> : null}
            </div>
          </div>
        </div>
      ) : null}
    </ListRow>
  )
}

/** Delete a token after a confirmation: the planted copy stops alerting, its hits stay. */
function RemoveToken({ item, onClose }: { item: Token | null; onClose: () => void }) {
  const { t } = useTranslation('honeypot')
  const del = useDeleteToken()
  return (
    <Dialog open={!!item} onOpenChange={(o) => { if (!o) onClose() }}>
      {item ? (
        <DialogContent title={t('token.removeTitle', { name: item.name })} description={t('token.removeBody')}>
          {item.triggers > 0 ? <p className="text-sm">{t('token.ready.confirm.hits', { count: item.triggers })}</p> : null}
          <DialogFooter error={del}>
            <Button onClick={onClose}>{t('common:cancel')}</Button>
            <Button variant="danger" busy={del.isPending} busyLabel={t('common:busy.deleting')} onClick={() => del.mutate(item.id, { onSuccess: () => { toast.success(t('token.deleted', { name: item.name })); onClose() } })}>{t('common:delete')}</Button>
          </DialogFooter>
        </DialogContent>
      ) : null}
    </Dialog>
  )
}

/** The add form of one honey token: a preset fills a believable token, every field stays editable. Lives in a dialog over the list. */
function TokenForm({ items, onDone, onBack }: { items: Token[]; onDone: () => void; onBack: () => void }) {
  const { t } = useTranslation('honeypot')
  const admin = useCan('admin')
  const add = useAddToken()
  // One click on a return visit too: start on the first preset whose name is not made yet (the box refuses a
  // duplicate name per type), the blank form when all are.
  const [first] = useState(() => TOKEN_PRESETS.find((p) => !items.some((k) => k.type === p.type && k.name.toLowerCase() === tokenPresetName(p).toLowerCase())))
  const [preset, setPreset] = useState<TokenPreset>(first?.id ?? 'custom')
  const [type, setType] = useState<OfferedTokenType>(first?.type ?? 'file')
  const [ext, setExt] = useState<'docx' | 'xlsx'>(first?.ext ?? 'xlsx')
  const [name, setName] = useState(first ? tokenPresetName(first) : '')
  const [plant, setPlant] = useState(first ? t(`token.preset.${first.id}.plant`) : '')
  const [error, setError] = useState<string | null>(null)

  function pickPreset(id: TokenPreset) {
    setPreset(id)
    setError(null)
    const d = TOKEN_PRESETS.find((p) => p.id === id)
    if (!d) { setName(''); setPlant(''); return } // Custom: the blank form, the type stays
    setType(d.type)
    if (d.ext) setExt(d.ext)
    setName(tokenPresetName(d))
    setPlant(t(`token.preset.${d.id}.plant`))
  }

  function submit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    add.mutate({ type, name: name.trim(), plant_at: plant.trim(), ...(type === 'file' ? { ext } : {}) }, {
      onSuccess: () => { toast.success(t('token.created')); onDone() },
      onError: (er) => setError(errMsg(er)),
    })
  }

  return (
    // inline-form-guard: the form is the body of the "Add a bait token" drawer (a dialog sheet over the list)
    <form onSubmit={submit} className="grid gap-4" noValidate>
      <Field label={t('token.form.preset')} htmlFor="tk-preset" hint={t('token.form.presetHint')} info={t('token.form.presetHintInfo')}>
        <Select id="tk-preset" value={preset} disabled={!admin} onChange={(e) => pickPreset(e.target.value as TokenPreset)}>
          {TOKEN_TYPES.map((x) => (
            <optgroup key={x} label={t(`token.type.${x}`)}>
              {TOKEN_PRESETS.filter((p) => p.type === x).map((p) => <option key={p.id} value={p.id}>{t(`token.preset.${p.id}.label`)}</option>)}
            </optgroup>
          ))}
          <option value="custom">{t('token.preset.custom.label')}</option>
        </Select>
      </Field>
      <Field label={t('token.form.type')} htmlFor="tk-type" hint={t(`token.what.${type}`)}>
        <Select id="tk-type" value={type} disabled={!admin} onChange={(e) => { setType(e.target.value as OfferedTokenType); setPreset('custom'); setName(''); setPlant(''); setError(null) }}>
          {TOKEN_TYPES.map((x) => <option key={x} value={x}>{t(`token.type.${x}`)}</option>)}
        </Select>
      </Field>
      <Field label={t(`token.form.name.${type}`)} htmlFor="tk-name" error={error ?? undefined} hint={t(`token.form.nameHint.${type}`)} info={type === 'credential' ? t('token.form.nameHint.credentialInfo') : undefined}>
        <div className="flex gap-2">
          <Input id="tk-name" value={name} onChange={(e) => setName(e.target.value)} disabled={!admin} autoComplete="off" spellCheck={false} aria-invalid={error ? true : undefined} />
          {type === 'file' ? (
            <Select aria-label={t('token.form.ext')} value={ext} disabled={!admin} onChange={(e) => setExt(e.target.value as 'docx' | 'xlsx')} className="w-24">
              <option value="xlsx">.xlsx</option><option value="docx">.docx</option>
            </Select>
          ) : null}
        </div>
      </Field>
      <Field label={t('token.form.plant')} htmlFor="tk-plant" hint={t(`token.form.plantHint.${type}`)}>
        <Input id="tk-plant" value={plant} onChange={(e) => setPlant(e.target.value)} disabled={!admin} autoComplete="off" />
      </Field>
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" onClick={onBack}>{t('token.form.back')}</Button>
        <Button type="submit" variant="primary" disabled={!admin} busy={add.isPending} busyLabel={t('common:busy.creating')}>{t('token.form.create')}</Button>
      </div>
    </form>
  )
}
