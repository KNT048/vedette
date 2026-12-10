import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Notice, PageHeader } from '@/components/common/PageHeader'
import { ResourceList, ResourceRow } from '@/components/common/ResourceList'
import { StateDot } from '@/components/common/StateDot'
import { InfoTip } from '@/components/common/InfoTip'
import { QueryState } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Switch } from '@/components/ui/switch'
import { useModules, type ModuleId, type ModuleState } from '@/lib/modules'
import { notOffered, scopeOf } from '@/lib/v1'
import { ScopeBadge, ScopeLine } from '@/components/common/V1Scope'
import { fmtDate } from '@/lib/format'
import { useOidc, useToggleModule, useUsers } from './api'
import { Slot } from '@/components/common/Slot'
import { ReadOnlyNote, useGate } from './parts'
import { errorText } from '@/lib/errorText'

type Confirm = { kind: 'disable'; mod: ModuleId; affected: ModuleId[] } | { kind: 'deps'; mod: ModuleId; missing: ModuleId[] } | null

/** Turning off the notify module while email-code users remain: they would not be able to sign in. Only fetched when the dialog shows, and only an admin can read the user list. */
function EmailCodeWarning() {
  const { t } = useTranslation('core')
  const count = (useUsers().data?.items ?? []).filter((u) => !u.disabled && u.twofa_method === 'email').length
  return count > 0 ? <Notice tone="danger" role="alert" className="mb-0" title={t('modules.disable.emailCodes', { count })} info={t('modules.disable.emailCodesInfo')} /> : null
}

/** Turning SSO off here locks out the people who only sign in through it, as on the Users page; in v1 it never comes back. */
function SsoUsersWarning() {
  const { t } = useTranslation('core')
  const n = useOidc(true).data?.sso_users ?? 0
  return n > 0 ? <Notice tone="danger" role="alert" className="mb-0" title={t('modules.disable.ssoUsers', { count: n })} /> : null
}

export default function ModulesSection() {
  const { t, i18n } = useTranslation('core')
  const gate = useGate('admin')
  const q = useModules()
  const install = q.data?.install
  const toggle = useToggleModule()
  const [confirm, setConfirm] = useState<Confirm>(null)
  const name = (id: ModuleId) => t(`modules.${id}.name`, { ns: 'common' })
  // #819: a module this build does not offer is not listed unless this box has it on; then it is listed
  // read-only, and its switch can only turn it off.
  const listed = q.data?.modules.filter((m) => scopeOf(m.id, m.enabled) !== 'hidden')

  // Rejects on failure: a dialog shows it in its footer and stays open; a switch turned on without a dialog toasts it.
  // `fromSwitch`: the switch says it once the box shows the module on; a dialog says it as it closes.
  async function run(id: ModuleId, enabled: boolean, withDependencies = false, fromSwitch = false) {
    const r = await toggle.mutateAsync({ id, enabled, withDependencies })
    if (r.kind === 'missing') { setConfirm({ kind: 'deps', mod: id, missing: r.missing }); return }
    setConfirm(null)
    if (!fromSwitch) toast.success(enabled ? t('modules.enabledToast', { name: name(id) }) : t('modules.disabledToast', { name: name(id), count: r.affected.length }))
  }
  const fromDialog = (p: Promise<void>) => void p.catch(() => {}) // DialogFooter error={toggle} shows it

  function onSwitch(all: ModuleState[], m: ModuleState, next: boolean) {
    if (next && notOffered(m.id)) return // Only the way out
    if (next) { run(m.id, true, false, true).catch((err) => toast.error(errorText(err))); return }
    setConfirm({ kind: 'disable', mod: m.id, affected: all.filter((x) => x.enabled && x.depends.includes(m.id)).map((x) => x.id) })
  }

  return (
    <>
      <PageHeader title={t('settings.modules')} meta={listed ? t('modules.title', { on: listed.filter((m) => m.enabled).length, total: listed.length }) : undefined} info={t('modules.metaInfo')} stories={['S-CORE-1']} />
      <ReadOnlyNote role="admin" />
      <QueryState query={q}>
        {(d) => {
          const modules = d.modules.filter((m) => scopeOf(m.id, m.enabled) !== 'hidden')
          // #842 §0: `module-<id>` is the deep-link target of every "turn on <module>" link (/settings/modules#module-<id>): it lands on the switch.
          const toggleOf = (m: ModuleState) => {
            const locked = m.tier === 'core'
            const notHere = !m.available && !m.enabled // A module this install cannot run cannot be turned on; one left on can be turned off
            return <Switch id={`module-${m.id}`} checked={m.enabled} disabled={locked || notHere || gate.disabled}
              pending={toggle.isPending && toggle.variables?.id === m.id} failed={toggle.isError || toggle.data?.kind === 'missing'}
              pendingLabel={t(m.enabled ? 'common:busy.turningOff' : 'common:busy.turningOn')} title={locked ? t('modules.coreLocked') : notHere ? t('modules.notHereWhy') : gate.title} aria-label={t(m.enabled ? 'modules.toggleOff' : 'modules.toggle', { name: name(m.id) })} saved={(v) => (v ? t('modules.enabledToast', { name: name(m.id) }) : null)} onCheckedChange={(v) => onSwitch(modules, m, v)} />
          }
          // The switch says on or off; the row's state only says what is unusual (always on, not on this install).
          const state = (m: ModuleState) => !m.available ? <StateDot tone="off" title={t('modules.notHereWhy')}>{t('modules.notHere')}</StateDot>
            : m.tier === 'core' ? <StateDot tone="ok">{t('modules.always')}</StateDot> : null
          const needs = (m: ModuleState) => m.depends.filter((x) => x !== 'core')
          // "On since" only says something when the dates differ; the same date on every row is one fact, said once by none of them.
          const sinceDays = new Set(modules.filter((m) => m.enabled && m.enabled_at && m.tier !== 'core').map((m) => fmtDate(m.enabled_at)))
          const showSince = sinceDays.size > 1
          return (
            <ResourceList label={t('modules.caption')}>
              {modules.map((m) => {
                const info = [i18n.exists(`modules.${m.id}.summaryInfo`, { ns: 'common' }) ? t(`modules.${m.id}.summaryInfo`, { ns: 'common' }) : null, needs(m).length ? t('modules.needs', { list: needs(m).map(name).join(', ') }) : null].filter(Boolean)
                return (
                  <ResourceRow key={m.id} off={!m.enabled}
                    title={<span className="inline-flex flex-wrap items-center gap-x-1.5 gap-y-1">{name(m.id)}{info.length ? <InfoTip topic={name(m.id)}>{info.map((x) => <p key={x}>{x}</p>)}</InfoTip> : null}<ScopeBadge scope={scopeOf(m.id, m.enabled)} /></span>}
                    sub={<>{t(`modules.${m.id}.${m.id === 'sensor-active' && install === 'container' ? 'summaryContainer' : 'summary'}`, { ns: 'common' })}<ScopeLine scope={scopeOf(m.id, m.enabled)} /></>}
                    state={state(m)}
                    value={showSince && m.enabled && m.enabled_at && m.tier !== 'core' ? t('modules.since', { date: fmtDate(m.enabled_at) }) : null}
                    control={m.tier === 'core' ? null : toggleOf(m)} />
                )
              })}
            </ResourceList>
          )
        }}
      </QueryState>

      <Dialog open={confirm?.kind === 'deps'} onOpenChange={(o) => !o && setConfirm(null)}>
        <DialogContent title={t('modules.deps.title')} description={confirm?.kind === 'deps' ? t('modules.deps.body', { name: name(confirm.mod) }) : undefined}>
          {confirm?.kind === 'deps' ? <ul className="list-disc pl-5 text-sm">{confirm.missing.map((id) => <li key={id}>{name(id)}</li>)}</ul> : null}
          <DialogFooter error={toggle}>
            <Button onClick={() => setConfirm(null)}>{t('common:cancel')}</Button>
            <Button variant="primary" busy={toggle.isPending} busyLabel={t('common:busy.turningOn')} onClick={() => confirm?.kind === 'deps' && fromDialog(run(confirm.mod, true, true))}>{t('modules.deps.confirm')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={confirm?.kind === 'disable'} onOpenChange={(o) => !o && setConfirm(null)}>
        <DialogContent title={confirm?.kind === 'disable' ? t('modules.disable.title', { name: name(confirm.mod) }) : ''} description={t('modules.disable.keep')}
          info={confirm?.kind === 'disable' && notOffered(confirm.mod) ? t('modules.disable.notOffered') : t('modules.disable.reenable')}>
          {confirm?.kind === 'disable' ? (
            confirm.affected.length ? (
              <div className="grid gap-2 text-sm">
                <p>{t('modules.disable.affected')}</p>
                <ul className="list-disc pl-5">{confirm.affected.map((id) => <li key={id}>{name(id)}</li>)}</ul>
              </div>
            ) : <p className="text-sm text-muted">{t('modules.disable.none')}</p>
          ) : null}
          {confirm?.kind === 'disable' && confirm.mod === 'notify' ? <EmailCodeWarning /> : null}
          {confirm?.kind === 'disable' && confirm.mod === 'auth-oidc' ? <SsoUsersWarning /> : null}
          {/* what a module says stays in force once it is off (response: CONTRACT "when a module is turned off") */}
          {confirm?.kind === 'disable' ? <Slot name="modules.disable" props={{ module: confirm.mod, onClose: () => setConfirm(null) }} /> : null}
          <DialogFooter error={toggle}>
            <Button onClick={() => setConfirm(null)}>{t('common:cancel')}</Button>
            <Button variant="danger" busy={toggle.isPending} busyLabel={t('common:busy.turningOff')} onClick={() => confirm?.kind === 'disable' && fromDialog(run(confirm.mod, false))}>{t('modules.disable.confirm')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
