import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Collapse } from '@/components/ui/collapse'
import { PageHeader } from '@/components/common/PageHeader'
import { SettingsGroup, SettingsGroups } from '@/components/common/SettingsLayout'
import { QueryState } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Field, FieldHint, Input } from '@/components/ui/input'
import { ApiError } from '@/lib/api'
import { fmtDateTime } from '@/lib/format'
import { useGeneral, useSaveGeneral, useTerms } from './api'
import { FormSaveBar, ReadOnlyNote, useGate } from './parts'
import { browserTimeZone, sameTimeZone, timeZoneOptions, validTimeZone } from './util'
import { Combobox } from '@/components/ui/combobox'
import type { GeneralSettings, GeneralView, OsTimeZone, TermsState } from './types'
import { TermsText } from './TermsText'
import { errorText } from '@/lib/errorText'

/** Whether the operating system of the box uses the box's zone too (its logs, its timers, a shell on the box): one zone everywhere. */
function OsZoneLine({ os, saved }: { os: OsTimeZone; saved: string }) {
  const { t } = useTranslation('core')
  const head = os.state === 'in_sync' ? t('general.os.in_sync')
    : os.state === 'pending' ? (os.zone && os.zone !== saved ? t('general.os.pending', { zone: os.zone }) : t('general.os.pendingUnknown'))
    : os.state === 'failed' ? t('general.os.failed')
    : t('general.os.not_managed')
  const tone = os.state === 'failed' ? 'danger' : os.state === 'pending' ? 'warn' : 'muted'
  return <FieldHint role="status" data-state={os.state} tone={tone}>{[head, os.message].filter(Boolean).join(' ')}</FieldHint>
}

function Form({ initial }: { initial: GeneralView }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const save = useSaveGeneral()
  const [v, setV] = useState<GeneralSettings>({ name: initial.name, timezone: initial.timezone })
  const [error, setError] = useState<string | null>(null)
  const [tzError, setTzError] = useState<string | null>(null)
  const [failed, setFailed] = useState<string | null>(null) // a refusal that is about no field
  const here = browserTimeZone()
  const dirty = v.name !== initial.name || v.timezone !== initial.timezone
  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setFailed(null)
    if (v.name.trim().length < 2) { setError(t('general.nameError')); return }
    if (!validTimeZone(v.timezone)) { setTzError(t('general.timezoneError')); return }
    setTzError(null)
    try {
      const r = await save.mutateAsync({ ...v, name: v.name.trim() })
      toast.success(t('common:saved'))
      setV({ name: r.name, timezone: r.timezone }) // an old alias comes back under its current name
    } catch (err) { // under the field it is about
      if (err instanceof ApiError && /timezone/.test(`${err.code} ${String(err.details.field ?? '')}`)) setTzError(errorText(err))
      else setFailed(errorText(err))
    }
  }
  const discard = () => { setV({ name: initial.name, timezone: initial.timezone }); setError(null); setTzError(null); setFailed(null) }
  return (
    <form onSubmit={(e) => void submit(e)} noValidate className="grid gap-3">
      <SettingsGroups>
        <SettingsGroup id="organization" title={t('general.name')} description={t('general.org.desc')}>
          <Field label={t('general.name')} hideLabel htmlFor="org-name" error={error ?? undefined}>
            <Input id="org-name" value={v.name} disabled={gate.disabled} maxLength={80} aria-invalid={!!error} onChange={(e) => setV({ ...v, name: e.target.value })} className="max-w-md" />
          </Field>
        </SettingsGroup>
        <SettingsGroup id="time-zone" title={t('general.timezone')} description={t('general.timezoneDesc')} info={t('general.timezoneInfo')}>
          <Field label={t('general.timezone')} hideLabel htmlFor="org-tz" error={tzError ?? undefined}>
            <div className="max-w-md"><Combobox id="org-tz" allowCustom options={timeZoneOptions()} listLabel={t('common:combobox.zones')} value={v.timezone} disabled={gate.disabled} aria-invalid={!!tzError} onChange={(z) => setV({ ...v, timezone: z })} /></div>
            {here && !sameTimeZone(here, v.timezone) && !gate.disabled ? <button type="button" className="link-action w-fit text-meta" onClick={() => setV({ ...v, timezone: here })}>{t('general.useBrowserZone', { zone: here })}</button> : null}
            <OsZoneLine os={initial.os_time_zone} saved={initial.timezone} />
          </Field>
        </SettingsGroup>
      </SettingsGroups>
      <FormSaveBar error={failed} dirty={dirty && !gate.disabled} busy={save.isPending} onDiscard={discard} title={gate.title} />
    </form>
  )
}

/** Who accepted the terms of use on this box, when and which version, and the text to read again. */
function Terms({ s }: { s: TermsState }) {
  const { t } = useTranslation('core')
  const [open, setOpen] = useState(false)
  const a = s.accepted
  return (
    <SettingsGroups className="mt-6">
      <SettingsGroup id="terms" title={t('general.terms.title')} description={t('general.terms.desc')} info={a ? undefined : t('general.terms.noneInfo')}>
        <div>
          <div className="grid gap-2">
          <p className="text-sm">{a
            ? t(a.by === null ? 'general.terms.at' : a.via === 'restore' ? 'general.terms.byRestore' : 'general.terms.by', { by: a.by, when: fmtDateTime(a.at), version: a.version })
            : t('general.terms.none')}</p>
          {a && a.version !== s.version ? <FieldHint>{t('general.terms.changed', { version: s.version })}</FieldHint> : null}
          <div><Button size="sm" aria-expanded={open} aria-controls="terms-text" onClick={() => setOpen((x) => !x)}>{t(open ? 'general.terms.hide' : 'general.terms.read')}</Button></div>
          </div>
          <Collapse id="terms-text" open={open} className="pt-4"><TermsText /></Collapse>
        </div>
      </SettingsGroup>
    </SettingsGroups>
  )
}

export default function GeneralSection() {
  const { t } = useTranslation('core')
  const q = useGeneral()
  const terms = useTerms()
  return (
    <>
      <PageHeader title={t('settings.general')} meta={t('general.meta')} info={t('general.metaInfo')} stories={['S-CORE-1']} />
      <ReadOnlyNote role="admin" />
      <QueryState query={q}>{(d) => <Form initial={d} />}</QueryState>
      <QueryState query={terms}>{(d) => <Terms s={d} />}</QueryState>
    </>
  )
}
