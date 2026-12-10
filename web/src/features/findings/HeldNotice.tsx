// An open finding the data no longer detects that nothing proves gone: why Vedette keeps it open, where the finding is read (its page
// and drawer). After an update, what the device runs now, the fix the CVE record states and the release line it names (held.note), with
// "Confirm patched…" for this one finding: a person's word through the same Close dialog, never a proof. Any other hold says its
// cause, or the box's note when it wrote one (the products a record names, a mitigation's silence). A finding the vendor lists only
// on other hardware has its own notice (OtherHardwareNotice).
import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Notice } from '@/components/common/PageHeader'
import { Button } from '@/components/ui/button'
import { fmtDate } from '@/lib/format'
import { useCan } from '@/lib/session'
import { HandleDialog } from './HandleDialog'
import type { DeviceRef, Held } from './types'

export function HeldNotice({ held, cve, findingId, device, className }: { held: Held; cve: string; findingId: string; device: DeviceRef; className?: string }) {
  const { t } = useTranslation('findings')
  const can = useCan('operator')
  const [open, setOpen] = useState(false)
  const opener = useRef<HTMLButtonElement>(null)
  const why = t(`common:held.cause.${held.cause}`)
  const moved = !!held.version
  return (
    <>
      <Notice tone="warn" role="note" data-testid="held-notice" data-cause={held.cause} className={className}
        title={moved ? t('heldNotice.titleMoved', { version: held.version }) : t('heldNotice.title')}
        info={held.note ? t('heldNotice.info', { why, date: fmtDate(held.at) }) : undefined}
        actions={moved ? (
          <Button ref={opener} size="sm" disabled={!can} title={can ? undefined : t('common:needRole', { role: t('common:role.operator') })}
            aria-label={t('heldNotice.confirmOf', { cve, device: device.name })} onClick={() => setOpen(true)}>{t('heldNotice.confirm')}</Button>
        ) : null}>
        {held.note ?? t('heldNotice.why', { why, date: fmtDate(held.at) })}
      </Notice>
      {open ? (
        <HandleDialog decide resolutions={['patched']} title={t('heldNotice.dialogTitle', { cve })} submit={t('heldNotice.submit')} device={device}
          rows={[{ id: findingId, cve }]} onClose={() => { setOpen(false); opener.current?.focus() }} />
      ) : null}
    </>
  )
}
