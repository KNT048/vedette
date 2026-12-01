import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Section } from '@/components/common/PageHeader'
import { InfoLine } from '@/components/common/InfoLine'
import { Chip } from '@/components/common/StatusChip'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Field, Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { fmtDateTime } from '@/lib/format'
import { useSavePrivacy } from './api'
import { errMsg, useGate } from './parts'
import type { PrivacyState } from './types'

type Community = PrivacyState['community']

/** The example of what one submission carries, as it would be sent: shown at first-run setup and under Privacy (flow 17). */
export function CommunityExample({ example }: { example: Record<string, unknown> }) {
  const { t } = useTranslation('core')
  return (
    <details className="rounded-md border border-rule p-2">
      <summary className="cursor-pointer text-meta font-medium">{t('privacy.community.example')}</summary>
      <InfoLine className="mt-2 text-meta text-muted" topic={t('privacy.community.example')} info={t('privacy.community.exampleInfo')}>{t('privacy.community.exampleLine')}</InfoLine>
      <pre className="mt-2 max-h-72 overflow-auto rounded bg-sunken p-2 font-mono text-caption leading-snug" data-testid="community-example">{JSON.stringify(example, null, 2)}</pre>
    </details>
  )
}

/** Where the ticked shared research box of first-run setup sends: the relay built into this version, or a line that none is. */
export function ShareDestination({ relay }: { relay?: string }) {
  const { t } = useTranslation('core')
  return (
    <p className="text-meta text-muted" data-testid="setup-share-to">
      {relay === undefined ? t('setup.share.toUnknown') : relay ? t('setup.share.to', { relay }) : t('setup.share.toNone')}
    </p>
  )
}

/** Shared research (Privacy flow 17): the two switches, the relay address it sends to and whether it is the one built into Vedette (an
 *  administrator sets another in a dialog), what was last sent and the last feed. With no relay address nothing is sent, and the page
 *  says so. */
export function CommunitySection({ c }: { c: Community }) {
  const { t } = useTranslation('core')
  const gate = useGate('admin')
  const save = useSavePrivacy()
  const [editing, setEditing] = useState(false)
  const [relay, setRelay] = useState('')
  const [err, setErr] = useState<string | null>(null)
  async function set(v: { community_share?: boolean; community_feed?: boolean; community_relay_url?: string }) {
    try {
      await save.mutateAsync(v)
      toast.success(t('common:saved'))
      return true
    } catch (e) {
      const msg = errMsg(e, t)
      if (v.community_relay_url !== undefined) setErr(msg)
      else toast.error(msg) // dialog-toast: the two switches; the relay address dialog shows its failure under the field
      return false
    }
  }
  const last = c.last_submission
  return (
    <Section id="community" title={t('privacy.community.title')} description={t('privacy.community.desc')} info={t('privacy.community.info')}>
      <div className="grid max-w-3xl gap-3 text-sm">
        <label className="flex items-start gap-2">
          <Switch id="community-share" checked={c.share} disabled={gate.disabled || save.isPending} title={gate.title} onCheckedChange={(v) => void set({ community_share: v })} />
          <span><span className="font-medium">{t('privacy.community.share')}</span><span className="block text-meta text-muted">{t('privacy.community.shareHint')}</span></span>
        </label>
        <label className="flex items-start gap-2">
          <Switch id="community-feed" checked={c.feed} disabled={gate.disabled || save.isPending} title={gate.title} onCheckedChange={(v) => void set({ community_feed: v })} />
          <span><span className="font-medium">{t('privacy.community.feed')}</span><span className="block text-meta text-muted">{t('privacy.community.feedHint')}</span></span>
        </label>
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium">{t('privacy.community.relay')}:</span>
          {c.relay_url ? <span className="font-mono text-meta" data-testid="community-relay">{c.relay_url}</span> : <span className="text-meta text-muted" data-testid="community-relay">{t('privacy.community.noRelay')}</span>}
          {c.relay_url ? <span data-testid="community-relay-origin"><Chip tone="off">{t(c.relay_default ? 'privacy.community.relayBuiltIn' : 'privacy.community.relayByAdmin')}</Chip></span> : null}
          <Button size="sm" disabled={gate.disabled} title={gate.title} onClick={() => { setRelay(c.relay_default ? '' : c.relay_url); setErr(null); setEditing(true) }}>
            {t(!c.relay_default ? 'privacy.community.changeRelay' : c.relay_url ? 'privacy.community.otherRelay' : 'privacy.community.setRelay')}
          </Button>
        </div>
        <p className="text-meta" data-testid="community-last">
          {!c.share ? t('privacy.community.lastOff')
            : !c.relay_url ? t('privacy.community.lastNoRelay')
            : !last ? t('privacy.community.lastNone')
            : t(`privacy.community.last.${last.status}`, { at: fmtDateTime(last.at), items: last.items, questions: last.questions, accepted: last.accepted, rejected: last.rejected })}
          {last?.message && c.relay_url && c.share ? <span className="block text-muted">{last.message}</span> : null}
          {c.share && c.relay_url && c.next_due ? <span className="block text-muted">{t('privacy.community.next', { at: fmtDateTime(c.next_due) })}</span> : null}
        </p>
        <p className="text-meta" data-testid="community-feed-state">
          {!c.feed ? t('privacy.community.feedOff')
            : !c.last_feed ? t('privacy.community.feedNone')
            : c.last_feed.error ? t('privacy.community.feedError', { at: fmtDateTime(c.last_feed.at), error: c.last_feed.error })
            : t('privacy.community.feedOk', { at: fmtDateTime(c.last_feed.at), version: c.last_feed.version, items: c.last_feed.items, matched: c.last_feed.matched })}
        </p>
        <CommunityExample example={c.example} />
      </div>
      <Dialog open={editing} onOpenChange={setEditing}>
        <DialogContent title={t('privacy.community.relayDialog')} description={t('privacy.community.relayDialogDesc')}>
          {c.relay_builtin ? <p className="text-meta text-muted" data-testid="community-relay-builtin">{t('privacy.community.relayDialogBuiltIn', { builtin: c.relay_builtin })}</p> : null}
          <Field label={t('privacy.community.relay')} htmlFor="community-relay-url" hint={t('privacy.community.relayHint')} error={err ?? undefined}>
            <Input id="community-relay-url" type="url" inputMode="url" placeholder="https://" value={relay} aria-invalid={!!err} onChange={(e) => { setRelay(e.target.value); setErr(null) }} />
          </Field>
          <DialogFooter>
            {!c.relay_default ? <Button variant={c.relay_builtin ? 'secondary' : 'danger'} busy={save.isPending} busyLabel={t('common:busy.saving')} onClick={() => void set({ community_relay_url: '' }).then((ok) => ok && setEditing(false))}>{t(c.relay_builtin ? 'privacy.community.useBuiltIn' : 'privacy.community.clearRelay')}</Button> : null}
            <Button onClick={() => setEditing(false)}>{t('common:cancel')}</Button>
            <Button variant="primary" disabled={!relay.trim()} busy={save.isPending} busyLabel={t('common:busy.saving')} onClick={() => void set({ community_relay_url: relay.trim() }).then((ok) => ok && setEditing(false))}>{t('common:save')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Section>
  )
}
