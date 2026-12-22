import { useState } from 'react'
import { Search, Trash2 } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'
import { Drawer } from '@/components/common/Drawer'
import { QueryState } from '@/components/common/States'
import { Button } from '@/components/ui/button'
import { Dialog, DialogClose, DialogContent, DialogFooter } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { fmtRelative } from '@/lib/format'
import { useCan } from '@/lib/session'
import { cn } from '@/lib/utils'
import { useConversations, useDeleteConversation } from './api'
import { ActionError } from './parts'
import type { Conversation } from './types'

/** The person's conversations, in a sheet: a search on the titles, each one with its size and last use, and removal. */
export function AskHistory({ open, onOpenChange, current, select }: { open: boolean; onOpenChange: (open: boolean) => void; current: string | null; select: (id: string | null) => void }) {
  const { t } = useTranslation('ai')
  return (
    <Drawer open={open} onOpenChange={onOpenChange} title={t('chat.listLabel')}>
      <Conversations current={current} select={select} close={() => onOpenChange(false)} />
    </Drawer>
  )
}

function Conversations({ current, select, close }: { current: string | null; select: (id: string | null) => void; close: () => void }) {
  const { t } = useTranslation('ai')
  const list = useConversations()
  const canAsk = useCan('operator')
  const [filter, setFilter] = useState('')
  const [del, setDel] = useState<Conversation | null>(null)
  const items = list.data?.items ?? []
  const needle = filter.trim().toLowerCase()
  const rows = needle ? items.filter((c) => c.title.toLowerCase().includes(needle)) : items
  return (
    <nav aria-label={t('chat.listLabel')} className="grid content-start gap-3 px-5 py-4">
      {items.length > 5 ? (
        <div className="relative">
          <Search aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-faint" />
          <Input type="search" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label={t('chat.filter')} placeholder={t('chat.filter')} className="h-9 pl-8 sm:h-8" />
        </div>
      ) : null}
      <QueryState query={list}>
        {() => items.length === 0 ? <p className="text-meta text-faint">{t('chat.none')}</p>
          : rows.length === 0 ? <p className="text-meta text-faint">{t('chat.noMatch', { q: filter.trim() })}</p> : (
            <ul className="grid gap-0.5">
              {rows.map((c) => (
                <li key={c.id} className={cn('group relative flex items-start gap-1 rounded-md transition-colors duration-(--motion-fast)', c.id === current ? 'bg-selected' : 'hover:bg-sunken')}>
                  <button type="button" onClick={() => { select(c.id); close() }} aria-current={c.id === current ? 'page' : undefined} className="grid min-w-0 flex-1 gap-0.5 rounded-md px-2 py-1.5 text-left focus-visible:outline-2 focus-visible:outline-accent">
                    <span className={cn('truncate text-sm text-ink', c.id === current && 'font-medium')} title={c.title}>{c.title}</span>
                    <span className="text-caption text-faint">{t('chat.meta', { count: c.turns, time: fmtRelative(c.updated_at) })}</span>
                  </button>
                  {/* An icon, so the title keeps the width; shown on hover or focus where a pointer can hover, always on touch screens */}
                  {canAsk ? <Button size="icon" variant="ghost" className="mt-0.5 shrink-0 text-faint hover:text-danger [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-hover:opacity-100 [@media(hover:hover)]:focus-visible:opacity-100" aria-label={t('chat.removeNamed', { title: c.title })} title={t('chat.remove')} onClick={() => setDel(c)}><Trash2 aria-hidden className="size-4" /></Button> : null}
                </li>
              ))}
            </ul>
          )}
      </QueryState>
      <p className="text-caption text-faint">{t('chat.kept', { n: 50 })}</p>
      {del ? <RemoveDialog c={del} onClose={() => setDel(null)} onRemoved={() => { if (del.id === current) select(null) }} /> : null}
    </nav>
  )
}

function RemoveDialog({ c, onClose, onRemoved }: { c: Conversation; onClose: () => void; onRemoved: () => void }) {
  const { t } = useTranslation('ai')
  const remove = useDeleteConversation()
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose() }}>
      <DialogContent title={t('chat.removeTitle')} description={t('chat.removeBody', { title: c.title, count: c.turns })}>
        <ActionError error={remove.error} />
        <DialogFooter>
          <DialogClose asChild><Button>{t('common:cancel')}</Button></DialogClose>
          <Button variant="danger" busy={remove.isPending} busyLabel={t('common:busy.removing')} onClick={() => remove.mutate(c.id, { onSuccess: () => { onRemoved(); onClose(); toast.success(t('chat.removed')) } })}>{t('chat.removeConfirm')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
