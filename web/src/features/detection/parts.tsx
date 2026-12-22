import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import type { Alert, DeviceRef } from './types'

export function DeviceLink({ device, ip }: { device: DeviceRef | null; ip: string }) {
  return device ? <Link to={`/devices/${device.id}`} onClick={(e) => e.stopPropagation()} className="link">{device.name}</Link> : <span>{ip}</span>
}

/** "source → destination:port", a device by name when the inventory has the address. `plain`: names only, no links (the page
 *  links each device on its own line already). */
export function AlertLine({ a, plain, nowrap }: { a: Alert; plain?: boolean; nowrap?: boolean }) {
  const end = (device: Alert['src_device'], ip: string) => (plain ? <span>{device?.name ?? ip}</span> : <DeviceLink device={device} ip={ip} />)
  return (
    <span className={`inline-flex items-baseline gap-x-1 text-meta ${nowrap ? 'whitespace-nowrap' : 'flex-wrap'}`}>
      {end(a.src_device, a.src_ip)}
      <span aria-hidden>→</span>
      {end(a.dst_device, a.dst_ip)}
      {a.dst_port !== null ? <span className="text-muted">{`:${a.dst_port}${a.proto ? `/${a.proto}` : ''}`}</span> : a.proto ? <span className="text-muted">{`/${a.proto}`}</span> : null}
    </span>
  )
}

/** What a sensor raised on each of the last 7 days, oldest first: one bar a day against the busiest one, a day without any as a stub.
 *  The last bar (the last 24 hours) is the strong one. Read by hover (each day's title) and, in words, by a screen reader. */
export function DayBars({ values, name }: { values: number[]; name: string }) {
  const { t } = useTranslation('detection')
  const max = Math.max(1, ...values)
  const day = (i: number) => t('bars.day', { count: values[i], when: i === values.length - 1 ? t('bars.today') : t('bars.ago', { count: values.length - 1 - i }) })
  return (
    <div role="img" aria-label={t('bars.label', { name, days: values.map((_, i) => day(i)).join('; ') })} className="flex h-11 min-w-24 max-w-52 flex-1 items-end gap-1">
      {values.map((v, i) => (
        <span key={i} title={day(i)} className="flex h-full flex-1 items-end">
          <i className={cn('block w-full rounded-xs', v === 0 ? 'h-0.5 bg-rule-strong' : i === values.length - 1 ? 'min-h-1 bg-accent-vivid' : 'min-h-1 bg-accent-vivid/50')} style={v ? { height: `${(v / max) * 100}%` } : undefined} />
        </span>
      ))}
    </div>
  )
}
