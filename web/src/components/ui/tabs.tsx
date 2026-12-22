import { useCallback, type ComponentProps } from 'react'
import { Tabs as TabsPrimitive } from 'radix-ui'
import { cn } from '@/lib/utils'
import { useSlide } from './slide'

export const Tabs = TabsPrimitive.Root

export function TabsList({ className, ref, ...props }: ComponentProps<typeof TabsPrimitive.List>) {
  const slide = useSlide<HTMLDivElement>('::after')
  const both = useCallback((el: HTMLDivElement | null) => {
    slide.current = el
    if (typeof ref === 'function') return ref(el)
    if (ref) ref.current = el
  }, [ref, slide])
  return <TabsPrimitive.List ref={both} className={cn('flex gap-2 border-b border-rule', className)} {...props} />
}

/** The open tab is shown by its underline only, which slides over from the tab open before (useSlide). It is a border, not a background, so
 *  forced colours keep it. Radix moves focus to a clicked tab by script, which the browser draws as a keyboard
 *  focus ring: a tab clicked with a pointer is marked (`data-pointer`) until it loses focus and draws no ring, so a click never boxes
 *  one tab while the others show an underline; arrow keys and Tab still show the ring. */
export function TabsTrigger({ className, onPointerDown, onBlur, ...props }: ComponentProps<typeof TabsPrimitive.Trigger>) {
  return (
    <TabsPrimitive.Trigger
      className={cn('relative -mb-px border-b-2 border-transparent px-2.5 py-2.5 text-sm font-medium text-faint transition-colors duration-100 hover:text-ink after:pointer-events-none after:absolute after:inset-x-0 after:-bottom-0.5 after:border-accent-vivid data-[state=active]:text-ink data-[state=active]:after:border-b-2 data-pointer:outline-none', className)}
      onPointerDown={(e) => { e.currentTarget.dataset.pointer = ''; onPointerDown?.(e) }}
      onBlur={(e) => { delete e.currentTarget.dataset.pointer; onBlur?.(e) }}
      {...props}
    />
  )
}

export function TabsContent({ className, ...props }: ComponentProps<typeof TabsPrimitive.Content>) {
  return <TabsPrimitive.Content className={cn('pt-4', className)} {...props} />
}
