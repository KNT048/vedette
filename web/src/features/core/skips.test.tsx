// A prompt that can no longer be skipped shows again, even when the list of skipped prompts is already cached.
import { describe, expect, it } from 'vitest'
import { renderHook } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { useSkipped } from './skips'

describe('useSkipped', () => {
  it('ignores a cached skip while the prompt is not skippable', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { staleTime: Infinity } } })
    qc.setQueryData(['core', 'skips'], { keys: ['os_upgrade:X'] })
    const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    expect(renderHook(() => useSkipped('os_upgrade:X', true), { wrapper }).result.current.skipped).toBe(true)
    expect(renderHook(() => useSkipped('os_upgrade:X', false), { wrapper }).result.current.skipped).toBe(false)
  })
})
