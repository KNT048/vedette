import { describe, expect, it } from 'vitest'
import type { HttpHandler } from 'msw'
import { api, ApiError } from '@/lib/api'
import { handlers } from '@/mocks/handlers'
import { handlerApiPath } from '@/mocks/realFilter'
import { server } from '@/test/server'
import type { UpdatesState } from '@/features/core/types'
import type { ModuleId } from '@/lib/modules'
import { notOffered } from '@/lib/v1'
import { DEMO_READ_ONLY } from './demo'
import { demoAllows, demoData, demoHandlers, READS } from './mocks'

const at = (path: string) => `https://knt048.github.io/api/v1${path}`

describe('the read-only demo', () => {
  it('lets reads, signing in and out and the listed computations through, and nothing else', () => {
    expect(demoAllows('GET', at('/findings/overview'))).toBe(true)
    expect(demoAllows('POST', at('/auth/login'))).toBe(true)
    expect(demoAllows('POST', at('/ai/cve/CVE-2024-3400/explain'))).toBe(true)
    expect(demoAllows('PUT', at('/core/general'))).toBe(false)
    expect(demoAllows('PATCH', at('/inventory/devices/a-fw01'))).toBe(false)
    expect(demoAllows('DELETE', at('/core/connections/c1'))).toBe(false)
    expect(demoAllows('POST', at('/findings/f1/verify'))).toBe(false)
    expect(demoAllows('POST', at('/core/data/delete-all'))).toBe(false)
  })

  // A request renamed in the API must not leave a dead entry here while the new name is refused.
  it('names only requests the sample API answers', () => {
    const posts = (handlers as HttpHandler[]).filter((h) => h.info.method === 'POST').map(handlerApiPath)
    for (const r of READS) expect(posts.some((p) => r.test(p)), String(r)).toBe(true)
  })

  it('answers a write with its own sentence, which the interface shows as the error', async () => {
    server.use(...demoHandlers)
    const err = await api.put('/core/general', { name: 'Renamed', timezone: 'UTC' }).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(err).toMatchObject({ status: 403, code: DEMO_READ_ONLY, message: expect.stringContaining('read-only demo') })
    await api.post('/auth/logout') // refused would throw
  })
})

describe('the demo data', () => {
  it('runs the release the demo was built from, with no older release offered or on record', async () => {
    demoData('1.2.2')
    const u = await api.get<UpdatesState>('/core/updates')
    expect(u.components.find((c) => c.id === 'software')).toMatchObject({ version: '1.2.2', previous: null })
    expect(u.components.find((c) => c.id === 'host')?.version).toBe('1.2.2')
    expect(u.available.filter((a) => a.component === 'software')).toEqual([])
    expect(u.history.filter((h) => h.component === 'software' || h.component === 'host')).toEqual([])
  })

  it('keeps the sample release when the build gives no release version', async () => {
    demoData('main')
    const u = await api.get<UpdatesState>('/core/updates')
    expect(u.components.find((c) => c.id === 'software')?.version).not.toBe('main')
  })

  // A fresh box never shows a module its release does not offer; the sample data has one on to show how a box that had it reads.
  it('turns off every module the release does not offer, as on a fresh install', async () => {
    demoData('1.2.2')
    const { modules } = await api.get<{ modules: { id: ModuleId; enabled: boolean }[] }>('/modules')
    const hidden = modules.filter((m) => notOffered(m.id))
    expect(hidden.map((m) => m.id)).toContain('response')
    expect(hidden.filter((m) => m.enabled)).toEqual([])
    expect(modules.find((m) => m.id === 'findings')?.enabled).toBe(true)
  })
})
