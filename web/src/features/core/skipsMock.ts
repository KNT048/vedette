// Mock API: the optional prompts an administrator skipped (POST/GET /core/skips), as the box keeps them.
import { http, HttpResponse } from 'msw'
import { API, audit, body, fail, guard } from '@/mocks/http'
import { collection } from '@/mocks/db'

const store = collection<string[]>('core_skips', () => [], () => [])
const KEY = /^(alert_channel|os_upgrade:[A-Za-z0-9 ().,_-]{1,80}|ai_budget:[A-Za-z0-9_-]{1,64}:\d{4}-\d{2}-\d{2})$/

export const skipHandlers = [
  http.get(`${API}/core/skips`, () => guard('viewer') ?? HttpResponse.json({ keys: store.get() })),
  http.post(`${API}/core/skips`, async ({ request }) => {
    const denied = guard('admin'); if (denied) return denied
    const b = await body<{ key: string; skip: boolean }>(request)
    if (!KEY.test(b.key ?? '')) return fail(400, 'invalid_key', 'This prompt cannot be skipped.')
    const keys = store.get()
    if (keys.includes(b.key!) !== b.skip) {
      store.set(b.skip ? [...keys, b.key!].sort() : keys.filter((k) => k !== b.key))
      audit(b.skip ? 'core.notice_skipped' : 'core.notice_unskipped', b.key!, '')
    }
    return HttpResponse.json({ keys: store.get() })
  }),
]
