// The demo build's layer over the sample API (src/mocks): a fresh copy of the sample data on every visit, signed in as the sample
// administrator, and read-only. Loaded only when VITE_DEMO=on, inside main.tsx's mock branch, so a release build never carries it.
import type { SetupWorker } from 'msw/browser'
import { http } from 'msw'
import { API, fail } from '@/mocks/http'
import { resetMockDb, setDataMode } from '@/mocks/db'
import { modulesStore, orgStore, sessionStore } from '@/mocks/stores'
import { setRunningRelease } from '@/features/core/mocks'
import { notOffered } from '@/lib/v1'
import { DEMO_READ_ONLY } from './demo'

/** Requests that only compute an answer from the data and change nothing, so the demo lets them through. Everything else that is
 *  not a GET is refused with DEMO_READ_ONLY. Signing in and out with the sample accounts is allowed: it only changes who is signed
 *  in, in this browser tab. A request missing here is refused with the demo's sentence, never a broken page. */
export const READS: readonly RegExp[] = [
  /^\/auth\/login$/,
  /^\/auth\/logout$/,
  /^\/schedules\/preview$/,
  /^\/scanning\/safety\/estimate$/,
  /^\/findings\/mitigation-ports$/,
  /^\/response\/rules\/simulate$/,
  /^\/feeds\/parse-test$/,
  /^\/ai\/ask$/,
  /^\/ai\/cve\/[^/]+\/explain$/,
]

export const DEMO_MESSAGE = 'This is a read-only demo with sample data, so nothing can be changed here. Install Vedette on your own machine to scan your network, act on findings and change settings.'

/** True when a request may run in the demo: a read, or one of READS. */
export function demoAllows(method: string, url: string): boolean {
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true
  const path = new URL(url).pathname.replace(/^.*?\/api\/v1(?=\/)/, '')
  return READS.some((r) => r.test(path))
}

/** Answers 403 DEMO_READ_ONLY to a request that would change something; returns nothing for the others, which fall through to
 *  the sample handlers. */
export const demoHandlers = [
  http.all(`${API}/*`, ({ request }) => (demoAllows(request.method, request.url) ? undefined : fail(403, DEMO_READ_ONLY, DEMO_MESSAGE))),
]

/** A release version as the demo workflow passes it (the tag without its v); anything else keeps the sample's own. */
const RELEASE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$/

/** The sample data as a fresh box of this release has it: set up and signed in as the sample administrator (what the sample-data
 *  choice of the preview's setup wizard does), with dates counted from today, the release the demo was built from as the running
 *  version, and every module this release does not offer turned off, as on a fresh install, so the demo never shows one. */
export function demoData(version: string | undefined = import.meta.env.VITE_DEMO_VERSION) {
  resetMockDb()
  setDataMode('sample')
  orgStore.update((o) => ({ ...o, setup_complete: true }))
  sessionStore.set({ userId: 'u-admin' })
  modulesStore.update((ms) => ms.map((m) => (notOffered(m.id) ? { ...m, enabled: false, enabled_at: null } : m)))
  if (version && RELEASE.test(version)) setRunningRelease(version)
}

/** Every visit starts from the original sample data (demoData) and is read-only. */
export function prepareDemo(worker: SetupWorker) {
  demoData()
  worker.use(...demoHandlers)
}
