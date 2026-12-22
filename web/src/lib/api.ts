// The only API client of the SPA. M1: MSW answers (src/mocks); M2: the Go backend with the same contract.
import i18n from './i18n'

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  /** An extra field in the response's `error` (for example `missing` when turning on a module with missing dependencies). */
  readonly details: Record<string, unknown>
  constructor(status: number, code: string, message: string, details: Record<string, unknown> = {}) {
    super(message)
    this.status = status
    this.code = code
    this.details = details
  }
}

/** A failure the box sent without its own sentence (a proxy's 502, a restart's 503): what it means for the person, with the code
 *  for support, never a bare "HTTP 502". */
export function statusText(status: number): string {
  if (status === 401) return i18n.t('common:error.unauthenticated')
  if (status === 403) return i18n.t('common:error.forbidden')
  if (status === 404) return i18n.t('common:error.notFound')
  if (status === 413) return i18n.t('common:error.tooLarge', { status })
  if (status === 502 || status === 503 || status === 504) return i18n.t('common:error.noAnswer', { status })
  if (status >= 500) return i18n.t('common:error.server', { status })
  return i18n.t('common:error.refused', { status })
}

/** The box answers 503 findings_preparing while it computes the findings lists for the first time after a start (S-MIT-1): not an
 *  error, a short wait it says how far along it is (PreparingState). */
export const isPreparing = (error: unknown): error is ApiError => error instanceof ApiError && error.code === 'findings_preparing'

/** The product is English only; the header is still sent so the server produces text in the right language. */
const lang = () => 'en'

/** Double-submit CSRF (API_CONVENTIONS 7.2): the server sets cookie `__Host-vedette_csrf`, state-changing calls echo it in a header. The mock ignores it. */
const CSRF_COOKIE = /(?:^|;\s*)__Host-vedette_csrf=([^;]*)/
function csrfToken(): string | null {
  const m = document.cookie.match(CSRF_COOKIE)
  return m ? decodeURIComponent(m[1]!) : null
}

/** The box sets and clears this readable cookie together with the HttpOnly session cookie (core/auth Cookies, ClearCookies),
 *  so without it nobody is signed in on this browser. */
export const hasSessionCookie = (): boolean => CSRF_COOKIE.test(document.cookie)

async function request<T>(method: string, path: string, body?: unknown, file?: { blob: Blob; headers: Record<string, string> }, signal?: AbortSignal): Promise<T> {
  const csrf = method === 'GET' ? null : csrfToken()
  const res = await fetch(`${location.origin}/api/v1${path}`, {
    method,
    signal,
    credentials: 'same-origin',
    headers: {
      Accept: 'application/json', 'Accept-Language': lang(), ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
      ...(file ? { 'Content-Type': 'application/octet-stream', ...file.headers } : body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    body: file ? file.blob : body === undefined ? undefined : JSON.stringify(body),
  })
  if (res.status === 204) return undefined as T
  const data: unknown = await res.json().catch(() => null)
  if (!res.ok) {
    const err = (data as { error?: { code?: string; message?: string } & Record<string, unknown> } | null)?.error
    const { code, message, ...details } = err ?? {}
    throw new ApiError(res.status, code ?? 'http_error', message || statusText(res.status), details)
  }
  return data as T
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  /** `signal` gives the request up: the box sees the connection close and stops what it can (a question to the AI). */
  post: <T>(path: string, body?: unknown, opts?: { signal?: AbortSignal }) => request<T>('POST', path, body ?? {}, undefined, opts?.signal),
  put: <T>(path: string, body: unknown) => request<T>('PUT', path, body),
  patch: <T>(path: string, body: unknown) => request<T>('PATCH', path, body),
  del: <T>(path: string) => request<T>('DELETE', path),
  /** POST a file as the body itself (`application/octet-stream`), with headers the operation reads. */
  upload: <T>(path: string, blob: Blob, headers: Record<string, string> = {}) => request<T>('POST', path, undefined, { blob, headers }),
}

/** File name the box sends in Content-Disposition (plain `filename=` or RFC 5987 `filename*=`), cleaned of path parts and control characters; `fallback` when absent or empty. */
export function dispositionName(header: string | null, fallback: string): string {
  const clean = (v: string) => {
    // eslint-disable-next-line no-control-regex
    const base = v.replace(/[\u0000-\u001f\u007f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '').split(/[\\/]/).pop()?.trim() ?? ''
    return base && base !== '.' && base !== '..' ? base : ''
  }
  if (!header) return fallback
  const star = /filename\*\s*=\s*(?:[^']*)'[^']*'("?)([^";]*)\1/i.exec(header)
  if (star?.[2]) {
    let v = star[2]
    try { v = decodeURIComponent(v) } catch { /* keep as sent */ }
    const n = clean(v)
    if (n) return n
  }
  const plain = /filename\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^";]*))/i.exec(header)
  const n = clean((plain?.[1]?.replace(/\\(["\\])/g, '$1') ?? plain?.[2] ?? ''))
  return n || fallback
}

/** Download a file (CSV/JSON/rule pack) from the mock or real API without leaving the browser. File name: sent by the box (Content-Disposition), otherwise `filename`. */
export async function download(path: string, filename: string, body?: unknown) {
  // With a body it is a POST (a download behind a password, like the decryption key): JSON and the CSRF header as every POST.
  const csrf = body === undefined ? null : csrfToken()
  const res = await fetch(`${location.origin}/api/v1${path}`, body === undefined ? { credentials: 'same-origin' } : {
    method: 'POST', credentials: 'same-origin', body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', 'Accept-Language': lang(), ...(csrf ? { 'X-CSRF-Token': csrf } : {}) },
  })
  if (!res.ok) {
    // The box's own sentence (error.message of the JSON body) when it sent one, not just the status.
    const data: unknown = await res.json().catch(() => null)
    const err = (data as { error?: { code?: string; message?: string } } | null)?.error
    throw new ApiError(res.status, err?.code ?? 'download_failed', err?.message || statusText(res.status))
  }
  const name = dispositionName(res.headers.get('Content-Disposition'), filename)
  const blob = await res.blob()
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
  return name
}
