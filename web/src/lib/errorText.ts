// The one way a failure becomes words on screen (a toast, a dialog's footer, a field's error): the box's own sentence when it sent
// one; a sentence a person can act on when the request never reached the box ("Failed to fetch", "Load failed"); a plain sentence
// for a program error, never its internals.
import i18n from './i18n'
import { ApiError } from './api'

/** What each browser throws when a request never reached the box: Chrome, Firefox, Safari (and Node's fetch, which tests run on). */
const NETWORK = /failed to fetch|fetch failed|networkerror|load failed|network request failed/i

/** A request that never reached the box: the network dropped, the box is off or restarting. */
export const isNetworkError = (e: unknown): boolean => e instanceof TypeError && NETWORK.test(e.message)

export function errorText(e: unknown): string {
  if (e instanceof ApiError) return e.message || i18n.t('common:error.unknown')
  if (isNetworkError(e)) return i18n.t('common:error.network')
  // A plain Error carries a sentence the app wrote itself (a check before sending); any other kind is a program error.
  if (e instanceof Error) return e.constructor === Error && e.message ? e.message : i18n.t('common:error.unknown')
  return typeof e === 'string' && e ? e : i18n.t('common:error.unknown')
}
