// The one way a failure becomes words on screen (a toast, a dialog's footer, a field's error): the box's own sentence when it sent
// one (ApiError), a sentence the app wrote for the person (UserError), a sentence a person can act on when the request never reached
// the box ("Failed to fetch", "Load failed"); a plain sentence for anything else (a program error), never its internals.
import i18n from './i18n'
import { ApiError } from './api'

/** What each browser throws when a request never reached the box: Chrome, Firefox, Safari (and Node's fetch, which tests run on). */
const NETWORK = /failed to fetch|fetch failed|networkerror|load failed|network request failed/i

/** A request that never reached the box: the network dropped, the box is off or restarting. */
export const isNetworkError = (e: unknown): boolean => e instanceof TypeError && NETWORK.test(e.message)

/** A failure the app explains in its own words, for the person (a check before sending, a file that could not be read). Any other
 *  Error is a program's and never shows its message. */
export class UserError extends Error {}

export function errorText(e: unknown): string {
  if ((e instanceof ApiError || e instanceof UserError) && e.message) return e.message
  if (isNetworkError(e)) return i18n.t('common:error.network')
  return typeof e === 'string' && e ? e : i18n.t('common:error.unknown')
}
