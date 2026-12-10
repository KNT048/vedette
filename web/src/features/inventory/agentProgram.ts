// What reports on a machine enrolled with this box's osquery endpoints (agent-intake #1746): osquery itself, or the Vedette package
// reporter the install script puts where osquery does not run. An outdated reporter cannot be asked to report now; running the install
// command on the machine again updates it. One sentence says so everywhere ("Update needed", the disabled ask, the 409 answer). The
// words are in common: the finding page reads them too, and a helper reads only the bundled namespaces.
import i18n from '@/lib/i18n'
import { ApiError } from '@/lib/api'
import { errorText } from '@/lib/errorText'
import type { AgentNode } from './types'

/** The program by its name: "osquery" or "Vedette reporter", never the raw value. */
export const programLabel = (p: AgentNode['program']) => i18n.t(`common:agentProgram.${p}`)

/** Why an outdated reporter cannot be asked, and what to do: the same words as the disabled ask and the 409 reporter_outdated answer. */
export const outdatedText = () => i18n.t('common:agentProgram.outdated')

/** The failure of "Ask the agent now" in words: an outdated reporter says the one sentence above, any other the box's own sentence. */
export const askErrorText = (e: unknown) => (e instanceof ApiError && e.code === 'reporter_outdated' ? outdatedText() : errorText(e))

/** The troubleshooting commands of a reporter (Linux only): what its last run did, run it now (the full report goes at once), and
 *  whether the machine reaches the box (curl: the reporter needs it; a shell without bash, busybox, has no /dev/tcp). */
export const REPORTER_COMMANDS = {
  check: 'cat /var/lib/vedette-reporter/last-run',
  restart: '/usr/local/sbin/vedette-reporter --now',
  reach: (h: string, p: string) => `curl -fsSk https://${h}:${p}/api/v1/intake/ca.pem -o /dev/null && echo reachable`,
} as const
