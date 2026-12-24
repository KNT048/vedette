import type { StateTone } from '@/components/common/StateDot'
import type { HealthProblem } from './types'

// What the System log and System health share, so that the two pages say the same about the same problem.

export const HEALTH_LEVELS = ['critical', 'high', 'medium', 'low'] as const
export const HEALTH_AREAS = ['box', 'backup', 'updates', 'threat_data', 'sensors', 'logs', 'traps', 'scanning', 'exposure', 'agents', 'notifications', 'ai', 'response', 'accounts'] as const

export const levelTone = (level: HealthProblem['level']): StateTone => (level === 'critical' || level === 'high' ? 'danger' : level === 'medium' ? 'warn' : 'off')

/** The System health row that stands for a condition; undefined: the condition gets a row of its own. */
export function healthRowOf(code: string): string | undefined {
  const [group] = code.split('.')
  switch (group) {
    case 'update': case 'release': return 'vedette'
    case 'os': return 'os'
    case 'backup': case 'restore': return 'backup'
    case 'threatdata': case 'feed': return 'feeds'
    case 'matching': return 'match'
    case 'sensor': case 'mirror': return 'sensor'
    case 'disk': case 'storage': return 'disk'
  }
  return undefined
}
