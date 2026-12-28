import { useModuleEnabled } from '@/lib/modules'
import { useLogCheck } from '@/features/ai/api'
import { storyOf } from './access'
import type { IncidentDetail } from './types'

/** The AI check of an incident's story, read once for the line under the title and the block; nothing is asked while the AI module
 *  is off. */
export function useAiCheck(d: IncidentDetail) {
  const story = storyOf(d.incident)
  const on = useModuleEnabled('ai') === true && !!story
  return { on, story, q: useLogCheck(story, on) }
}
export type AiCheckRead = ReturnType<typeof useAiCheck>
