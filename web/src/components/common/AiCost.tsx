import { Sparkles } from 'lucide-react'
import { useTranslation } from 'react-i18next'

/**
 * The one mark of an action that spends the customer's AI tokens (a call to their own AI profile): a sparkle before the label,
 * "Uses AI tokens" on hover, and the same words for a screen reader after the label. A <Button ai> draws it; anything else that
 * starts an AI call (a menu item, a link) puts <AiCost /> before its label and <AiCostNote /> after it. Words never name money:
 * the provider bills the customer, Vedette does not. Guard: src/test/aiCostGuard.test.ts.
 */
export function AiCost() {
  const { t } = useTranslation()
  return <span className="inline-flex" title={t('ai.cost')} data-ai-cost=""><Sparkles aria-hidden /></span>
}

/** The words of the mark for a screen reader, read after the action's label ("Ask, uses AI tokens"). */
export function AiCostNote() {
  const { t } = useTranslation()
  return <span className="sr-only">{t('ai.costNote')}</span>
}
