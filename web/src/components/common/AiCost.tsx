import { Sparkles } from 'lucide-react'
import { useTranslation } from 'react-i18next'

/**
 * The one mark of an action that spends the customer's AI tokens (a call to their own AI profile): a sparkle before the label with
 * "Uses AI tokens from your AI profile" on hover. A <Button ai> draws it and gives the same words to a screen reader as the button's
 * description, so its name stays its label. Words never name money: the provider bills the customer, Vedette does not.
 * Guard: src/test/aiCostGuard.test.ts.
 */
export function AiCost() {
  const { t } = useTranslation()
  return <span className="inline-flex" title={t('ai.cost')} data-ai-cost=""><Sparkles aria-hidden /></span>
}
