import { Sparkles } from 'lucide-react'

/**
 * The one mark of an action that spends the customer's AI tokens (a call to their own AI profile): a sparkle before the label. A
 * <Button ai> draws it and puts "Uses AI tokens from your AI profile" in its title, which a screen reader reads as the button's
 * description: its name and its text stay its label. Words never name money: the provider bills the customer, Vedette does not.
 * Guard: src/test/aiCostGuard.test.ts.
 */
export function AiCost() {
  // no title of its own: the button's title (its lock reason and the mark's words) shows wherever the pointer is on it
  return <span className="inline-flex" data-ai-cost=""><Sparkles aria-hidden /></span>
}
