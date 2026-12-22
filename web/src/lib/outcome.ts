// One shape of "what came of it" for a person's write that changes what findings reads of a device (a corrected OS or version,
// software added or removed, a product confirmed or rejected, a question answered): the server matches the device again in the
// request and answers with what changed (core/outcome). Shared by the inventory and findings contracts.
import { z } from 'zod'

export const OUTCOME_STATES = ['settled', 'pending', 'failed', 'findings_off', 'unknown'] as const

const cves = z.object({
  count: z.number().int().min(0).describe('How many (device, CVE): a CVE counts once per device, whatever number of its findings changed (one per software line); a finding folded into another row of its CVE is no change, and a device merged into another counts its CVEs on the devices left'),
  cves: z.array(z.string()).max(5).describe('The first CVE ids of them (at most 5); count says how many in all'),
})

export const Outcome = z.object({
  state: z.enum(OUTCOME_STATES).describe('settled: every device was matched again; the counts are the result. pending: a match still ran when the request\'s wait (1.5 s) ended; it goes on, and GET /findings/outcome with since and follow.after reads the result (the counts are what changed so far). failed: a match failed (failed_why); the write is saved and the hourly match pass matches the device. findings_off: the findings module is off; the write is saved and nothing was matched. unknown: read later, nothing shows whether the device was matched since the write (the box restarted while it was matched); the hourly match pass matches it. failed with follow: one device failed while another still matches'),
  since: z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/).describe('When the write started, UTC to the millisecond (send it back as `since` as it is): the counts are the changes of the devices\' findings and questions from then on'),
  devices: z.array(z.string()).describe('The devices matched again (or to be)'),
  opened: cves.describe('New findings'),
  closed: cves.describe('Findings that closed: patched, not relevant or a false positive, by Vedette (the data no longer detects them) or by the write'),
  handled: cves.describe('Findings now handled as accepted risk or mitigated: the device is still affected, so they are not closed'),
  reopened: cves.describe('Handled findings that opened again'),
  questions: z.object({
    open: z.number().int().min(0).describe('Questions waiting for a person on the devices now'),
    added: z.number().int().min(0).describe('Questions the change added (asked for the first time); read later (GET /findings/outcome), the questions asked since then, new or again'),
    removed: z.number().int().min(0).nullable().describe('Questions no longer asked (decided, answered, or their software gone); null when not known (read later: a question that went leaves no row)'),
    asked_again: z.number().int().min(0).describe('Questions a person had answered that are asked again (the answer no longer applies)'),
    reason: z.string().describe('What the added or asked-again questions mostly ask, in words ("which platform the device runs"); with none added, what the open ones mostly ask; empty when none'),
  }),
  other_changes: z.boolean().describe('Something else changed the devices\' software since `since` (a sensor, an agent or another person): the counts include more than this write'),
  unchanged_why: z.string().optional().describe('Nothing changed: why, in words (for example "Vedette matched the device again with the change; no finding or question changed.")'),
  failed_why: z.string().optional().describe('state failed: why, in words'),
  follow: z.object({
    after: z.number().int().describe('The event log position when the write was done: send it as `after` to GET /findings/outcome'),
    other_changes: z.boolean().describe('The answer already includes other changes the later read cannot see (old news the reader matches, a match that ran then): send it as `others`'),
  }).optional().describe('state pending: how to read the result later'),
}).meta({ id: 'Outcome' })
export type Outcome = z.infer<typeof Outcome>

/** The optional `outcome` member of a write's answer: absent from an older server or when the module that matches is not built. */
export const withOutcome = { outcome: Outcome.optional().describe('What came of the write for the findings of the devices it changed') }
