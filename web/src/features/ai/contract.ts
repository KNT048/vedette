// API contract of the ai module. UI types are derived from the schema here (types.ts).
import { z } from 'zod'
import { defineEndpoints } from '@/lib/contract'

export const AiTier = z.enum(['min', 'med', 'max'])
const iso = z.iso.datetime()
const Tokens = z.object({ input: z.number().int(), output: z.number().int() })
const Citation = z.object({ title: z.string(), url: z.string().optional() })

export const AiJob = z.enum(['explain-finding', 'mitigation-config', 'cve-news', 'log-digest', 'log-investigate', 'ask-my-data', 'weekly-report', 'pdpl-assessment', 'translate-advisory', 'response-plan', 'research-cves'])
export const ProfileKind = z.enum(['anthropic', 'openai', 'gemini', 'openai-compatible', 'custom'])
export const ApiStyle = z.enum(['openai', 'anthropic', 'gemini']).describe('openai = Chat Completions, anthropic = Messages, gemini = generateContent')
export const Location = z.enum(['internal', 'cloud']).describe('internal = runs inside the company network, data never leaves it; cloud = cloud provider')
export const AiProfile = z.object({
  id: z.string(), name: z.string(), kind: ProfileKind, api_style: ApiStyle, base_url: z.string(), model: z.string(),
  key_last4: z.string().nullable().describe('Last 4 characters of the key; the full key is never returned (SYS-4). null = no key yet (valid for internal profiles)'),
  key_lost: z.boolean().describe('A key is saved but this box cannot open it (a backup restored without its decryption key, or the box key changed, #847). The profile is not usable and is never called; Test and Edit without a new key answer 409 secret_lost. Enter the key again in Edit, or delete the profile'),
  location: Location, monthly_budget: z.number().int().nullable().describe("The profile's own monthly token limit; when used up, its jobs switch to the fallback profile or stop with 429 budget_reached, whatever the box's budget. null = no own limit: the box's budget alone, or only the provider's limits when the box is unlimited"),
  usable: z.boolean(), used_month: z.number().int().describe('Tokens this profile used this calendar month (box time zone)'),
  last_test: z.object({ at: iso, ok: z.boolean(), detail: z.string().describe("On failure the box's own sentence, which may name the server's host but never the key or the provider's raw text; empty on success") }).nullable()
    .describe('Last connection test of the profile as saved (S-AI-1). null = not tested since it was added or its address, model, key or place changed. A test the same admin ran in the Add or Edit dialog of exactly the settings saved (within 15 minutes) counts; the request cannot carry one'),
  health: z.object({
    calls: z.number().int().min(0).describe('Requests the profile got in the last 24 hours since the box started (connection tests, refusals, cancelled and never-sent calls left out)'),
    failed: z.number().int().min(0).describe('Of them, requests the provider failed: an error, a timeout, an answer that could not be read'),
    last_ok: iso.nullable().describe('When its last call answered; null when none did in the 24 hours'),
    last_failure: z.object({ at: iso, reason: z.string().describe("The box's own sentence for the failure (the activity log's), never the key") }).nullable()
      .describe('Its last failed call; null when none failed'),
  }).nullable().describe("What the profile's real requests did in the last 24 hours (since the box started), counted per request so a primary that fails before its fallback answers counts: a profile can pass its connection test and still fail real calls (a gateway that cuts a long answer). Only GET /ai/profiles fills it; null when it got no request, or in the answer of a write"),
})
export const ProfileInput = z.object({
  id: z.string().optional().describe('Present when editing or testing a saved profile: leave the key blank to keep the old key, only while the provider type and the server address (scheme, host and port) stay the same; another address needs the key entered again'),
  name: z.string().min(1).max(40), kind: ProfileKind, api_style: ApiStyle, base_url: z.string(), model: z.string(),
  api_key: z.string().optional(), location: Location, monthly_budget: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER).nullable().optional().describe("The profile's own monthly limit, any whole number of tokens; null or missing = none"),
})
export const TestInput = ProfileInput.omit({ monthly_budget: true, name: true }).extend({ name: z.string().optional(), monthly_budget: z.number().int().optional() })
export const ModelsInput = ProfileInput.pick({ id: true, kind: true, api_style: true, base_url: true, api_key: true, location: true })
export const ModelsResult = z.object({ models: z.array(z.string()).describe('Model ids the provider lists, clean, sorted, at most 300; the box asked the provider and kept only ids') })
export const TestResult = z.object({ ok: z.literal(true), latency_ms: z.number(), tokens_in: z.number(), tokens_out: z.number(), capabilities: z.object({ tools: z.boolean(), structured: z.boolean() }) })
const Slot = z.object({ primary: z.string().nullable(), fallback: z.string().nullable() })
export const Assignments = z.object({ internal_only: z.boolean().describe('On: jobs that send logs/device data may only be assigned internal profiles'), jobs: z.record(AiJob, Slot) })
export const ResearchMode = z.enum(['economy', 'balanced', 'thorough']).describe('How the research of a CVE Vedette cannot decide escalates: economy = the quick profile only; balanced (default) = the quick profile, then the strong profile (the job\'s fallback) when the quick answer is unsure, of low confidence, or rests on a quote the box could not find; thorough = the strong profile only')
export const ResearchEstimate = z.object({
  tokens: z.number().int().min(0).describe('Tokens per CVE'),
  measured: z.boolean().describe('true: the average of this box\'s own researches; false: the figure of a trial on real office software, until the box has researched enough'),
})
export const AiConfigView = z.object({
  configured: z.boolean().describe('At least one usable profile exists'), tier: AiTier, monthly_budget: z.number().int().nullable().describe('Shared monthly token budget, summed across all profiles: warning at 80 %, every AI job stops at 100 % until it renews or is raised. null = unlimited: nothing is stopped or warned by it, only the providers\' own limits apply; tokens are still counted'),
  month_used: z.number().int().describe('Tokens used this calendar month by all profiles'), renews_on: z.string().describe('Local date (YYYY-MM-DD) the monthly budgets start again'), redact_pii: z.boolean(),
  tier_estimates: z.record(AiTier, z.number().nullable()).describe('Estimated tokens/day per tier (no money). null = depends on alert count'),
  jobs_ready: z.record(AiJob, z.boolean()).describe('Which jobs have a usable, permitted profile'),
  auto_read: z.boolean().describe('After each match pass the AI reads the vendor advisories of possible findings by itself (exploited first, then CVSS), sending only public data; off: only a person\'s "Check with AI" reads them'),
  daily_reads: z.number().int().min(1).max(5000).describe('The automatic reading\'s AI calls a day (default 300); it also stops with scheduled jobs at 80 % of the monthly budget'),
  reads_today: z.number().int().min(0).describe('The automatic reading\'s AI calls so far today (box time zone)'),
  research_mode: ResearchMode,
  research_old_box_only: z.boolean().describe('A CVE published more than 24 months ago is researched from the box\'s own data only (its record digest and the excerpts of the pages it read), never with web search or fetch; an answer that data cannot support stays undecided. Default true; false: every CVE may use the web'),
  research_share: z.number().int().min(1).max(100).describe('Percent of the monthly token budget the automatic research of CVEs may spend this month (default 25); a person\'s "Check with AI" is held only by the budget itself. With an unlimited budget there is no share: the automatic research is held by daily_reads only'),
  run_limit: z.number().int().nullable().describe('Safety limit: the most tokens one run of a job may use (every turn, tool call and retry together); past it the run stops with 409 run_limit. null = off. Default 2,000,000'),
  repeat_limit: z.number().int().nullable().describe('Safety limit: how many times a day a background job may run on exactly the same input; past it 429 repeat_limit for the rest of the day. null = off. Default 5'),
  hourly_limit: z.number().int().nullable().describe('Safety limit: tokens of the whole box in the last hour past which background jobs pause (429 ai_paused) until an administrator resumes them; questions a person asks still run. null = off. Default 5,000,000'),
  conversation_limit: z.number().int().nullable().describe('Safety limit: the most tokens the questions of one Ask conversation may use together; past it 409 conversation_limit (start a new one). null = off. Default 3,000,000'),
  last_hour_tokens: z.number().int().describe('Tokens of the whole box in the last hour (since the last resume when later), what the hourly limit counts'),
  paused: z.object({ at: iso, tokens: z.number().int(), limit: z.number().int() }).nullable().describe('Background jobs paused by the hourly limit: when, the tokens of that hour and the limit then; null while they run'),
  research_used_month: z.number().int().min(0).describe('Tokens the research of CVEs spent this calendar month (every layer, answered or not)'),
  research_estimates: z.record(ResearchMode, ResearchEstimate).describe('Tokens one research takes in each mode, never money'),
  logs_ai: z.boolean().describe('The AI may read log lines: it watches them, checks incidents and answers questions from them. Default true'),
  logs_ai_notice: z.boolean().describe('The box had an AI model before the AI could read log lines, and nobody has closed the notice that says so; true only while the AI can really read them (the Logs module is on, a source sends lines, a model is set up for the watch)'),
})
export const ConfigInput = z.object({ tier: AiTier, monthly_budget: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER).nullable().describe('Any whole number of tokens; null = unlimited'), redact_pii: z.boolean(),
  auto_read: z.boolean().optional().describe('Absent: unchanged'), daily_reads: z.number().int().min(1).max(5000).optional().describe('Absent: unchanged'),
  research_mode: ResearchMode.optional().describe('Absent: unchanged'), research_share: z.number().int().min(1).max(100).optional().describe('Absent: unchanged'),
  research_old_box_only: z.boolean().optional().describe('Absent: unchanged'),
  run_limit: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER).nullable().optional().describe('Absent: unchanged; null: off'),
  repeat_limit: z.number().int().min(1).max(1000).nullable().optional().describe('Absent: unchanged; null: off'),
  hourly_limit: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER).nullable().optional().describe('Absent: unchanged; null: off'),
  conversation_limit: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER).nullable().optional().describe('Absent: unchanged; null: off'),
  logs_ai: z.boolean().optional().describe('Absent: unchanged') })

export const Usage = z.object({
  tier: AiTier, monthly_budget: z.number().nullable().describe('null = unlimited'),
  today: z.object({ input: z.number(), output: z.number(), total: z.number() }).describe('input and output as the provider reported them; total as the budget counts them: input read from its cache counts one tenth'),
  month: z.object({ input: z.number(), output: z.number(), total: z.number() }).describe('This calendar month in the box time zone: what the budget counts'),
  by_skill: z.array(z.object({ skill: z.string(), runs: z.number(), tokens: z.number() })),
  downgrades: z.array(z.object({ id: z.string(), ts: iso, from: AiTier, to: AiTier, reason: z.string() })),
})
export const AiRun = z.object({ id: z.string(), ts: iso, skill: z.string(), model: z.string(), tokens_in: z.number(), tokens_out: z.number(), status: z.enum(['ok', 'schema_error', 'capped', 'failed']), target: z.string().optional(), profile: z.string().optional().describe('AI profile that answered'), fallback: z.boolean().optional().describe('true = ran on the fallback profile') })
// ---- Activity log (S-AI-8): guaranteed record of what the AI did, hash-chained
export const ActivityResult = z.enum(['ok', 'blocked_by_hook', 'fallback_used', 'error'])
export const ActivityTool = z.object({ name: z.string(), access: z.enum(['read', 'write']), args: z.string().describe('Arguments summarised, never secrets') })
export const ActivityEntry = z.object({
  id: z.string(), ts: iso, job: z.string(), profile: z.string(), model: z.string(),
  trigger: z.string().describe('Who or what started the call, like user:it@acme.example or system:schedule'),
  hooks: z.array(z.string()).describe('Names of the hooks that acted on this call'),
  tools: z.array(ActivityTool),
  input_hash: z.string().describe('SHA-256 of what was sent to the AI (the content itself is not stored)'),
  output_hash: z.string().describe('SHA-256 of what the AI answered'),
  summary: z.string(), tokens_in: z.number().int(), tokens_out: z.number().int(), result: ActivityResult,
  links: z.array(z.object({ kind: z.enum(['proposal', 'action']), id: z.string() })).optional().describe('Response proposal or action this call produced'),
  prev_hash: z.string(), hash: z.string().describe('SHA-256 of prev_hash + canonical JSON (sorted keys) of this entry without hash'),
})
export const ActivityList = z.object({ items: z.array(ActivityEntry), total: z.number().int(), retention_days: z.number().int() })
export const ActivityVerify = z.object({ ok: z.boolean(), count: z.number().int(), broken_at: z.number().int().nullable().describe('1-based position of the first entry that does not match, null when the chain is intact'), entry_id: z.string().nullable() })
export const ActivitySettings = z.object({ retention_days: z.number().int().min(90).describe('Entries are kept at least this long; default 365, minimum 90') })
export const ToolCall = z.object({ tool: z.string(), args: z.string(), result: z.string() })
export const AskTable = z.object({ columns: z.array(z.string()), rows: z.array(z.object({ href: z.string().optional(), cells: z.array(z.string()) })) })
export const HookWhen = z.enum(['before_ai', 'after_ai', 'before_tool']).describe('before_ai = on the text sent to the AI, after_ai = on the AI answer, before_tool = on a tool call the AI wants to make')
export const HookAction = z.enum(['block', 'mask', 'approve']).describe('block = refuse, mask = replace the matching text, approve = hold until a person approves')
export const HookHit = z.object({ id: z.string(), name: z.string(), kind: z.enum(['builtin', 'custom']), when: HookWhen, action: HookAction, message: z.string() })
/** A hook that acted on one step of a question (beta 0.1.0-beta.1 item 19): a block of a tool result is not a refused question. */
export const AskHookHit = HookHit.extend({
  step: z.enum(['question', 'tool_call', 'tool_result', 'answer']).describe('Which step the hook acted on: the question (blocked = the AI was not asked), a tool call the AI made, a tool result before it went to the AI, or the answer'),
  tool: z.string().optional().describe('The tool of a tool_call or tool_result step'),
})
/** A block of commands or configuration the person runs by hand (S-AI-5): Vedette never runs it. */
export const AskCommand = z.object({
  title: z.string().max(200).describe('What the block does, on which device'),
  where: z.string().max(200).describe('Where to run it: "PowerShell as administrator", "the firewall\'s CLI"'),
  code: z.string().describe('The lines as they are pasted; a value the box does not know is a placeholder such as <ADMIN_NETWORK>'),
  placeholders: z.array(z.object({ name: z.string().describe('As written in the code, with its brackets'), label: z.string(), example: z.string() })).describe('The placeholders of code, undo and verify the person fills in on the page; what they type stays in the browser'),
  side_effect: z.string().describe('What stops working or changes, said before the person copies the block'),
  undo: z.string().describe('The lines that put it back'),
  undo_warnings: z.array(z.object({ line: z.number().int().min(1), kind: z.string(), text: z.string() })).describe('Lines of undo that fetch and run a program or destroy data'),
  verify: z.string().describe('How to check that it works, in a sentence or two'),
  basis: z.enum(['box', 'general']).describe('box = follows data of this box (a finding\'s fix, a confirmed recommendation); general = general knowledge of the AI, to check against the vendor\'s documentation'),
  based_on: z.string().describe('The source in words'),
  check: z.array(z.string()).describe('IP addresses in the code or the undo that neither the person nor the inventory named, and the hosts of its web addresses: the person checks them first'),
  warnings: z.array(z.object({ line: z.number().int().min(1), kind: z.string(), text: z.string() })).describe('Risky lines as the box read them, marked on their line'),
  device: z.object({ id: z.string(), name: z.string() }).nullable().describe('The device of the inventory the block is for, so the page can offer to check it after the person applied it; null when it is for none or several'),
})
/** Something Vedette can do about the answer, suggested by the AI and named by the box. The AI does nothing: the page shows a card, and the person's own click
 *  calls the same endpoint as the page of that thing, with that person's role and audit row. */
export const AskAction = z.object({
  kind: z.enum(['check_device', 'approve_device', 'handle_finding', 'resolve_incident']).describe('check_device = scan its ports and services now; approve_device = add a new device; handle_finding = open the dialog that marks a finding handled; resolve_incident = close an incident'),
  id: z.string().describe('The device, finding or incident'),
  name: z.string().describe('Its name on the box, never the AI\'s words'),
  href: z.string().describe('Its page'),
})
export const AskResult = z.object({
  id: z.string(), conversation_id: z.string().describe('The conversation this question belongs to; a question asked before conversations is one of its own'),
  question: z.string(), asked_at: iso, answer: z.array(z.string()).describe('The first paragraph is the conclusion'), table: AskTable.nullable(),
  commands: z.array(AskCommand).describe('Commands to run by hand, in order; empty when the question asked for none'),
  actions: z.array(AskAction).max(3).describe('Things the person may do next with one click; each was possible when the question was answered'),
  tool_calls: z.array(ToolCall), citations: z.array(Citation), model: z.string(), profile: z.string(), tokens: Tokens,
  hooks: z.array(AskHookHit).describe('Hooks that acted on this question, a tool call, a tool result or the answer; empty when none did'),
  memories_suggested: z.number().int().min(0).describe('memories the AI suggested with this answer (0 when read back); they wait for an administrator (S-AI-7)'),
})
/** How far a running question is: what the page shows while the person waits. No data, only the box's own words for each step. */
export const AskProgress = z.object({
  steps: z.array(z.object({ tool: z.string().describe('The tool of the step'), area: z.string().describe('read_box only: the area read; empty otherwise'), result: z.string().describe('The box\'s line on how it went ("13 devices"); empty while it runs') })).describe('Oldest first'),
  writing: z.boolean().describe('The AI is thinking or writing: no lookup runs now'),
})
/** A question worth asking now, from the state of the box; the page has the words, so no AI is called for it. */
export const AskSuggestion = z.object({
  key: z.enum(['fix_first', 'limit_rdp', 'close_telnet', 'limit_smb', 'review_devices', 'incidents', 'harden_windows', 'harden_linux', 'fix_device']),
  device: z.string().describe('The device the question names; empty when it names none'),
})
export const Conversation = z.object({
  id: z.string(), title: z.string().describe('The first question as stored (hidden or masked by the hooks), cut to 80 characters'),
  started_at: iso, updated_at: iso, turns: z.number().int().min(1).describe('Questions in the conversation; at most 30'),
})
export const ConversationDetail = z.object({ id: z.string(), title: z.string(), turns: z.array(AskResult).describe('Oldest first') })
export const AnswerKey = z.enum(['affected', 'fix', 'workaround', 'urgency'])
  .describe('affected = Am I affected? (yes, no or needs a check, with the evidence: versions, who or what confirmed it, a condition from the record); fix = How do I fix it? (the exact fixed release with a direct link); workaround = What if I cannot patch yet? (the workaround with its link, or "none published"); urgency = How urgent? (who says it is exploited, the attack conditions, the privileges)')
export const Answer = z.object({
  key: AnswerKey,
  text: z.string().max(1200).describe('One to three short sentences; no heading'),
  links: z.array(z.object({ title: z.string().max(200), url: z.string().regex(/^https?:\/\//) })).max(8).describe('The references of the CVE brief the answer rests on: the box writes each link from a reference it offered, never the model; http(s) only'),
})
export const ExplainResult = z.object({
  cve: z.string(), generated_at: iso, cached: z.boolean(), affected: z.enum(['yes', 'no', 'unknown']).describe('Decided by the box from the matching findings, never by the model: yes when a safe check, the device or a person confirmed one, unknown when matches are unconfirmed, no when no device matches'),
  answers: z.array(Answer).describe('The four answers of "Ask my AI", in the order of AnswerKey, each rephrasing only the CVE brief and the matching findings; the page gives each its heading'),
  citations: z.array(Citation), model: z.string(), profile: z.string(), tokens: Tokens,
})
export const FetchedSource = z.object({ kind: z.enum(['advisory', 'github', 'rss']), title: z.string(), url: z.string(), status: z.enum(['ok', 'failed']), note: z.string() })
export const NewsResult = z.object({ cve: z.string(), generated_at: iso, sources: z.array(FetchedSource), lines: z.array(z.string()), citations: z.array(Citation), model: z.string(), profile: z.string(), tokens: Tokens })

// ---- The AI on the logs (S-AI-4, S-ALERT-3): it watches what is new and checks incidents. It reads masked lines, never acts, and never
// says that something is fine.
/** Why the AI does not look at the logs now. */
export const LogStop = z.enum(['off', 'no_model', 'internal_only', 'skill_off', 'logs_off', 'no_source', 'untested', 'not_good_enough', 'too_slow', 'reads_too_little', 'paused', 'budget', 'model_failing'])
export const LogStopped = z.object({ code: LogStop, since: iso.nullable(), text: z.string().describe('One sentence of the box for a person: why, and what to do') })
/** A stored line the AI rests a statement on. */
export const LogRef = z.object({ ref: z.string().describe('What GET /logs/lines takes'), at: iso, source: z.string() })
export const LogNoticedWhat = z.enum(['break_in', 'takeover', 'data_leaving', 'malware', 'logging_off', 'unconfirmed_change', 'policy', 'fault', 'nothing'])
export const LogNote = z.object({
  id: z.string(), at: iso, state: z.enum(['done', 'failed']), by: z.string().nullable().describe('The person who pressed "Look now"; null: the box looked by itself'),
  read: z.number().int().min(0).describe('New things the look had before it'), sources: z.array(z.string()).describe('Names of the sources they came from'),
  call: z.enum(['now', 'today', 'no']).nullable(), what: LogNoticedWhat.nullable(),
  says: z.string().describe('What the AI thinks, in its own words (at most 300 characters); shown as the AI\'s, never sent anywhere'),
  innocent: z.string().describe('The harmless explanation the AI sees; empty: none'), not_checked: z.array(z.string()),
  lines: z.array(LogRef), who: z.string().nullable().describe('Whom it is about, taken by the box from the lines'),
  outcome: z.enum(['told', 'known', 'resolved', 'expected', 'limit', 'no_line']).nullable().describe('What came of it: told = part of an incident; the others say why nothing new was told; null: it called nobody'),
  outcome_text: z.string().describe('The same as one sentence of the box'),
  story: z.string().nullable().describe('/incidents/<story> opens the incident it is part of'),
  tried_to_instruct: z.boolean().describe('A line in this look held words addressed to an AI'), withheld: z.number().int().min(0).describe('Lines a rule of the company kept from the AI'),
  reason: z.string().describe('failed: why, as one sentence'), model: z.string(), tokens: z.number().int().describe('Charged tokens: cached input counts one tenth'),
})
export const LogWatch = z.object({
  on: z.boolean().describe('The switch "Let the AI read log lines"'), stopped: LogStopped.nullable(), busy: z.boolean().describe('A look is running, or starts in a moment because a person asked for it'),
  retry: z.object({ reason: z.string().describe('Why, as one sentence'), at: iso }).nullable().describe('The last look was tried and got no answer that could be used; the box tries again at this time. Null: none waits for that'),
  held_back: z.number().int().min(0).describe('Serious things the AI noticed today that opened no incident, because enough were opened today: a person reads them in the notes'),
  last: z.object({ at: iso, read: z.number().int().min(0), called: z.boolean() }).nullable().describe('The last finished look'),
  waiting: z.number().int().min(0).describe('New things that wait for the next look'), next_at: iso.nullable(),
  looks_today: z.number().int().min(0), looks_a_day: z.number().int().min(0).describe('How many this month\'s budget allows a day now'), tokens_a_month: z.number().int().min(0).describe('What watching takes a month at this pace'),
  model: z.string().nullable(), notes: z.array(LogNote), total: z.number().int().min(0),
})
export const LogCheckResult = z.object({
  at: iso, verdict: z.enum(['attack', 'likely', 'unclear']).nullable().describe('null: the incident asks a question, and the AI only says what the logs show about it'),
  found_nothing: z.boolean().describe('With unclear: it read everything it asked for and found nothing that shows an attack (no proof that there was none)'),
  text: z.string().describe('At most two sentences of the AI'), points: z.array(z.object({ text: z.string(), lines: z.array(LogRef) })), not_checked: z.array(z.string()),
  after: z.number().int().min(0).describe('Steps that came after this check'), model: z.string(), tokens: z.number().int(),
})
export const LogCheck = z.object({
  state: z.enum(['none', 'waiting', 'running', 'done', 'failed']), stopped: LogStopped.nullable(), due_at: iso.nullable(), result: LogCheckResult.nullable(),
  reason: z.string().describe('failed, or waiting (due_at) after a try that failed: why, as one sentence; else empty'),
  noticed: z.array(z.object({ key: z.string().describe('The step of the incident'), says: z.string(), lines: z.array(LogRef), at: iso })).describe('What the AI thought at the steps it noticed itself'),
})
export const LogLearn = z.object({
  state: z.enum(['none', 'waiting', 'running', 'done', 'failed']), stopped: LogStopped.nullable(), due_at: iso.nullable(),
  reason: z.string().describe('failed, or waiting (due_at) after a try that failed: why, as one sentence; else empty'),
}).describe('The newest run in which the AI looks at the lines of a source to learn how to read them; what came of it is in GET /logs/sources/{id}/learned')
export const LogModelTest = z.object({
  state: z.enum(['not_run', 'running', 'passed', 'failed', 'too_slow', 'reads_too_little']), at: iso.nullable(),
  caught: z.number().int().min(0), attacks: z.number().int().min(0), false_calls: z.number().int().min(0), ordinary: z.number().int().min(0), text: z.string().describe('The result as one sentence, with what to do'),
}).describe('Is this model good enough to watch the logs: break-ins it called and ordinary days it left alone, of a small test')

// ---- AI harness (S-AI-7): rules, memory, skills, knowledge, hooks (connections moved to core)
export const BuiltinRule = z.object({ id: z.string(), text: z.string() })
export const Rule = z.object({ id: z.string(), text: z.string(), jobs: z.array(AiJob).describe('Empty = applies to every job'), enabled: z.boolean() })
export const RuleInput = z.object({ text: z.string().min(3).max(300), jobs: z.array(AiJob), enabled: z.boolean() })
export const RulesView = z.object({ builtin: z.array(BuiltinRule), custom: z.array(Rule) })

export const MemoryEntry = z.object({ id: z.string(), text: z.string(), source: z.enum(['ai', 'user']), created_at: iso, last_used_at: iso.nullable(), enabled: z.boolean() })
export const MemorySuggestion = z.object({ id: z.string(), text: z.string(), created_at: iso, evidence: z.string().describe('Where the AI noticed this, for example "From a question in Ask AI"') })
export const MemoryView = z.object({ suggest_enabled: z.boolean(), items: z.array(MemoryEntry), suggestions: z.array(MemorySuggestion) })
export const MemoryInput = z.object({ text: z.string().min(3).max(300) })
export const MemoryPatch = z.object({ text: z.string().min(3).max(300).optional(), enabled: z.boolean().optional() })

export const Skill = z.object({ id: z.string(), name: z.string(), what: z.string(), jobs: z.array(AiJob).describe('AI jobs that use this skill; empty = runs in batches, not tied to a job'), enabled: z.boolean() })

export const KnowledgeStatus = z.enum(['uploading', 'indexing', 'ready'])
export const KnowledgeDoc = z.object({ id: z.string(), name: z.string(), size: z.number().int(), status: KnowledgeStatus, chunks: z.number().int().nullable().describe('null until the document is indexed'), jobs: z.array(AiJob), uploaded_at: iso })
export const KnowledgeView = z.object({ index_profile: z.string().nullable().describe('AI profile id chosen for the index (required; it builds nothing until embeddings exist); null = none chosen'), items: z.array(KnowledgeDoc) })
export const KnowledgeInput = z.object({ name: z.string().min(1).max(120), size: z.number().int().min(1).describe('Bytes of the file; 10 MB at most. PDF, MD, TXT or DOCX'), content: z.string().min(1).describe('The file itself, base64 (standard alphabet, no line breaks); it decodes to exactly `size` bytes. The box keeps only the text it finds in it, never the file'), jobs: z.array(AiJob).optional() })
export const KnowledgeSettings = z.object({ index_profile: z.string().nullable() })
export const AskConnection = z.object({
  id: z.string(),
  name: z.string(),
  address: z.string().describe('The address the connection points to, as Settings, Connections has it'),
  allowed: z.boolean().describe('Ask may call the read tools of this connection; the arguments the AI writes are sent to it'),
  decided: z.boolean().describe('An administrator has chosen; false = never chosen, so not allowed'),
})
export const AskConnectionsView = z.object({
  items: z.array(AskConnection).describe('Connections outside the network that have read tools; one inside the network is always usable and not listed'),
  notice: z.boolean().describe('At least one of them was never chosen: Ask no longer uses such a connection until an administrator allows it'),
})
export const KnowledgePatch = z.object({ jobs: z.array(AiJob) })

export const BuiltinHook = z.object({ id: z.string(), name: z.string(), description: z.string(), enabled: z.boolean(), locked: z.boolean().describe('true = always on, cannot be turned off') })
export const HookMatch = z.object({ type: z.enum(['keywords', 'regex']), pattern: z.string().min(1).max(200).describe('keywords: comma-separated words; regex: RE2 regular expression (Go syntax; no lookahead, lookbehind or backreferences)') })
export const CustomHook = z.object({ id: z.string(), name: z.string(), when: HookWhen, match: HookMatch, action: HookAction, message: z.string(), enabled: z.boolean() })
export const HookInput = z.object({ name: z.string().min(1).max(40), when: HookWhen, match: HookMatch, action: HookAction, message: z.string().min(3).max(200), enabled: z.boolean() })
export const HooksView = z.object({ builtin: z.array(BuiltinHook), custom: z.array(CustomHook) })
export const HookTestInput = z.object({ text: z.string().min(1).max(1000), when: HookWhen, hook: HookInput.optional().describe('Test only this draft hook; omitted = run every enabled hook for the stage') })
export const HookTestResult = z.object({ outcome: z.enum(['pass', 'masked', 'blocked', 'held']), output: z.string().describe('Text after the hooks ran (masked text, or the refusal message)'), hits: z.array(HookHit) })

const cve = z.string().regex(/^CVE-\d{4}-\d{4,}$/i)
const CachedCve = z.object({ explain: ExplainResult.nullable(), news: NewsResult.nullable() })

export const endpoints = defineEndpoints([
  { method: 'get', path: '/ai/config', summary: 'Usage tier, shared monthly budget and this month\'s use, PII redaction; which jobs are ready', stories: ['S-AI-1', 'S-AI-4'], role: 'viewer', response: AiConfigView },
  { method: 'post', path: '/ai/pause/resume', summary: 'Resume background AI jobs paused by the hourly safety limit (audited); 409 not_paused when they run', stories: ['S-AI-4'], role: 'admin', response: z.object({ resumed: z.boolean() }) },
  { method: 'put', path: '/ai/config', summary: 'Save token tier, shared monthly budget, PII redaction and the automatic reading of vendor advisories (on or off, calls a day)', stories: ['S-AI-4'], role: 'admin', body: ConfigInput, response: AiConfigView },
  { method: 'get', path: '/ai/profiles', summary: 'List AI profiles (no full keys)', stories: ['S-AI-1'], role: 'viewer', response: z.object({ items: z.array(AiProfile) }) },
  { method: 'post', path: '/ai/profiles', summary: 'Add an AI profile: Anthropic, OpenAI, Gemini, OpenAI-compatible or custom', stories: ['S-AI-1'], role: 'admin', body: ProfileInput, response: AiProfile },
  { method: 'put', path: '/ai/profiles/{id}', summary: 'Edit an AI profile (blank key = keep the old key)', stories: ['S-AI-1'], role: 'admin', params: z.object({ id: z.string() }), body: ProfileInput, response: AiProfile },
  { method: 'delete', path: '/ai/profiles/{id}', summary: 'Delete an AI profile; jobs using it lose their assignment', stories: ['S-AI-1'], role: 'admin', params: z.object({ id: z.string() }), response: z.object({ cleared_jobs: z.array(AiJob) }) },
  { method: 'post', path: '/ai/profiles/test', summary: 'Test the connection of a profile (saved or in draft) with a tiny request', stories: ['S-AI-1'], role: 'admin', body: TestInput, response: TestResult },
  { method: 'post', path: '/ai/profiles/models', summary: 'List the models a provider offers (asked by the box through the same guarded connection as AI calls; nothing is saved)', stories: ['S-AI-1'], role: 'admin', body: ModelsInput, response: ModelsResult },
  { method: 'get', path: '/ai/assignments', summary: 'Job assignments: each AI job has a primary and fallback profile; privacy rule', stories: ['S-AI-1', 'S-AI-4'], role: 'viewer', response: Assignments },
  { method: 'put', path: '/ai/assignments', summary: 'Save job assignments and the "internal data only to internal profiles" rule', stories: ['S-AI-1', 'S-AI-4'], role: 'admin', body: Assignments, response: Assignments },
  { method: 'get', path: '/ai/assignments/suggestion', summary: 'Suggested assignments: fast model for bulk jobs, strong model for reasoning jobs', stories: ['S-AI-1'], role: 'viewer', query: z.object({ internal_only: z.enum(['true', 'false']) }), response: Assignments, example: { query: { internal_only: 'false' } } },
  { method: 'get', path: '/ai/usage', summary: 'Token meter: today, this month, per job this month, earlier tier downgrades', stories: ['S-AI-4'], role: 'viewer', response: Usage },
  { method: 'get', path: '/ai/runs', summary: 'Log of AI calls (sent content is not stored)', stories: ['S-AI-4'], role: 'viewer', response: z.object({ items: z.array(AiRun) }) },
  { method: 'get', path: '/ai/ask/connections', summary: 'Connections outside the network that Ask may use, each only after an administrator allows it', stories: ['S-AI-5'], role: 'admin', response: AskConnectionsView },
  { method: 'put', path: '/ai/ask/connections/{id}', summary: 'Allow or forbid Ask to use one connection outside the network', stories: ['S-AI-5'], role: 'admin', params: z.object({ id: z.string() }), body: z.object({ allowed: z.boolean() }), response: AskConnection },
  { method: 'get', path: '/ai/conversations', summary: 'The signed-in person\'s own "Ask your data" conversations, the most recently used first (the box keeps the last 50 of each person)', stories: ['S-AI-5'], role: 'viewer', response: z.object({ items: z.array(Conversation) }) },
  { method: 'get', path: '/ai/conversations/{id}', summary: 'One of the signed-in person\'s conversations with its questions and answers; another person\'s answers 404 conversation_not_found', stories: ['S-AI-5'], role: 'viewer', params: z.object({ id: z.string() }), response: ConversationDetail },
  { method: 'delete', path: '/ai/conversations/{id}', summary: 'Remove one of the signed-in person\'s conversations and its answers (the activity log keeps its rows)', stories: ['S-AI-5'], role: 'operator', params: z.object({ id: z.string() }), response: z.object({ deleted: z.number().int() }) },
  { method: 'post', path: '/ai/ask', summary: 'Ask about my data; the AI uses read-only tools. With conversation_id the question follows that conversation of the same person: its earlier answered turns (newest first, up to 10 and about 3,000 tokens) go with it as data. 409 conversation_full past 30 questions', stories: ['S-AI-5', 'S-AI-6'], role: 'operator', body: z.object({ question: z.string().min(3).max(2000), conversation_id: z.string().min(1).max(96).optional(),
      progress_id: z.string().regex(/^[A-Za-z0-9-]{8,64}$/).optional().describe('Made up by the page, to read the progress of this question while it runs'),
      about: z.object({ kind: z.enum(['device', 'finding', 'incident']), id: z.string().min(1).max(96) }).optional().describe('What the question is about, when asked from its page: the box adds its facts as data') }), response: AskResult },
  { method: 'get', path: '/ai/ask/progress/{id}', summary: 'How far a running question of the signed-in person is; 404 when none runs under this id', stories: ['S-AI-5'], role: 'operator', params: z.object({ id: z.string() }), response: AskProgress },
  { method: 'get', path: '/ai/ask/suggestions', summary: 'Up to three questions worth asking now, from the state of the box (no AI call)', stories: ['S-AI-5'], role: 'operator', response: z.object({ items: z.array(AskSuggestion) }) },
  { method: 'get', path: '/ai/activity', summary: 'AI activity log: every AI call with hooks, tools, hashes and result; filter by job, result and date. Entries cannot be edited or deleted', stories: ['S-AI-8'], role: 'operator', query: z.object({ job: z.string().optional(), result: ActivityResult.optional(), from: iso.optional(), to: iso.optional() }), response: ActivityList },
  { method: 'get', path: '/ai/activity/verify', summary: 'Check the hash chain of the activity log: intact, or the first broken entry', stories: ['S-AI-8'], role: 'operator', response: ActivityVerify },
  { method: 'get', path: '/ai/activity/settings', summary: 'Activity log retention (days)', stories: ['S-AI-8'], role: 'admin', response: ActivitySettings },
  { method: 'put', path: '/ai/activity/settings', summary: 'Set retention: default 365 days, minimum 90', stories: ['S-AI-8'], role: 'admin', body: ActivitySettings, response: ActivitySettings },
  // ---- AI harness
  { method: 'get', path: '/ai/rules', summary: 'Rules sent with every AI call: built-in (read-only) and custom', stories: ['S-AI-7'], role: 'admin', response: RulesView },
  { method: 'post', path: '/ai/rules', summary: 'Add a custom rule for all jobs or chosen jobs', stories: ['S-AI-7'], role: 'admin', body: RuleInput, response: Rule },
  { method: 'put', path: '/ai/rules/{id}', summary: 'Edit or enable/disable a custom rule', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), body: RuleInput, response: Rule },
  { method: 'delete', path: '/ai/rules/{id}', summary: 'Delete a custom rule', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), response: null },
  { method: 'get', path: '/ai/memory', summary: 'What the AI remembers about this network, plus memories it suggests', stories: ['S-AI-7'], role: 'admin', response: MemoryView },
  { method: 'post', path: '/ai/memory', summary: 'Add a memory by hand', stories: ['S-AI-7'], role: 'admin', body: MemoryInput, response: MemoryEntry },
  { method: 'put', path: '/ai/memory/settings', summary: 'Allow or forbid the AI to suggest new memories', stories: ['S-AI-7'], role: 'admin', body: z.object({ suggest_enabled: z.boolean() }), response: MemoryView },
  { method: 'put', path: '/ai/memory/{id}', summary: 'Edit or enable/disable a memory', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), body: MemoryPatch, response: MemoryEntry },
  { method: 'delete', path: '/ai/memory/{id}', summary: 'Delete a memory', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), response: null },
  { method: 'post', path: '/ai/memory/suggestions/{id}/accept', summary: 'Accept a suggested memory; it becomes a memory entry', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), response: MemoryEntry },
  { method: 'post', path: '/ai/memory/suggestions/{id}/reject', summary: 'Reject a suggested memory', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), response: null },
  { method: 'get', path: '/ai/skills', summary: 'Product skills the AI uses, with the jobs that use them', stories: ['S-AI-7'], role: 'admin', response: z.object({ items: z.array(Skill) }) },
  { method: 'put', path: '/ai/skills/{id}', summary: 'Turn a skill on or off', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), body: z.object({ enabled: z.boolean() }), response: Skill },
  { method: 'get', path: '/ai/knowledge', summary: 'Knowledge base documents with indexing status, and the AI profile chosen for the index', stories: ['S-AI-7'], role: 'admin', response: KnowledgeView },
  { method: 'post', path: '/ai/knowledge', summary: 'Upload a document (PDF, MD, TXT, DOCX up to 10 MB) as base64 content; the box reads and indexes it in the background', stories: ['S-AI-7'], role: 'admin', body: KnowledgeInput, response: KnowledgeDoc },
  { method: 'put', path: '/ai/knowledge/settings', summary: 'Choose the AI profile for the index (required; the index is built on the box)', stories: ['S-AI-7'], role: 'admin', body: KnowledgeSettings, response: KnowledgeView },
  { method: 'put', path: '/ai/knowledge/{id}', summary: 'Choose which jobs may use a document', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), body: KnowledgePatch, response: KnowledgeDoc },
  { method: 'delete', path: '/ai/knowledge/{id}', summary: 'Delete a document and its index', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), response: null },
  { method: 'get', path: '/ai/hooks', summary: 'Checks that run before and after every AI call: built-in and custom', stories: ['S-AI-7'], role: 'admin', response: HooksView },
  { method: 'put', path: '/ai/hooks/builtin/{id}', summary: 'Turn a built-in hook on or off; "write tools need approval" is locked on', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), body: z.object({ enabled: z.boolean() }), response: BuiltinHook },
  { method: 'post', path: '/ai/hooks/test', summary: 'Try a sample text against one draft hook or every enabled hook', stories: ['S-AI-7'], role: 'admin', body: HookTestInput, response: HookTestResult },
  { method: 'post', path: '/ai/hooks', summary: 'Add a custom hook: when, match (keywords or regex), action, message', stories: ['S-AI-7'], role: 'admin', body: HookInput, response: CustomHook },
  { method: 'put', path: '/ai/hooks/{id}', summary: 'Edit or enable/disable a custom hook', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), body: HookInput, response: CustomHook },
  { method: 'delete', path: '/ai/hooks/{id}', summary: 'Delete a custom hook', stories: ['S-AI-7'], role: 'admin', params: z.object({ id: z.string() }), response: null },
  { method: 'get', path: '/ai/cve/{id}/cached', summary: 'Previously generated explanation and news for a CVE', stories: ['S-AI-2', 'S-AI-3'], role: 'viewer', params: z.object({ id: cve }), response: CachedCve, example: { params: { id: 'CVE-2022-27593' } } },
  { method: 'post', path: '/ai/cve/{id}/explain', summary: 'Ask my AI: four answers about a CVE in terms of my devices', stories: ['S-AI-2'], role: 'operator', params: z.object({ id: cve }), response: ExplainResult },
  { method: 'post', path: '/ai/cve/{id}/news', summary: 'Box fetches advisories/PoC/RSS for a CVE, then the AI summarizes them', stories: ['S-AI-3'], role: 'operator', params: z.object({ id: cve }), response: NewsResult },
  { method: 'get', path: '/ai/logs/watch', summary: 'The AI watch over the logs: does it run, when it looked last, how much waits, and its notes, newest first', stories: ['S-AI-4'], role: 'viewer', query: z.object({ offset: z.coerce.number().int().min(0).optional(), limit: z.coerce.number().int().min(1).max(100).optional() }), response: LogWatch },
  { method: 'post', path: '/ai/logs/watch', summary: 'Look at the last 24 hours now. 409 log_ai_stopped (with why) or busy; 429 rate_limited past 6 an hour', stories: ['S-AI-4'], role: 'operator', response: LogWatch },
  { method: 'get', path: '/ai/logs/checks/{story}', summary: 'What the AI found when it checked an incident of kind access, by its story', stories: ['S-ALERT-3', 'S-AI-4'], role: 'viewer', params: z.object({ story: z.string().min(1).max(96) }), response: LogCheck },
  { method: 'post', path: '/ai/logs/checks/{story}', summary: 'Check this incident now. 404 when the logs no longer hold its story; 409 log_ai_stopped or busy; 429 rate_limited past 6 an hour', stories: ['S-ALERT-3', 'S-AI-4'], role: 'operator', params: z.object({ story: z.string().min(1).max(96) }), response: LogCheck },
  { method: 'get', path: '/ai/logs/test', summary: 'The test of the models that would watch the logs, by profile', stories: ['S-AI-4'], role: 'viewer', response: z.object({ profiles: z.record(z.string(), LogModelTest) }) },
  { method: 'post', path: '/ai/logs/test/{profile}', summary: 'Test again whether this model is good enough to watch the logs (about 60,000 to 100,000 tokens)', stories: ['S-AI-4'], role: 'admin', params: z.object({ profile: z.string() }), response: LogModelTest },
  { method: 'get', path: '/ai/logs/learn/{source}', summary: 'Whether the AI is learning to read a log source', stories: ['S-AI-4', 'S-LOG-1'], role: 'viewer', params: z.object({ source: z.string().min(1).max(64) }), response: LogLearn },
  { method: 'post', path: '/ai/logs/learn/{source}', summary: 'Let the AI look at the lines of this source now and learn how to read them. since: the moment a person began to try a wrong password on the device, null when nobody did. 404 when it is no source with stored lines; 409 log_ai_stopped, busy or not_learnable; 429 rate_limited past 6 an hour', stories: ['S-AI-4', 'S-LOG-1'], role: 'admin', params: z.object({ source: z.string().min(1).max(64) }), body: z.object({ since: iso.nullable() }), response: LogLearn },
  { method: 'post', path: '/ai/logs/notice', summary: 'Close the notice that the AI now reads log lines; turn_off also switches that off', stories: ['S-AI-4'], role: 'admin', body: z.object({ turn_off: z.boolean() }), response: AiConfigView },
])
