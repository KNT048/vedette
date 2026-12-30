// API contract of the notify module. UI types are derived from the schema here (types.ts), so UI ↔ mock ↔ OpenAPI do not drift apart.
import { z } from 'zod'
import { defineEndpoints } from '@/lib/contract'

const iso = z.iso.datetime()

export const ChannelType = z.enum(['telegram', 'slack', 'zalo', 'zalo-personal', 'email', 'webhook'])
export const RouteSeverity = z.enum(['critical', 'high', 'medium', 'low'])
export const Severity = z.enum(['critical', 'high', 'medium', 'low', 'info'])

export const TestResult = z.object({ at: iso, ok: z.boolean(), detail: z.string() })
export const Delivery = z.object({
  at: iso,
  ok: z.boolean().describe('The message arrived'),
  delayed: z.boolean().describe('The provider asked to slow down; the message waits and is sent again by itself (not a failure)'),
  seen: z.boolean().describe('It did not arrive, and a person marked it as seen'),
})
export const Approver = z.object({ user_id: z.string(), address: z.string().describe('Slack member ID · Telegram user ID · sign-in email · Zalo user ID (digits, not a phone number); unique per channel'), name: z.string().optional().describe('Zalo personal: the shown name of the approver\'s Zalo account, from the picker') })
export const Channel = z.object({
  type: ChannelType,
  configured: z.boolean(),
  enabled: z.boolean(),
  fields: z.record(z.string(), z.string()).describe('Non-secret fields: telegram chat_id · zalo oa_id, user_id, app_id (the Zalo app of the refresh-token flow; absent for a channel with only an access token) · zalo-personal user_id (recipient user or group ID), group ("true" for a group), name (shown name of the recipient), account (shown name of the signed-in Zalo account; set by the box from the QR sign-in; the session is the secret) · email provider (preset: custom|gmail|yahoo|icloud|zoho|fastmail|sendgrid|mailgun|ses|postmark|brevo|microsoft365|google-workspace|microsoft-graph (sends through Microsoft Graph sendMail: host graph.microsoft.com, port 443, security ssl); user sign-ins: microsoft365-user|outlook|gmail-oauth, saved with signin; absent = custom), host, port, security (starttls|ssl|none), username (the mailbox for microsoft365, microsoft-graph and google-workspace; none for postmark, whose server token is the secret), tenant_id (microsoft365, microsoft-graph, microsoft365-user, outlook) and client_id (those and gmail-oauth), from, to, secret_for (written by the box: the sign-in method, server and port the saved secret is for; changing one needs the secret again) · webhook url (a secret: sealed on save, returned only as scheme://host/…; send it empty, or as returned, to keep the saved one) · slack label (optional), channel_id (approvals only)'),
  secret_last4: z.string().nullable().describe('Secrets (token, password, signing key) are never returned, not even a part: a saved one reads "••••", none is null (SYS-4)'),
  min_severity: RouteSeverity,
  last_test: TestResult.nullable(),
  approvals: z.boolean().describe('Approve actions from this channel (Slack, Telegram, Email, Zalo personal)'),
  approvers: z.array(Approver).describe('Vedette users (operator or admin) allowed to approve from this channel, with their address on it'),
  approval_last4: z.object({ app_token: z.string().nullable(), bot_token: z.string().nullable() }).describe('Slack Socket Mode tokens (xapp-, xoxb-): "••••" when saved, null when not; never a character of the token'),
  last_delivery: Delivery.nullable().optional().describe('The newest message this channel sent, as the first row of it in History; null when it never sent one'),
})
export const ChannelInput = z.object({
  enabled: z.boolean(),
  fields: z.record(z.string(), z.string()),
  secret: z.string().optional().describe('Leave blank to keep the saved secret (email: only while the sign-in method of the provider stays the same). Email: password, app password or API key; the Microsoft 365 client secret; the Google Workspace service account key file (JSON)'),
  min_severity: RouteSeverity,
  approvals: z.boolean().optional().describe('Slack, Telegram, Email and Zalo personal only; Zalo OA and webhook reject it'),
  approvers: z.array(Approver).optional().describe('Required (at least one) when approvals is on'),
  app_token: z.string().optional().describe('Slack app-level token (xapp-…) for Socket Mode; leave blank to keep the saved one'),
  bot_token: z.string().optional().describe('Slack bot token (xoxb-…); leave blank to keep the saved one'),
  zalo_login: z.boolean().optional().describe('Zalo personal: save the session of your finished QR sign-in; without it the saved session is kept. The session is never sent by the client'),
  signin: z.string().optional().describe('Email user sign-in: the id of a finished sign-in of the same admin; its refresh token becomes the secret and its mailbox the username'),
  secret_key: z.string().optional().describe('Zalo OA: the Secret key of the Zalo app; leave blank to keep the saved one'),
  refresh_token: z.string().optional().describe('Zalo OA: the OA refresh token (about 3 months, single use; the box refreshes the access token and keeps the rotated refresh token); leave blank to keep the saved one. With it, secret is the current access token, optional'),
})
export const EmailSigninStart = z.object({
  provider: z.enum(['microsoft365-user', 'outlook', 'gmail-oauth']),
  tenant_id: z.string().optional().describe('Microsoft: Directory (tenant) ID, a domain, organizations, or consumers (Outlook.com)'),
  client_id: z.string().describe("The customer's own app registration (Microsoft, public client flows on) or Desktop OAuth client (Google)"),
  client_secret: z.string().optional().describe('Google Desktop client secret; never returned'),
})
export const EmailSignin = z.object({
  id: z.string(),
  provider: z.enum(['microsoft365-user', 'outlook', 'gmail-oauth']),
  flow: z.enum(['device', 'paste']).describe('device: Microsoft device code, the box polls; paste: Google consent, the admin pastes the loopback address back'),
  status: z.enum(['waiting', 'signed_in', 'expired', 'declined']),
  user_code: z.string().optional(),
  verification_uri: z.string().optional(),
  interval: z.number().int().optional().describe('Seconds between checks of a device sign-in'),
  consent_url: z.string().optional(),
  expires_at: iso,
  mailbox: z.string().optional().describe('The account that signed in'),
})
export const Quiet = z.object({ enabled: z.boolean(), from: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/), to: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/), allow_critical: z.boolean() })
export const Rules = z.object({ quiet: Quiet })
export const AlertTriggerId = z.enum(['trap', 'intrusion', 'access', 'bad_address', 'log_anomaly', 'unknown_device', 'system']).describe('The incident triggers; the vulnerability trigger is its own type (VulnerabilityTrigger)')
export const AlertTrigger = z.object({ id: AlertTriggerId, on: z.boolean().describe('Off: the event is still recorded (Incidents, the finding), but no message is sent'), min: RouteSeverity.describe('The lowest severity of this kind that sends a message') })
export const AlertTriggerView = AlertTrigger.extend({ default_on: z.boolean(), default_min: RouteSeverity })
export const VulnerabilityTrigger = z.object({ on: z.boolean().describe('Off: the finding is still recorded, but no message is sent') }).describe('The vulnerability trigger: on or off, no lowest severity (a finding alerts only when it is exploited in the wild, and that is always Critical)')
export const VulnerabilityTriggerView = VulnerabilityTrigger.extend({ default_on: z.boolean() })
export const AlertTriggers = z.object({ triggers: z.array(AlertTrigger).max(20), vulnerability_trigger: VulnerabilityTrigger.optional().describe('Left out: keeps its rule') })
export const AlertTriggersResponse = z.object({ triggers: z.array(AlertTriggerView), vulnerability_trigger: VulnerabilityTriggerView })
export const SystemProblem = z.object({ level: RouteSeverity, title: z.string(), when: z.string().optional().describe('Which case has this level, for a condition with several') }).describe('One condition of Vedette itself that alerts, at one of its levels')
export const ChannelsResponse = z.object({ system_problems: z.array(SystemProblem).describe('What the trigger "system" holds, from the catalogue of the box, most serious first'), channels: z.array(Channel), quiet: Quiet, triggers: z.array(AlertTriggerView).describe('Which kinds of incident send an alert, and from which severity'), vulnerability_trigger: VulnerabilityTriggerView, email_code_users: z.number().int().describe('Users who sign in with two-step email codes: they cannot sign in while the email channel is off or removed') })

export const IncidentKind = z.string().regex(/^[a-z0-9_]{1,40}$/).describe('What the incident is about: an open vocabulary (trap, access, bad_address, log_anomaly, unknown_device, intrusion are the ones with their own labels); a kind the app does not know is shown with a generic label')
export const IncidentStatus = z.enum(['new', 'acknowledged', 'resolved'])
export const SendRecord = z.object({ id: z.string(), channel: ChannelType, to: z.string(), at: iso, ok: z.boolean(), error: z.string().optional(),
  delayed: z.boolean().describe('The provider asked to slow down (HTTP 429, Zalo -32): the message waits in the queue and is sent again by itself; not a failure, no Resend'),
  seen_at: iso.nullable().describe('When a person marked this message, which did not arrive, as seen; null: nobody did') })
export const NotSentReason = z.enum(['queued', 'quiet_hours', 'no_channel', 'channels_off', 'channel_off', 'channel_removed', 'below_min_severity', 'failed', 'dropped_stale', 'first_run_summary', 'line_left_out', 'unknown', 'trigger_off', 'not_exploited'])
export const NotSent = z.object({
  reason: NotSentReason.describe('Why no channel has it (INV-24): the decision kept when it was opened; queued and quiet_hours still go out by themselves; line_left_out = a vulnerability notice that was queued and sent, but its line was past what the message could hold; unknown = opened before the reason was kept and today\'s channels would take it; trigger_off = its kind of event is turned off in the alert settings, or below the lowest severity set there; not_exploited = a finding whose CVE is not exploited in the wild: it sends no alert and is told in the daily summary (schedule notify.summary)'),
  text: z.string().describe('One plain sentence for the customer, e.g. "Not sent: this incident is medium, and your channels only send high and above."'),
  channel: ChannelType.optional().describe('The channel to fix: the one whose last attempt failed (failed), the one turned off or removed while the message waited (channel_off, channel_removed), or the one with the lowest minimum (below_min_severity)'),
  until: iso.optional().describe('quiet_hours: when the held message goes out'),
})
/** Most incidents one bulk change may name (INV-25): the page shows at most 500. */
export const MAX_BULK_INCIDENTS = 500
export const AnswerValue = z.enum(['yes', 'no', 'unsure'])
/** The one question of an incident of kind access. */
export const IncidentQuestion = z.object({
  kind: z.enum(['signin', 'scan', 'learned', 'noticed']).describe('signin: was this sign-in you or your IT provider? scan: is this computer meant to look at the others? learned: do you know all of these? noticed: the AI noticed this and no rule confirms it: is it expected?'),
  account: z.string().nullable(), address: z.string().nullable(), source_id: z.string().nullable(), source: z.string().nullable().describe('The name of the log source that saw it'),
  class: z.enum(['admin', 'vpn', 'server', 'other']).nullable().describe('What the account signed in to'),
  answer: AnswerValue.nullable().describe('unsure is a mark for the others who read the page: the question stays open'), answered_by: z.string().nullable(), answered_at: iso.nullable(),
  keeps_open: z.enum(['steps', 'severity']).nullable().describe('Why a yes does not close the incident: other steps of medium or higher happened in it, or it is serious enough that a person closes it after a look; null when a yes closes it'),
  can_remember: z.boolean().describe('Whether a yes can be remembered (remember in the answer); false for a serious incident and for the list of a learned source'),
})
/** One step of an incident: a sentence the box wrote from what it read, never a raw line. */
export const IncidentStep = z.object({
  key: z.string(), at: iso, until: iso.nullable().describe('The latest line, when it stands for several'), count: z.number().int().min(1),
  type: z.string().regex(/^[a-z_]{1,40}$/), level: Severity.describe('How serious the step is by itself; info = it only says how the rest came about'),
  text: z.string(), detail: z.string().nullable().describe('What exactly was done, as the device wrote it (a setting, a command, a name): text of a log line, plain and on one line. null when the sentence says it already, or nothing more is known'),
  account: z.string().nullable(), address: z.string().nullable(),
  source_id: z.string().nullable(), source: z.string().nullable(), line: z.string().nullable().describe('What GET /logs/lines takes to show the line; null when it was not saved'),
  activity: z.string().nullable().describe('In the list of a learned source: the activity row to say "This was not us" about (POST /logs/activity/{id}/not-us); null elsewhere'),
})
export const Incident = z.object({
  id: z.string(),
  kind: IncidentKind,
  attempt: z.boolean().describe('bad_address only: the device that logged the connection blocked it, so it was an attempt, not a connection; false for the other kinds'),
  looked_up: z.boolean().describe('bad_address only: the device only asked for the name (a DNS query), no connection to it was seen; follows the title, never true with attempt; false for the other kinds'),
  title: z.string().describe('One plain-words sentence: who did what'),
  link: z.string().describe('Where to view the source: /honeypot/hits/<id> (trap), /logs with the view and search of the incident (bad address, log anomaly), /devices/<id> (unknown device)'),
  devices: z.array(z.object({ id: z.string(), name: z.string() })),
  severity: Severity,
  what: z.string(),
  action: z.string(),
  first_seen: iso,
  last_seen: iso,
  count: z.number().int().describe('Repeats of the same thing are grouped into one incident'),
  status: IncidentStatus,
  handled_by: z.string().nullable().describe('Who acknowledged or resolved it'),
  handled_at: iso.nullable(),
  note: z.string().nullable(),
  resolved_reason: z.string().nullable().describe('Why Vedette closed it by itself, plain English shown as is ("Closed by Vedette: the device was approved by an@example.com.", "Closed by Vedette: no new activity for 7 days."); null when a person handled it last or it is open'),
  first_run_summary: z.boolean().describe('Opened in the first 36 hours as a low or medium bad-connection or log incident, so it was told in the hourly first-run summary message instead of its own'),
  sends: z.array(SendRecord),
  not_sent: NotSent.nullable().describe('Why no channel received it; null when any attempt delivered it (a later failed Resend does not undo that)'),
  question: IncidentQuestion.nullable().describe('kind access: the question it asks, with its answer; null when it asks none'),
  account: z.string().nullable().describe('kind access: the account of the step that made it as serious as it is'),
  address: z.string().nullable().describe('kind access: where that person came from'),
  rev: z.number().int().min(0).describe('kind access: the state of what happened that the incident shows; an answer sends it back as seen_rev'),
  more_devices: z.number().int().min(0).describe('kind access: devices past those listed'),
  steps_total: z.number().int().min(0).describe('kind access: how many steps there are'),
})
export const Preview = z.object({ channel: ChannelType, subject: z.string().optional(), text: z.string() })
export const IncidentDetail = z.object({ incident: Incident, previews: z.array(Preview),
  steps: z.array(IncidentStep).describe('kind access: what happened, in order (at most 200, those of medium or higher always among them); empty for the other kinds'),
  steps_left_out: z.number().int().min(0).describe('Steps past the 200') })
export const IncidentsResponse = z.object({ incidents: z.array(Incident) })
export const HistoryItem = z.object({
  id: z.string(), at: iso, channel: ChannelType, to: z.string(), ok: z.boolean(), error: z.string().optional(),
  delayed: z.boolean().describe('A "Delayed (rate limited)" row: the message is sent again by itself after the wait the provider asked for'),
  kind: z.enum(['incident', 'vuln', 'approval']), what: z.string(), link: z.string(),
  resent: z.boolean().describe('A copy a person sent with Send again: same words as the message it copies, not a new alert'),
  seen_at: iso.nullable().describe('When a person marked this message, which did not arrive, as seen; null: nobody did'), seen_by: z.string().nullable(),
})
/** Most messages one call marks as seen, or takes back: what one bad week can hold. */
export const MAX_SEEN = 5000
export const UnsentNotice = z.object({
  id: z.string(), at: iso.describe('When the notice was made'), what: z.string().describe('Its title: "<product> on <device>: <status> (<CVE>)"'),
  link: z.string().describe('The finding it is about, or the list of urgent findings for a first-run summary'), not_sent: NotSent,
})
export const HistoryResponse = z.object({
  items: z.array(HistoryItem),
  not_sent: z.array(UnsentNotice).describe('The vulnerability notices of the last `suppressed.days` days that no channel delivered, newest first, each with why: waiting (within a minute, quiet hours), failed, below the channels\' minimum, no channel or channels off when it was found'),
  suppressed: z.object({ count: z.number().int(), days: z.number().int() }),
})
export const FindingNotices = z.object({ sends: z.array(SendRecord) })
export const LegacyTarget = z.object({ to: z.string() })

// Zalo personal set-up: QR sign-in, friends and groups, look-up of an invite link or a phone number, approvers' link state.
export const ZaloQR = z.object({ size: z.number().int().describe('Side of the square view box, quiet zone included'), path: z.string().describe('SVG path of the dark cells, redrawn by the box from Zalo\'s image') })
export const ZaloLoginState = z.enum(['none', 'waiting', 'scanned', 'signed_in', 'expired', 'declined', 'failed'])
export const ZaloLogin = z.object({
  state: ZaloLoginState,
  qr: ZaloQR.nullable().describe('Set while waiting or scanned'),
  name: z.string().describe('scanned: the name the Zalo app shows for who scanned; signed_in: the signed-in account\'s display name'),
  error: z.string().describe('failed: why'),
  expires_at: iso.nullable().describe('When the QR code expires (waiting, scanned)'),
})
export const ZaloContact = z.object({ id: z.string(), name: z.string(), group: z.boolean(), members: z.number().int().describe('Group size; 0 when not given') })
export const ZaloContacts = z.object({ friends: z.array(ZaloContact), groups: z.array(ZaloContact) })
export const ZaloFound = ZaloContact.extend({ member: z.boolean().describe('false: a group the signed-in account is not a member of (messages would not reach it)') })
// The link state of an approver of a confirm-link channel: Zalo personal and Telegram share it.
export const LinkApproverState = z.enum(['linked', 'sending', 'waiting', 'not_sent'])
export const LinkApprover = z.object({ user_id: z.string(), address: z.string(), name: z.string(), state: LinkApproverState, sent_at: iso.nullable(), error: z.string().describe('not_sent: why (failed, expired, or no link made)'),
  self: z.boolean().describe('The administrator asking'),
  box_account: z.boolean().describe('The address is the box\'s own signed-in Zalo account (the QR sign-in proved it); only your own row with it skips the message'),
  link: z.string().optional().describe('Only in the answer of POST …/code for your own row with the box\'s own account: the confirm page (/link/zalo?c=…) to open in this session; any other Zalo gets the link by message') })
export const LinkApprovers = z.object({ items: z.array(LinkApprover) })

export const TelegramChat = z.object({ id: z.string().describe('Chat ID as Telegram writes it: a person is positive, a group negative (-100…)'), kind: z.enum(['private', 'group', 'supergroup', 'channel']),
  name: z.string().describe('The person\'s name or the group\'s title, cleaned and shortened'), username: z.string().describe('Public name without @; empty when none') })
export const TelegramChats = z.object({ items: z.array(TelegramChat).describe('Chats the bot has seen, newest first, at most 10; empty when no message has reached it yet'),
  fresh: z.boolean().describe('Empty answer only: this Find just set the bot\'s update filter, so a message sent earlier may not have been kept; ask the person to send it again') })

const id = z.object({ id: z.string() })
const type = z.object({ type: ChannelType })

export const endpoints = defineEndpoints([
  { method: 'get', path: '/notify/incidents', summary: 'List incidents: trap touched, known-bad address, log anomaly, unknown device (repeats grouped); no vulnerabilities', stories: ['S-ALERT-3'], role: 'viewer', response: IncidentsResponse },
  { method: 'post', path: '/notify/incidents/{id}/answer', summary: 'Answer the question of an incident of kind access. yes closes it unless question.keeps_open says why not (and remembers the sign-in for 90 days when asked and question.can_remember), no makes it critical, unsure only marks it. 409 no_question, already_resolved, or changed (more has happened since the person opened it: the incident of now comes with it)', stories: ['S-ALERT-3'], role: 'operator', params: id,
    body: z.object({ answer: AnswerValue, remember: z.enum(['address', 'account']).optional().describe('With yes: do not ask again about this account from this address, or from any address'), seen_rev: z.number().int().min(0).describe('Incident.rev as the person saw it') }), response: IncidentDetail },
  { method: 'get', path: '/notify/incidents/{id}', summary: 'Incident details: what happened, content sent per channel, delivery log. The id of a story (st-…) finds its incident', stories: ['S-ALERT-3'], role: 'viewer', params: id, response: IncidentDetail, example: { params: { id: 'al-4' } } },
  { method: 'patch', path: '/notify/incidents/{id}', summary: 'Acknowledge, resolve or reopen an incident, with a note', stories: ['S-ALERT-3'], role: 'operator', params: id, body: z.object({ status: IncidentStatus, note: z.string().max(500).optional() }), response: IncidentDetail },
  { method: 'post', path: '/notify/incidents/status', summary: 'Acknowledge or resolve up to 500 incidents with one note; one audit row per changed incident, all or nothing; resolved incidents keep their state, acknowledging an acknowledged one changes nothing', stories: ['S-ALERT-3'], role: 'operator',
    body: z.object({ ids: z.array(z.string().min(1).max(96)).min(1).max(MAX_BULK_INCIDENTS), status: z.enum(['acknowledged', 'resolved']), note: z.string().max(500).optional() }),
    response: z.object({ updated: z.number().int().describe('Incidents changed'), already_resolved: z.number().int().describe('Resolved incidents, left as they were'), already_acknowledged: z.number().int().describe('Acknowledge only: incidents already acknowledged, left as they were') }) },
  { method: 'get', path: '/notify/history', summary: 'Every message sent (incidents, vulnerability notices, approval requests) and the count of new vulnerabilities matching no device (not sent)', stories: ['S-ALERT-1', 'S-NOT-1'], role: 'admin', response: HistoryResponse },
  { method: 'post', path: '/notify/history/{id}/resend', summary: 'Send a message again through the same channel', stories: ['S-NOT-1'], role: 'operator', params: id, response: HistoryItem },
  { method: 'post', path: '/notify/history/seen', summary: 'Mark messages that did not arrive as seen, or take the mark back: they are no longer counted as failed on Home and in the top bar (INV-37)', stories: ['S-NOT-1'], role: 'operator',
    body: z.object({
      ids: z.array(z.string().min(1).max(96)).min(1).max(MAX_SEEN).optional().describe('The messages; one that arrived or waits to be sent again is left as it is'),
      until: iso.optional().describe('Instead of ids, with seen true: every alert counted as failed in the last 7 days that was tried up to the end of this second (last_failed_at of the overview the person looked at, which carries no milliseconds), so a later failure stays counted'),
      seen: z.boolean(),
    }),
    response: z.object({ ids: z.array(z.string()).describe('The messages changed, to take the same step back') }) },
  { method: 'post', path: '/notify/notices/{id}/send', summary: 'Send now a vulnerability alert that no channel delivered (History, Not sent): written again from its findings as they are now, queued on every channel that is on whatever its minimum severity or quiet hours; 409 already_sent, nothing_to_send (its findings are handled or no longer urgent) or channel_not_ready', stories: ['S-ALERT-1', 'S-NOT-1'], role: 'operator', params: id, response: UnsentNotice },
  { method: 'get', path: '/notify/findings/{id}/notices', summary: 'Who was notified about this finding, on which channel, and whether it arrived', stories: ['S-ALERT-1'], role: 'viewer', params: id, response: FindingNotices, example: { params: { id: 'f-1' } } },
  { method: 'get', path: '/notify/alerts/{id}/target', summary: 'Old alert link: the incident or the finding it became', stories: ['S-ALERT-3'], role: 'viewer', params: id, response: LegacyTarget, example: { params: { id: 'al-1' } } },
  { method: 'get', path: '/notify/channels', summary: 'Alert channels, quiet hours, batching rules (without secrets), and how many users sign in with email codes', stories: ['S-NOT-1'], role: 'admin', response: ChannelsResponse },
  { method: 'put', path: '/notify/channels/{type}', summary: 'Save the configuration of one channel (Telegram, Slack, Zalo OA, Zalo personal, Email, Webhook), including approvals (switch + approvers list) per channel; the email channel also carries two-step sign-in codes', stories: ['S-NOT-1', 'S-NOT-2', 'S-RESP-2'], role: 'admin', params: type, body: ChannelInput, response: Channel },
  { method: 'delete', path: '/notify/channels/{type}', summary: 'Delete the saved configuration and secret of a channel', stories: ['S-NOT-1'], role: 'admin', params: type, response: null },
  { method: 'post', path: '/notify/channels/{type}/test', summary: 'Send a test message through the saved channel', stories: ['S-NOT-1'], role: 'admin', params: type, response: TestResult },
  { method: 'post', path: '/notify/email-signin', summary: 'Start a user sign-in for the email channel: a Microsoft device code, or a Google consent address to open and paste back', stories: ['S-NOT-1'], role: 'admin', body: EmailSigninStart, response: EmailSignin },
  { method: 'post', path: '/notify/email-signin/{id}', summary: 'Check a user sign-in: ask Microsoft once when the interval has passed, or finish a Google sign-in with the pasted address', stories: ['S-NOT-1'], role: 'admin', params: id, body: z.object({ url: z.string().max(4096).optional().describe('Google: the whole address the browser showed after approving') }), response: EmailSignin },
  { method: 'post', path: '/notify/zalo/login', summary: 'Start a Zalo personal QR sign-in for the signed-in administrator (one at a time per box; at most one start in 30 s and five an hour)', stories: ['S-NOT-1'], role: 'admin', response: ZaloLogin },
  { method: 'get', path: '/notify/zalo/login', summary: 'State of your Zalo QR sign-in: waiting, scanned, signed in, expired, declined or failed', stories: ['S-NOT-1'], role: 'admin', response: ZaloLogin },
  { method: 'delete', path: '/notify/zalo/login', summary: 'Cancel your Zalo QR sign-in (a finished one is dropped unsaved)', stories: ['S-NOT-1'], role: 'admin', response: null },
  { method: 'get', path: '/notify/zalo/contacts', summary: 'Friends and groups of the Zalo account (your finished sign-in, else the saved session)', stories: ['S-NOT-1', 'S-RESP-2'], role: 'admin', response: ZaloContacts },
  { method: 'post', path: '/notify/zalo/resolve', summary: 'Find the group of a zalo.me/g/ invite link, the person of a phone number, or take a numeric Zalo ID', stories: ['S-NOT-1', 'S-RESP-2'], role: 'admin', body: z.object({ query: z.string().max(200) }), response: ZaloFound },
  { method: 'get', path: '/notify/zalo/approvers', summary: 'Approvers of the Zalo personal channel and whether each confirmed the link sent to their Zalo while signed in as themself (linked)', stories: ['S-RESP-2'], role: 'admin', response: LinkApprovers },
  { method: 'post', path: '/notify/telegram/chats', summary: 'Find the chats a Telegram bot has seen, for the Chat ID picker: the token in the body, or the saved one when empty; asks Telegram once without confirming any update. 400 bad_token (not valid), 409 telegram_busy (approval buttons on, a webhook or another reader), 502 telegram_failed', stories: ['S-NOT-1'], role: 'admin', body: z.object({ token: z.string().max(200).optional().describe('Bot token from the form; empty or absent uses the saved channel\'s token, which never leaves the box') }), response: TelegramChats },
  { method: 'get', path: '/notify/telegram/approvers', summary: 'Approvers of the Telegram channel and whether each confirmed the link the bot sent them while signed in as themself (linked); box_account is always false', stories: ['S-RESP-2'], role: 'admin', response: LinkApprovers },
  { method: 'post', path: '/notify/telegram/approvers/{user_id}/code', summary: 'Send an approver a new confirm link by the Telegram bot (the old one stops working): only privately to their user ID; when the bot may not write to them yet, 502 send_failed and a note without the link in the approval chat asks them to press Start', stories: ['S-RESP-2'], role: 'admin', params: z.object({ user_id: z.string() }), response: LinkApprover, example: { params: { user_id: 'u-op' } } },
  { method: 'post', path: '/notify/zalo/approvers/{user_id}/code', summary: 'Send an approver a new confirm link to their Zalo (the old one stops working); for your own row, return the link to confirm now instead', stories: ['S-RESP-2'], role: 'admin', params: z.object({ user_id: z.string() }), response: LinkApprover, example: { params: { user_id: 'u-op' } } },
  { method: 'put', path: '/notify/rules', summary: 'Save quiet hours and batching rules', stories: ['S-NOT-1'], role: 'admin', body: Rules, response: Rules },
  { method: 'put', path: '/notify/triggers', summary: 'Save which kinds of event send an alert and from which severity (a trigger left out keeps its rule); audited with each change. 400 unknown_trigger, duplicate_trigger or bad_min', stories: ['S-NOT-1'], role: 'admin', body: AlertTriggers, response: AlertTriggersResponse },
])
