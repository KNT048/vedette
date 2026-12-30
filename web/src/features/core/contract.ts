// API contract of the core module, including the base endpoints in src/mocks/core.ts: /me, /setup, /auth/*, /modules.
// UI types are derived from the schema here (types.ts).
import { z } from 'zod'
import { defineEndpoints } from '@/lib/contract'
import { InternetAccess, InternetAccessSave, InternetTest } from './internet.contract'
import { ConnectionKind, KIND_AUTH } from '@/lib/connections'

const ts = z.iso.datetime()
const Role = z.enum(['viewer', 'operator', 'admin'])
const ModuleId = z.enum([
  'core', 'feeds', 'inventory', 'notify', 'sensor-passive', 'sensor-active', 'findings', 'mitigation', 'exposure', 'scan',
  'scan-credentialed', 'honeypot', 'logs', 'ids', 'agent-intake', 'ai', 'reports', 'mcp-server', 'auth-oidc', 'response',
])
const Ok = z.object({ ok: z.literal(true) })
const Tier = z.enum(['core', 'standard', 'optional'])
export const TwofaMethod = z.enum(['app', 'email']).describe('app = authenticator app (TOTP), email = 6-digit code sent to the sign-in email')

// ---- base ----
export const Me = z.object({ id: z.string(), name: z.string(), email: z.string(), role: Role, org: z.string(), twofa: z.boolean(), twofa_method: TwofaMethod.nullable(), password_change_required: z.boolean().describe('The password was set by an administrator: until the user changes it, every call except GET /me, POST /core/account/password and POST /auth/logout answers 403 password_change_required, and the GUI shows the Choose a new password screen') })
export const SetupStatus = z.object({ complete: z.boolean(), org: z.string(), data_mode: z.enum(['sample', 'clean']).describe('sample = trial build with sample data; clean = real install, every table starts empty') })
export const LoginBody = z.object({ email: z.string(), password: z.string(), code: z.string().optional().describe('6-digit code when the account has two-step sign-in; a right password without it is 200 with ok false and twofa (method; for email also sent_to and resend_after). The email code is sent by that same call. Email channel off or unconfigured: 503 twofa_email_unavailable, never password-only') })
export const LoginResult = z.object({
  ok: z.boolean().describe('true: signed in, the session cookies are set. false: the password was right and the account has two-step sign-in; send the same body again with code'),
  twofa: z.object({
    method: TwofaMethod,
    sent_to: z.string().optional().describe('email method: the masked sign-in email the code was just sent to, like a•••@acme.example'),
    resend_after: z.number().int().optional().describe('email method: seconds before another code can be sent (60)'),
  }).optional().describe('Present when ok is false: the code the sign-in needs'),
})
export const EmailCodeSent = z.object({ sent_to: z.string().describe('Masked sign-in email, like a•••@acme.example'), resend_after: z.number().int().describe('Seconds before another code can be sent (60)') })
const available = z.boolean().describe('false: this install cannot run the module (needs_host in its manifest on a container-only install: honeypot, credentialed scans); turning it on answers 409 not_appliance')
export const InstallKind = z.enum(['appliance', 'container']).describe('appliance: installed by install.sh, with the system helper vedette-host; container: container-only install on the customer\'s Docker or Podman, no helper. The one place the GUI learns it')
export const ModuleState = z.object({ id: ModuleId, enabled: z.boolean(), tier: Tier, depends: z.array(ModuleId), enabled_at: ts.nullable(), available })
export const ModulesResponse = z.object({ modules: z.array(ModuleState), install: InstallKind })
export const ToggleResponse = z.object({ modules: z.array(ModuleState), affected: z.array(ModuleId).describe('Enabled modules that depend on the module just turned off') })

// ---- initial setup ----
export const BundleId = z.enum(['smb', 'mid', 'custom'])
export const SetupModule = z.object({ id: ModuleId, tier: Tier, depends: z.array(ModuleId), available })
export const SetupPayload = z.object({
  sample: z.boolean().optional().describe('true = use sample data and sign in as the sample administrator; other fields are ignored'),
  org: z.string().optional(),
  admin: z.object({ name: z.string(), email: z.string(), password: z.string() }).optional(),
  lan: z.array(z.string()).optional().describe('The networks of the automatic scope: 0 to 16 internal IPv4 CIDR; blank lines are left out. None is valid: devices can be included one by one later'),
  commitment: z.boolean().optional().describe('true = Vedette scans the ranges and the devices added later: active scanning is turned on, and the new administrator is recorded as having allowed it; may be given with no range. Left out or false: the box only listens'),
  bundle: BundleId.optional(),
  timezone: z.string().optional().describe('The box\'s time zone (an IANA name such as Europe/Berlin): every page, mail, log and schedule reads it, and the operating system is set to it. An old alias is stored under its current name (Asia/Saigon as Asia/Ho_Chi_Minh). Absent: Asia/Ho_Chi_Minh. Not a known zone: 400 invalid_timezone'),
  modules: z.array(ModuleId).optional(),
  setup_code: z.string().optional().describe('The one-time setup code the box prints in its log while setup is open. Required to create the first administrator: missing or wrong gives 403 invalid_setup_code, 429 rate_limited after repeated wrong tries'),
  accept_terms: z.boolean().optional().describe('true = the administrator read, understood and agrees to the terms of use (TERMS.md). Required to create the first administrator: anything else gives 400 terms_not_accepted, judged right after the setup code'),
  community_share: z.boolean().optional().describe('Share researched product facts with other Vedette boxes (Privacy flow 17). Absent: on, as the ticked box of the setup form. It sends to the built-in relay address (GET /core/setup/modules community_relay) or one an administrator sets later; with neither, nothing is sent'),
})
/** The terms of use accepted on this box (Settings -> General). */
export const TermsState = z.object({
  version: z.string().describe('The version of TERMS.md this box ships: its Version date and the first 8 hex digits of its SHA-256, like 2026-11-14.3f2a9c1b'),
  accepted: z.object({
    by: z.string().nullable().describe('The email of the administrator setup created, or "setup" for the operator who restored the box from a backup with the setup code; null unless the caller is an administrator (viewers and operators cannot list users)'),
    at: ts,
    version: z.string().describe('The version accepted'),
    via: z.enum(['setup', 'restore']).describe('setup = in the first-run setup; restore = before the first-run restore from a backup'),
  }).nullable().describe('null on a box set up before the terms step existed, or restored from such a backup and not yet settled'),
})

// ---- chung ----
export const GeneralSettings = z.object({ name: z.string(), timezone: z.string().describe('The box\'s one time zone (IANA name): pages, mails, logs, schedules and the operating system. An old alias is stored under its current name (Asia/Saigon as Asia/Ho_Chi_Minh)') })
export const OsTimeZone = z.object({
  state: z.enum(['in_sync', 'pending', 'failed', 'not_managed']).describe('in_sync: the operating system uses the box\'s zone; pending: not yet, the box tries again by itself (the system helper is busy or not answering); failed: the system helper could not set it (message says why); not_managed: this install has no system helper that can set it (a container-only install, or a helper older than this version), so the operating system keeps its own zone'),
  zone: z.string().nullable().describe('The zone the operating system uses now; null when it could not be read'),
  message: z.string().nullable().describe('Why it is not in sync, a sentence for the person; null when it is'),
}).describe('The operating system side of the box\'s time zone')
export const GeneralView = GeneralSettings.extend({ os_time_zone: OsTimeZone })
export const BoxStatus = z.object({
  disk: z.object({
    free_bytes: z.number().int().min(0).describe('Space left for the box\'s data, in bytes'),
    total_bytes: z.number().int().min(0).describe('Size of the filesystem that holds the box\'s data, in bytes'),
  }).nullable().optional().describe('The filesystem of the box\'s data directory; null when it cannot be read'),
  scheduled_backup: z.object({
    last_at: ts.describe('When the newest scheduled backup that ended (made or failed) ended'),
    ok: z.boolean().describe('true: that backup was made; false: it failed (its run on the Runs tab says why)'),
  }).nullable().optional().describe('The newest scheduled backup run that ended; null when none has ended (no schedule, or a container-only install)'),
  match: z.object({
    last_at: ts.nullable().describe('When the last match pass ran; null before the first one'),
    running: z.boolean().describe('A match pass runs now, or one a person asked for waits to start'),
    queued: z.boolean().describe('A person asked to match again while a pass runs: the request waits for that pass and runs right after it'),
  }).nullable().optional().describe('The last pass that matched the devices\' software against the vulnerability catalogue; null when the findings module is off, or no pass has run and none runs'),
}).describe('Health basics of the box that every role may read: times, a yes/no and byte counts only')
export const AuthOptions = z.object({ oidc: z.boolean() })

// ---- account ----
export const AccountSession = z.object({ id: z.string(), device: z.string(), ip: z.string(), started_at: ts, last_seen: ts, current: z.boolean() })
export const Account = z.object({
  user: z.object({ id: z.string(), name: z.string(), email: z.string(), role: Role, twofa: z.boolean(), twofa_method: TwofaMethod.nullable(), created_at: ts, last_login: ts.nullable(), sso: z.boolean().describe('The account signs in only through SSO: no Vedette password, two-step sign-in is the identity provider\'s') }),
  twofa_email: z.object({
    available: z.boolean().describe('true only when the notify module is on and the email channel is configured, enabled and its last test (since it was last saved) succeeded'),
    reason: z.enum(['module_off', 'channel_not_ready']).nullable().describe('Why the email method cannot be chosen, null when available; channel_not_ready also covers a channel whose last test did not succeed'),
    sent_to: z.string().describe('Masked sign-in email where codes would go'),
  }),
  sessions: z.array(AccountSession),
})
export const TotpStart = z.object({ secret: z.string().describe('20-byte base32 key (RFC 4648), typed by hand into the authenticator app'), otpauth: z.string().describe('URI otpauth://totp/Vedette:<email>?secret=…&issuer=Vedette&algorithm=SHA1&digits=6&period=30') })

// ---- users, OIDC ----
export const AdminUser = z.object({ id: z.string(), name: z.string(), email: z.string(), role: Role, twofa: z.boolean(), twofa_method: TwofaMethod.nullable(), disabled: z.boolean(), created_at: ts, last_login: ts.nullable(), sso: z.boolean().describe('Created by an SSO sign-in: signs in only through the identity provider; its role follows the IdP groups at every sign-in, so it cannot be changed here (409 sso_user), nor can its password be reset') })
export const UserCreated = z.object({ user: AdminUser, temp_password: z.string().describe('Returned once only') })
const OidcRoleRow = z.object({ group: z.string(), role: Role })
const OidcCaCert = z.object({ subject: z.string(), expires_at: ts })
export const OidcConfig = z.object({
  issuer: z.string(), client_id: z.string(), secret_last4: z.string().nullable(),
  scopes: z.string().describe('Space-separated scopes asked for at sign-in; always contains openid. Default "openid email profile"; add "groups" for IdPs that need it (Okta, Authentik)'),
  groups_claim: z.string().describe('Name of the ID-token claim that lists the person\'s groups (default "groups")'),
  default_role: Role.nullable().describe('Role for a person in none of the mapped groups; null = no access, the default'),
  role_map: z.array(OidcRoleRow).describe('Group to role; a person in several mapped groups gets the highest of their roles'),
  redirect_uri: z.string().describe('The address to register at the identity provider: this box\'s address as the browser reached it, plus /sso/callback'),
  sso_users: z.number().int().describe('Accounts that sign in only through SSO; they cannot sign in while the module is off'),
  ca_pem: z.string().describe('PEM of the CA certificates the box trusts for calls to this identity provider only, in addition to the system roots; empty = system roots only'),
  ca_certs: z.array(OidcCaCert).describe('The saved CA certificates, one row each'),
})
export const OidcSave = z.object({
  issuer: z.string(), client_id: z.string(), client_secret: z.string().describe('Empty keeps the stored secret'),
  scopes: z.string(), groups_claim: z.string(), default_role: Role.nullable(), role_map: z.array(OidcRoleRow),
  ca_pem: z.string().optional().describe('1 to 5 PEM CA certificates, at most 64 KB (400 invalid_ca: not PEM, another block such as a private key, not a CA, expired). Absent keeps the saved ones; empty removes them'),
})
export const OidcStart = z.object({ authorize_url: z.string().describe('The identity provider\'s authorization endpoint with client_id, redirect_uri, scope, state, nonce, code_challenge (S256)'), binding: z.string().describe('Random value the page keeps in session storage and sends back with the callback, so the sign-in can only finish in the tab that started it') })
export const OidcCallback = z.object({ code: z.string(), state: z.string(), binding: z.string() })
export const OidcTest = z.object({ ok: z.literal(true), endpoints: z.record(z.string(), z.string()) })

// ---- audit ----
export const AuditRow = z.object({ id: z.string(), ts, user: z.string(), action: z.string(), target: z.string(), detail: z.string().optional(),
  ip: z.string().optional().describe('The address the action came from; absent for the box\'s own actions, the command line and lines of older versions'),
  via: z.string().optional().describe('How it reached the box: web, sso, token, mcp, approval, cli or system; absent on lines of older versions'),
  via_gateway: z.boolean().optional().describe('ip is the gateway of the container\'s network, so it does not name the machine that acted'),
  new_address: z.boolean().optional().describe('The first line of this person from this address, while the log already had them coming from another') })
export const AuditQuery = z.object({ q: z.string().optional(),
  actions: z.string().optional().describe('With q: comma-separated action codes whose label on the screen contains the search text; a line of one of these actions matches q too (the box stores codes, the screen shows labels). At most 400 codes'),
  user: z.string().optional(), ip: z.string().optional().describe('Only lines from this IP address'), action: z.string().optional().describe('Only lines of this action code'),
  group: z.string().optional(), from: z.string().optional(), to: z.string().optional(),
  actor: z.enum(['people']).optional().describe('people: leave out the automatic lines (user "system" or "system:<part>"), so what people and tools did stands out') })
export const AuditListQuery = AuditQuery.extend({
  offset: z.string().regex(/^[0-9]{1,7}$/).optional().describe('Matching rows to skip, newest first (default 0): the page of the list'),
  limit: z.string().regex(/^[0-9]{1,3}$/).optional().describe('Rows of the page, 1 to 200 (default and above: 200)'),
})
export const AuditResult = z.object({ items: z.array(AuditRow), total: z.number(), users: z.array(z.string()), groups: z.array(z.string()),
  ips: z.array(z.string()).describe('The addresses present in the log'), actions: z.array(z.string()).describe('The action codes present in the log'),
  names: z.record(z.string(), z.string()).describe('Display names of the devices and findings whose ids appear in the target or detail of these rows (id to name); an id the box no longer has is left out') })

// ---- system log ----
const HealthLevel = z.enum(['low', 'medium', 'high', 'critical'])
const HealthArea = z.enum(['box', 'backup', 'updates', 'threat_data', 'sensors', 'logs', 'traps', 'scanning', 'exposure', 'agents', 'notifications', 'ai', 'response', 'accounts'])
export const HealthProblem = z.object({
  id: z.string(), code: z.string(), area: HealthArea, level: HealthLevel, title: z.string(), meaning: z.string(), action: z.string(),
  object: z.string().describe('The name of what is wrong; empty when it is the box itself'), detail: z.string(),
  link: z.string().describe('A path inside Vedette to the object; empty when there is none'), devices: z.array(z.object({ id: z.string(), name: z.string() })),
  since: ts.describe('When the problem was first seen'), ended_at: ts.nullable(),
  end_reason: z.enum(['recovered', 'turned_off', 'removed', 'replaced', 'restored', 'quiet']).nullable(),
  alert: z.boolean().describe('false: written in the log only, nobody is told'),
  incident_id: z.string().nullable().describe('The incident that told it; null when none was made'),
  sent: z.enum(['delivered', 'pending', 'failed', 'withheld']).nullable().describe('How far the message of an open problem got; failed: no channel has it; null when ended or not sent'),
})
export const HealthFilter = z.object({
  state: z.enum(['open', 'ended']).optional().describe('Default: both, the open ones first'), level: HealthLevel.optional(), area: HealthArea.optional(),
  q: z.string().optional().describe('Text in the object or the detail'), from: z.string().optional().describe('Keeps the problems that were open on or after this day (YYYY-MM-DD, organization time zone) or UTC time'), to: z.string().optional(),
})
export const HealthListQuery = HealthFilter.extend({ offset: z.string().regex(/^[0-9]{1,7}$/).optional(), limit: z.string().regex(/^[0-9]{1,3}$/).optional().describe('1 to 200 (default 50)') })
export const HealthProblems = z.object({ items: z.array(HealthProblem), total: z.number(),
  open: z.object({ critical: z.number(), high: z.number(), medium: z.number(), low: z.number() }).describe('Open problems a person should act on, whatever the filter'),
  checked_at: ts.nullable().describe('When the checks last ran, to within a few minutes; null before the first pass') })
export const HealthLine = z.object({ id: z.string(), module: z.string(), level: z.string(), message: z.string(), error: z.string(), count: z.number(), first_at: ts, last_at: ts })
export const HealthLineQuery = z.object({ q: z.string().optional(), level: z.enum(['WARN', 'ERROR']).optional(), module: z.string().optional(), offset: z.string().regex(/^[0-9]{1,7}$/).optional(), limit: z.string().regex(/^[0-9]{1,3}$/).optional() })
export const HealthLines = z.object({ items: z.array(HealthLine), total: z.number() })

// ---- updates ----
export const UpdateChannel = z.enum(['stable', 'beta'])
export const UpdateComponent = z.object({ id: z.string().describe('"host": the system helper vedette-host (appliance only; a container-only install has no such row), kind software, updated by the software run (its first step, host), previous always null: it is never rolled back by hand'), kind: z.enum(['software', 'data', 'content']), version: z.string(), previous: z.string().nullable(), installed_at: ts, signature: z.enum(['valid', 'invalid', 'unsigned']),
  rollback_restores_data: z.boolean().describe('Rolling back also puts back the database from before the update (the running release says rollback.safe=false): data written since is lost, so the rollback needs confirm_data_loss') })
export const UpdateAvailable = z.object({ component: z.string(), version: z.string(), channel: UpdateChannel, size_kb: z.number(), note: z.string(),
  host_version: z.string().optional().describe('Software only: the system helper (vedette-host) version this release brings, when it is above the running one; the software run then updates it first. Absent otherwise'),
  images: z.array(z.object({ service: z.string(), digest: z.string().describe('sha256:<64 hex>') })).optional().describe('Software only: the images of the release by digest, from its verified manifest; a container-only install shows one cosign verify line per image it runs (S-CORE-9). Absent otherwise') })
export const UpdateHistory = z.object({ id: z.string(), ts, component: z.string(), from: z.string().nullable(), to: z.string(), action: z.enum(['update', 'rollback', 'bundle']), user: z.string() })
export const Advisory = z.object({ id: z.string(), title: z.string(), severity: z.enum(['critical', 'high', 'medium']), published: z.string(), fixed_in: z.string(), summary: z.string(), status: z.enum(['affected', 'fixed']) })
export const ManagedPackage = z.object({ id: z.string(), name: z.string(), version: z.string(), status: z.enum(['ok', 'update_pending']) })
const UpdateStep = z.enum(['host', 'download', 'start', 'restore', 'restart'])
export const UpdateRun = z.object({
  id: z.string().describe('Stays the same across the restart of Vedette in the middle of the run: the run is kept where the restart cannot lose it'),
  action: z.enum(['update', 'rollback']), component: z.string().describe('"software": the whole release, every service in lockstep'),
  from: z.string().nullable().describe('Release running when the run started'), to: z.string().describe('Release the run installs (update) or goes back to (rollback)'),
  status: z.enum(['running', 'done', 'failed', 'reverted']).describe('reverted: the target was not healthy and the box went back to "from" by itself; failed: it stopped before or without that (an update that fails after Vedette itself switched leaves Vedette on "to")'),
  steps: z.array(UpdateStep).describe('The steps of this run in order: update = host (only when the release brings a newer system helper), download, restart, start (Vedette itself before the sensor, scan and decoy parts); rollback = start, then restore (only when it puts back the database), restart (a rollback never takes the helper back)'),
  step: UpdateStep.nullable().describe('One of steps while running; null when ended. host: update the system helper vedette-host (Vedette keeps running; a step that does not succeed ends the run before any image changes); download: fetch and verify the signed images; start: the other services; restore: put back the database from before the update; restart: Vedette itself restarts (the page loses its connection for a moment)'),
  started_at: ts, finished_at: ts.nullable(), user: z.string().describe('"system" for the automatic updater'),
  error: z.string().nullable().describe('Only when failed or reverted: why, in words, naming the service that failed; for the system helper (host step, or host_too_old before it) the sentences S-CORE-2 defines'),
})
export const RunningRevoked = z.object({
  version: z.string().describe('The running release'), reason: z.string().describe('Short English reason signed by the Vedette project'), since: ts,
  action: z.enum(['block_install', 'block_install_and_warn', 'rollback_if_possible']).describe('block_install: the Updates page only; block_install_and_warn and rollback_if_possible: a banner on every page'),
})
export const UpdateCheckError = z.object({
  at: ts, code: z.enum(['update_source_unreachable', 'update_not_published', 'update_check_failed']).describe('update_source_unreachable = the release source could not be reached (network, timeout, an answer other than 200, a 404 for the index once one is stored or for its signature, or for a manifest the index names; the message names the host and the reason in fixed words); update_not_published = only in a record kept by an older version: a 404 for the index on a box that never stored one is a good check with nothing offered; update_check_failed = what arrived did not pass the signature or shape checks, or this build cannot check'),
  message: z.string().describe("The box's own sentence for this failure (the message of the 503/502 answer): fixed words and the configured source host; never text received from the network"),
})
export const AutoUpdateWait = z.object({
  version: z.string().describe('The release on offer that the automatic mode installs once the restart is over'),
  reason: z.enum(['os_reboot']).describe('os_reboot = the box restarts for operating system updates before an install could end, so the automatic mode does not start one now'),
  reboot_at: ts.describe('When the box restarts, as the system helper has it scheduled now'),
})
export const UpdatesState = z.object({
  channel: UpdateChannel, mode: z.enum(['auto', 'manual']), check_enabled: z.boolean(), last_check: ts.nullable().describe('null until the first update check'),
  last_check_error: UpdateCheckError.nullable().describe('The latest update check (Check for releases or the 6-hourly check) failed; null once one succeeds. Kept across restarts; while it is set the automatic mode installs nothing'),
  components: z.array(UpdateComponent), available: z.array(UpdateAvailable), history: z.array(UpdateHistory).describe('Latest 20'), advisories: z.array(Advisory),
  run: UpdateRun.nullable().describe('The software install or rollback running now, or one that ended in the last 24 hours; null otherwise'),
  managed: z.array(ManagedPackage).describe('Packages Vedette pins itself (nmap, OpenCanary, osquery mirror, nuclei templates)'),
  running_revoked: RunningRevoked.nullable().describe('The newest stored update information withdraws the release this box runs (update-manifest §8); null otherwise'),
  stale_since: ts.nullable().describe('The stored update information ran out at this time (its expires_at has passed; update-manifest §4.1, §13 (d)): newer and withdrawn releases may be missing. Null while it is current or none is stored. Never blocks Apply, Rollback or a bundle'),
  auto_wait: AutoUpdateWait.nullable().describe('Automatic mode only: the release on offer waits for a restart of the box (written once per release and restart time, audit update.auto_wait) and installs after it, inside the maintenance window. Null when nothing waits, the restart is no longer scheduled, or a run is going'),
})

// ---- the box's operating system. Runs through the privileged helper `vedette-host`: a fixed list of apt commands, the web never runs a shell (SYS-1). ----
const hhmm = z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/)
export const MaintenanceWindow = z.object({
  mode: z.enum(['always', 'window']).describe('"always" = no restriction; "window" = only on the days and hours below'),
  days: z.array(z.number().int().min(1).max(7)).describe('1 = Monday … 7 = Sunday; used only when mode is "window"'),
  from: hhmm, to: hhmm.describe('Earlier than "from" means it crosses midnight'),
})
export const OsPackage = z.object({ name: z.string(), current: z.string(), new: z.string(), security: z.boolean(), cves: z.array(z.string()).describe('CVE ids fixed by the new version, where known') })
export const OsInfo = z.object({
  distro: z.enum(['ubuntu', 'debian']), name: z.string().describe('For example "Ubuntu 24.04.3 LTS"'), release: z.string(), kernel: z.string(),
  support_end: z.string().describe('End of standard support, YYYY-MM-DD'), extended_end: z.string().nullable().describe('End of extended support (Debian LTS), YYYY-MM-DD'),
  booted_at: ts, last_check: ts, mirrors: z.array(z.string()).describe('Package mirror host names the box contacts'),
})
export const ReleaseUpgrade = z.object({ to: z.string(), steps: z.array(z.string()) }).describe('Guidance only; Vedette never runs a release upgrade')
export const OsState = z.object({
  os: OsInfo.nullable().describe('null until the box first looks for operating system updates (Check now): pending and reboot_reasons are then empty and the rest is core\'s own settings (before it, GET answered 409 no_check_yet)'), pending: z.array(OsPackage),
  reboot_required: z.boolean(), reboot_reasons: z.array(z.string()).describe('Packages that need a reboot to take effect'), reboot_scheduled_at: ts.nullable(),
  auto_security: z.boolean().describe('unattended-upgrades installs security updates by itself'), window: MaintenanceWindow,
  release_upgrade: ReleaseUpgrade.nullable(), busy: z.boolean().describe('An install run is in progress; only one at a time'),
})
export const OsRunResult = z.object({
  installed: z.number().int(), security: z.number().int(), backup: z.string().describe('Database backup taken before the run'),
  health: z.array(z.object({ name: z.string(), ok: z.boolean() })).describe('Checks after the run'), reboot_required: z.boolean(),
})
export const OsRun = z.object({
  id: z.string(), scope: z.enum(['security', 'all']), status: z.enum(['running', 'done', 'failed']), started_at: ts, finished_at: ts.nullable(), user: z.string(),
  lines: z.array(z.string()).describe('apt output so far'), result: OsRunResult.nullable(),
  error: z.string().nullable().describe('Only for a failed run: why, in words (the lines keep the raw output)'),
})
export const BoxBackup = z.object({
  id: z.string(), kind: z.enum(['manual', 'scheduled', 'pre_os_update', 'pre_update', 'pre_restore']).describe('manual = Download backup or a backup by hand; scheduled = taken by the box on its backup schedule (schedule core.backup), with the decryption key, never downloadable; pre_os_update / pre_update / pre_restore = taken by the box before an operating system install, a Vedette update or a restore'),
  created_at: ts, size: z.number().int().describe('Bytes'), includes_key: z.boolean().describe('Holds the decryption key, so it restores on this box without the key file'),
})
export const ScheduledBackups = z.object({
  last: z.object({ created_at: ts, size: z.number().int().describe('Bytes') }).nullable().describe('The newest scheduled backup the box keeps; null when there is none yet'),
  failure: z.object({ at: ts.describe('When the run ended'), reason: z.string().describe('Why, in words'), run_id: z.string().describe('The run, with its log') }).nullable()
    .describe('The latest scheduled backup run when it failed (no backup run has worked since); null otherwise'),
})
export const BoxBackups = z.object({ backups: z.array(BoxBackup).describe('Newest first'), scheduled: ScheduledBackups.describe('The scheduled backups (schedule core.backup): the newest one and the latest failure') })
export const RestoreRun = z.object({
  id: z.string(), backup_id: z.string(), backup_created_at: ts, status: z.enum(['running', 'done', 'reverted', 'failed']).describe('reverted = the restored data did not start, so the box put back the data from before the restore'),
  started_at: ts, finished_at: ts.nullable(), user: z.string(),
  pre_restore_backup_id: z.string().nullable().describe('The copy of the data from before the restore, kept in the list as pre_restore'),
  error: z.string().nullable().describe('Only when not done: why, in words'),
})
export const BackupUpload = z.object({
  id: z.string().describe('The uploaded backup, kept on the box for an hour; POST /core/setup/restore names it'),
  created_at: ts.describe('When the backup was made (its manifest)'),
  org: z.string().describe('The organization the backup holds'),
  users: z.number().int().describe('Active accounts'),
  twofa_users: z.number().int().describe('Active accounts that sign in with two-step: without the decryption key they cannot sign in'),
  admins_without_key: z.number().int().describe('Active administrators who can still sign in when the restore has no decryption key (password sign-in, no two-step); 0 = nobody could run the box without the key'),
  secrets: z.number().int().describe('Saved secrets (AI and feed keys, channel passwords, tokens, two-step keys): without the key they must be entered again'),
  key_included: z.boolean().describe('The password-protected file carried the decryption key and it opens the saved secrets: the restore keeps them and two-step sign-in, and needs no key file. false for a plain file, or when the backup holds no secret'),
})
export const DataBackupUpload = BackupUpload.extend({
  id: z.string().describe('The uploaded backup, kept on the box for an hour; POST /core/data/restore/file names it'),
  box_key: z.boolean().describe('The saved secrets of the backup open with this box\'s own decryption key (a backup of this box): the restore keeps them and two-step sign-in without a key file. false when key_included, or when the backup holds no secret'),
})
export const SetupRestoreRun = z.object({
  status: z.enum(['running', 'done', 'reverted', 'failed']).describe('reverted = the restored data did not start, so the box put back the fresh install'),
  error: z.string().nullable().describe('Only when not done: why, in words'),
})
export const OsRebootBody = z.object({ when: z.enum(['now', 'window', 'custom']), at: z.string().optional().describe('Local time HH:MM, only for "custom"; must fall inside the maintenance window') })
export const UpdateCheck = UpdatesState.extend({ applied: z.number().describe('Items installed automatically in automatic mode') })
export const BundleUpload = z.object({ name: z.string(), size: z.number(), sha256: z.string(), content: z.string().describe('Bundle file content, base64 (UTF-8)') })

// ---- privacy ----
export const PrivacyFlow = z.object({ id: z.number().int().min(1).max(17), state: z.enum(['on', 'off', 'conditional']), control: z.enum(['switch', 'reason']), configured: z.boolean().optional() })
export const CommunitySubmission = z.object({
  at: ts,
  status: z.enum(['sent', 'retry', 'refused', 'failed']).describe('sent: the relay accepted it; retry: a network error, 5xx or 429, sent again the next day; refused: the relay refused it as not well formed, its items dropped; failed: another answer (check the address), tried again the next day'),
  items: z.number().int(),
  accepted: z.number().int(), rejected: z.number().int(),
  message: z.string().nullable(),
})
export const CommunityFeedState = z.object({
  at: ts, version: z.string().nullable(), items: z.number().int().describe('Items of the feed'), matched: z.number().int().describe('Items about a CVE this box has a possible question of'),
  error: z.string().nullable(),
})
export const CommunityIdentitySubmission = CommunitySubmission.extend({
  status: z.enum(['sent', 'retry', 'refused', 'failed', 'not_taken']).describe('As last_submission; not_taken: the relay has no route for software identifications (an older relay an administrator runs), so they are offered again the next day'),
}).describe('The last submission of software identifications (their own run, apart from the research)')
export const CommunityNamesSubmission = CommunityIdentitySubmission.extend({
  items: z.number().int().describe('Program names in the list; accepted and rejected count the list as a whole, since the relay cannot read it'),
}).describe('The last sealed list of the program names this box cannot place (its own run, apart from the research)')
export const CommunityIdentityFeedState = CommunityFeedState.extend({
  matched: z.number().int().describe('Program names the feed gives a product here (items of this box\'s name cleaning, not contradicted by another item)'),
}).describe('The last download of the signed identity feed (software identifications other boxes shared)')
export const CommunityState = z.object({
  share: z.boolean().describe('Send researched product facts to the relay (flow 17)'),
  feed: z.boolean().describe('Receive the signed shared feed'),
  relay_url: z.string().describe('Where sharing sends: the relay address an administrator set, else the one built into this version (relay_builtin); empty: nothing is sent ("No relay configured yet")'),
  relay_default: z.boolean().describe('true: no administrator set an address, so relay_url is the built-in one (empty when this version ships none)'),
  relay_builtin: z.string().describe('The relay address built into this version; empty: it ships none'),
  last_submission: CommunitySubmission.nullable(),
  next_due: ts.nullable().describe('When the next submission may go (at most one a day)'),
  last_feed: CommunityFeedState.nullable(),
  last_identity_submission: CommunityIdentitySubmission.nullable(),
  identity_feed: CommunityIdentityFeedState.nullable(),
  last_names_submission: CommunityNamesSubmission.nullable(),
  example: z.record(z.string(), z.unknown()).describe('An example submission with every field a real one has, one item (no data of this box)'),
  example_identity: z.record(z.string(), z.unknown()).describe('An example submission of software identifications with every field a real one has, one item (no data of this box)'),
})
export const Skips = z.object({ keys: z.array(z.string()).describe('The keys of the skipped prompts') })
export const PrivacyState = z.object({
  flows: z.array(PrivacyFlow).describe('Exactly the flows listed in PRIVACY.md'),
  telemetry: z.object({ enabled: z.boolean(), last_sent: ts.nullable(), payload: z.record(z.string(), z.unknown()).describe('Anonymous-signal payload verbatim, exactly what will be sent next hour') }),
  update_check: z.boolean(),
  community: CommunityState,
})

// ---- connections to devices (S-AI-7, S-RESP-4) ----
// Generic kinds only: src/lib/connections.ts. No vendor field: brand knowledge is template data.
export const ConnectorKind = ConnectionKind
export const CONNECTOR_AUTH = KIND_AUTH
const ConnectorAuthType = z.enum(['none', 'token', 'basic', 'ssh-key'])
export const ConnectorTool = z.object({ name: z.string(), access: z.enum(['read', 'write']), description: z.string(), enabled: z.boolean() })
export const ConnectorPin = z.object({
  kind: z.enum(['tls_sha256', 'tls_roots', 'ssh_hostkey']).describe('tls_sha256 = SHA-256 of the public key (SubjectPublicKeyInfo) of the HTTPS leaf certificate, when no public authority vouches for the chain; tls_roots = a public authority vouched for the chain at the first test, and every later test requires that again (a self-signed certificate is refused); ssh_hostkey = the SSH server host key'),
  value: z.string().describe('tls_sha256: 64 hex characters; tls_roots: "system roots"; ssh_hostkey: key type and SHA256 fingerprint'),
  first_seen: ts,
}).describe('Pinned at the first successful Test (trust on first use). A changed certificate or host key is refused until an administrator forgets the pin')
export const Connector = z.object({
  id: z.string(), name: z.string(), kind: ConnectorKind, target: z.string().describe('Base URL or host:port. "mcp-stdio" rows are not supported'), asset_id: z.string().nullable(),
  auth: z.object({
    type: ConnectorAuthType, header: z.string().nullable().describe('Token sign-in only: the name of the header the token is sent in, for a device whose API wants a key header. null sends Authorization: Bearer <token>. The token itself stays in the vault'), last4: z.string().nullable().describe('Last 4 characters of a token or password; null for an SSH key and for no sign-in. The full secret is never returned (SYS-4)'),
    key_fingerprint: z.string().nullable().describe('SSH key only: SHA256:<base64> fingerprint of the saved private key, like GitHub shows for a key. The mock uses a hash of the key body; the backend computes the public-key fingerprint'),
  }),
  username: z.string().nullable().describe('User name for SSH and for Basic sign-in; null for the other sign-ins'),
  pin: ConnectorPin.nullable().describe('Read-only. null until the first Test, or after the pin was forgotten'),
  allow: z.array(z.string()).describe('Hosts, URL prefixes or commands that may be used through this connection'),
  tools: z.array(ConnectorTool), enabled: z.boolean(), status: z.enum(['ok', 'error', 'untested']), last_test: ts.nullable(),
})
export const ConnectorInput = z.object({
  name: z.string().min(1).max(40), kind: ConnectorKind, target: z.string(), asset_id: z.string().nullable().optional(),
  auth_type: ConnectorAuthType, secret: z.string().optional().describe('Leave blank when editing to keep the old secret'),
  username: z.string().regex(/^[^\s:\p{Cc}\p{Cf}]{1,64}$/u).nullable().optional().describe('Required for SSH and for Basic sign-in (400 username_required); 1 to 64 characters without spaces, colons or control characters; ignored for the other sign-ins'),
  auth_header: z.string().max(64).nullable().optional().describe('Token sign-in only: the header name the token is sent in, for example X-API-Key; empty or null sends Authorization: Bearer <token>. An RFC 7230 token that is not Host, Content-Length, Transfer-Encoding, Connection and the like (400 invalid_auth_header); with another sign-in 400 invalid'),
  clear_pin: z.boolean().optional().describe('true = forget the pinned certificate or host key; the next Test pins again. It is also forgotten when the kind changes or the host or port changes (a trailing slash or path does not count); a change of sign-in keeps it'),
  allow: z.array(z.string()), enabled: z.boolean(), tools: z.array(z.object({ name: z.string(), enabled: z.boolean(), access: z.enum(['read', 'write']).optional().describe('Only for an MCP server (mcp-http): other kinds answer 400 invalid_tool_access, their tools are fixed. A tool found on an MCP server starts as write and off') })).optional().describe('Per-tool enable; tools not listed keep their state'),
})
export const ConnectorTestResult = z.object({ ok: z.literal(true), latency_ms: z.number(), tools_found: z.number().int(), message: z.string(), connector: Connector })

// ---- MCP ----
export const McpToken = z.object({ id: z.string(), name: z.string(), scopes: z.array(z.string()), last4: z.string(), created_at: ts, last_used: ts.nullable() })
export const McpState = z.object({
  enabled: z.boolean(), bind: z.string(), port: z.number(), endpoint: z.string(), tokens: z.array(McpToken),
  listening: z.boolean().describe('The port is open. False while it cannot be opened (another process holds it): do not give a token to that address'),
  listen_error: z.string().nullable().describe('Why the port could not be opened; null while listening'),
  tools: z.array(z.object({ name: z.string(), scope: z.string() })), scopes: z.array(z.string()),
})
export const McpTokenCreated = z.object({ token: z.string().describe('Returned once, at creation'), item: McpToken })

const id = z.object({ id: z.string() })


// ---- the box's network (S-CORE-8) ----
export const IfaceRole = z.enum(['management', 'span', 'unused'])
export const NetInterface = z.object({ name: z.string(), role: IfaceRole, link: z.boolean(), speed: z.string().nullable(), mac: z.string(), address: z.string().nullable().describe('address/prefix, only on the management interface'), span_block: z.string().nullable().describe('Why this card cannot be the SPAN port, in words (a default route goes through it, it has an address, the box\'s own settings give it an address or DHCP, a bond or VLAN is built on it, NetworkManager runs…); null when it can') })
export const Management = z.object({ mode: z.enum(['dhcp', 'static']), address: z.string().nullable(), prefix: z.number().int().nullable(), gateway: z.string().nullable(), dns: z.array(z.string()) })
export const SpanExtract = z.object({ dns: z.boolean(), tls_sni: z.boolean(), http_host: z.boolean(), flows: z.boolean(), headers: z.boolean().describe('The Server line of web replies and the User-Agent of SIP and web requests, from devices on the box\'s own network only (of a web request only the kind of system is kept). On by default') }).describe('What is read from mirrored traffic. Packet contents are never stored.')
export const SpanFilter = z.object({ type: z.enum(['cidr', 'host', 'port']), value: z.string() })
export const SpanConfig = z.object({ enabled: z.boolean(), interface: z.string().nullable().describe('The card saved for SPAN (the person\'s choice). The card the box has set up now is span_status.interface; span_os says why they differ'), extract: SpanExtract, filters: z.array(SpanFilter), cpu_percent: z.number().int().min(5).max(50), memory_mb: z.number().int().min(128).max(2048) })
// What a PUT sends: headers may be left out (a client written before the switch): the stored value stays, on by default
export const SpanConfigPut = SpanConfig.extend({ extract: SpanExtract.extend({ headers: z.boolean().optional().describe('Left out: the stored value stays (on by default)') }) })
export const SpanStatus = z.object({
  verdict: z.enum(['off', 'ok', 'own_only', 'no_traffic', 'no_link', 'sensor_unreachable']).describe('sensor_unreachable = the box could not tell the passive sensor which port to listen on (it is retried at every look); own_only = packets arrive but only the box\'s own; no_traffic = link up, nothing arrives; no_link = no cable signal'),
  interface: z.string().nullable(), packets_per_s: z.number().int(), other_macs: z.number().int().describe('Distinct source MAC addresses other than the box\'s own'), last_packet_at: ts.nullable(),
})
export const SpanOS = z.object({
  status: z.enum(['ok', 'healed', 'restoring', 'card_missing', 'blocked', 'contested', 'has_address', 'released']).describe('How the box keeps its SPAN port: released = a person chose Stop managing, the box removed its settings for the card and keeps nothing; ok = set up as saved; healed = the box put the setting back by itself (shown for 24 hours, then ok); restoring = the box is setting up the saved card again; card_missing = the saved card is not in the box; blocked = it may not or could not set it up (reason says why); contested = something keeps removing the setting and the box stopped putting it back; has_address = the card holds an IP address'),
  reason: z.string().nullable().describe('blocked: not_applied | host_error | edited | newer_file | consent | no_reference | needs_choice | owner_unknown | no_hw_address | rule_ineffective | configured | management | role_vm | role_container | network_manager | no_networkd (older helper) | a span_block code'),
  card: z.string().nullable(), mac: z.string().nullable(), since: ts.nullable(),
  owner: z.enum(['networkd', 'nm', 'ifupdown', 'none']).nullable().describe('The tool that configures the card, for which the box writes its setting: systemd-networkd, NetworkManager, ifupdown (the box comments the card\'s stanza and keeps it up by its udev rule), or none (the box\'s own udev rule keeps it up with no address); null while none or from an older helper'),
  action: z.enum(['reapply', 'take_back', 'choose_card', 'manage_again', 'use_anyway']).nullable().describe('The one thing a person can do here; null = nothing in the app. manage_again = released: Re-apply; use_anyway = a virtual machine or container network uses the card: Re-apply with anyway, next to Choose another card'),
}).describe('The box keeps the SPAN card a person saved (it sets the card up again after a reinstall removed its setting). null on a box Vedette manages, on an older helper, when SPAN is not saved on, and when nothing needs saying')
export const NtpConfig = z.object({ mode: z.enum(['default', 'custom']), servers: z.array(z.string()).describe('Only for mode custom; empty for the default pool') })
export const PendingManagement = z.object({ expires_at: ts, previous_address: z.string().nullable(), window_s: z.number().int().describe('Seconds the box waits for the confirmation (the whole window, not what is left)'), reboot_at: ts.nullable().describe('Set when the box could not go back to the old settings by itself: it restarts at this time, and the saved settings on disk are the old ones') })
export const BoxAddress = z.object({
  address: z.string().nullable().describe('The host name or IPv4 address an administrator saved; null = the default is used'),
  default: z.string().nullable().describe('The management IPv4 address the box reports; null while it has none'),
  previous: z.array(z.string()).describe('Earlier Box addresses the box still answers to (Host and certificate) until an administrator stops it: agents, firewalls and links set up with them keep working'),
  link_base: z.string().nullable().describe('How every link of the box starts now, e.g. https://192.168.1.10:8443; null when the box makes no links (no address known)'),
  self_signed: z.boolean().describe('The box issues its own certificate (it adds the Box address within seconds); false: the owner\'s certificate, which must include it'),
}).describe('the address every link the box makes carries (alert messages, approval links, sign-in mail, block list URL, URL honey tokens, agent install commands); also a name of the box\'s own certificate')
export const BoxAddressBody = z.object({ address: z.string().describe('A host name (vedette.office.lan) or an IPv4 address; no scheme, port or path. Empty = go back to the default') })
export const NetUnmanaged = z.object({
  reason: z.enum(['foreign_netplan', 'no_netplan', 'unreadable', 'ifupdown', 'network_manager', 'left']).describe('foreign_netplan = the server\'s own netplan files set the network (files names them); no_netplan = the server has no netplan, or no netplan file and Vedette never took its network over (ifupdown, NetworkManager alone, its own systemd-networkd files); unreadable = a netplan folder or Vedette\'s own file is not a plain one; ifupdown = ifupdown\'s files (/etc/network/interfaces) set a card of the box; network_manager = NetworkManager runs or is enabled on a box whose network was never handed over to Vedette; left = the machine carries /etc/vedette-leave-network (a test machine): Vedette changes nothing of its management card, its DNS servers or its network file'),
  files: z.array(z.string()).describe('The netplan files that set the network, as full paths (at most 16); empty for the other reasons'),
})
export const ManagementDriftReason = z.enum(['card_gone', 'card_changed', 'foreign_file', 'backend', 'unreadable_record', 'not_plain', 'runtime_differs', 'record_unsettled'])
export const ManagementDrift = z.object({
  state: z.enum(['missing', 'edited', 'not_plain']).describe('missing = the network file Vedette keeps for this box is gone; edited = it holds other bytes than Vedette last confirmed; not_plain = a link or a folder sits at its name'),
  restorable: z.boolean().describe('true: Restore would pass its checks right now (the box runs the recorded settings): it writes the file back (nothing is applied or restarted) and the management form is locked until then; false: the form stays open, because Restore is not the safe fix'),
  reason: ManagementDriftReason.nullable().describe('Why it cannot be restored; null while restorable'),
  expected: z.object({ iface: z.string(), mode: z.enum(['dhcp', 'static']), address: z.string().nullable().describe('address/prefix; null with DHCP'), gateway: z.string().nullable(), dns: z.array(z.string()) }).nullable().describe('The settings of the recorded file; null when this release cannot read the record'),
  expected_sha: z.string().describe('sha256 of the recorded file: send it back to Restore'),
  found_sha: z.string().describe('sha256 of the file that is there now; empty when it is gone or not a plain file: send it back to Restore'),
  edited_copy: z.string().nullable().describe('Where Restore keeps a copy of an edited file on the box'),
  foreign: z.array(z.string()).describe('Other netplan files that stand in the way (full paths)'),
}).describe('The file the box would come up with after a restart is no longer the one Vedette last confirmed')
const sha256 = z.string().regex(/^[0-9a-f]{64}$/)
export const ManagedChangedFile = z.object({
  path: z.string().describe('Full path of the network file'),
  change: z.enum(['edited', 'missing', 'new']).describe('edited = other bytes than recorded; missing = recorded and gone; new = not in the record'),
  restore: z.enum(['write_back', 'remove', 'keep']).describe('What Restore does with it: write_back = the recorded bytes, mode and owner go back; remove = the new file goes (a copy stays on the box); keep = Restore never writes it (cloud-init settings, a file in /run, a link, a file without a copy)'),
})
export const Managed = z.object({
  state: z.enum(['changeable', 'recorded', 'left', 'none']).describe('changeable = Vedette\'s own network file sets the management card, or (reason ifupdown or networkmanager) the card\'s own ifupdown stanza or NetworkManager profile in a shape Vedette carries: Box network changes it through the confirmation window, and the uninstall gives back the files a change wrote; recorded = another setup holds it (reason says which): Vedette keeps a record of the box\'s network files and leaves them as they are; left = the machine carries /etc/vedette-leave-network (a test machine): Vedette changes nothing of its management card; none = the box has not agreed that Vedette manages its network (run install.sh)'),
  reason: z.string().nullable().describe('While recorded, or changeable through a tool (ifupdown, networkmanager): the host\'s reason (netplan_file, networkmanager, ifupdown, ifupdown_option, nm_profile, several_files, lib_or_run_netplan, no_netplan_config, networkd_files, several_cards, renamed, renderer, other_kinds, has_option, waiting, ipv6_only, card_mismatch, not_wired, card_role, cmdline, cloud_init, no_netplan, not_plain, unreadable); a later release may add one. null otherwise'),
  detail: z.string().nullable().describe('The file, key, section or card the reason names; null when none'),
  files: z.array(z.string()).describe('The network files the reason is about (full paths)'),
  record: z.object({ at: ts, files: z.number().int(), truncated: z.boolean().describe('Some files were too many or too large to keep a copy of: Restore is not offered'), connection: z.boolean().describe('The record knows the box\'s connection (Restore needs the box to still run it)') }).nullable().describe('Vedette\'s record of the box\'s network files; null before it made one'),
  changed: z.object({
    files: z.array(ManagedChangedFile),
    restorable: z.boolean().describe('Restore would pass right now'),
    why: z.enum(['truncated', 'runtime_differs', 'no_connection', 'keep_only', 'left', 'pending', 'state']).nullable().describe('Why Restore is not offered; null while restorable'),
    expected: sha256.describe('Digest of the recorded set (paths and hashes, never bytes): send it back'),
    found: sha256.describe('Digest of the files now: send it back'),
  }).nullable().describe('The network files that differ from the record; null when none does'),
  dns_fixed: z.boolean().describe('The box\'s /etc/resolv.conf sets its DNS servers (an ifupdown box where neither resolvconf nor systemd-resolved applies the stanza\'s servers): a static change keeps them, so send the servers management.dns shows, or none (412 dns_not_settable otherwise)'),
}).describe('What Vedette does with the box\'s own connection').meta({ id: 'NetworkManaged' }) // one shared schema: every route that answers the network page carries it
export const RecordedRestoreBody = z.object({ expected: sha256, found: sha256 }).describe('The record and the files as the page showed them (managed.changed): a second tab cannot restore over newer files')
export const RecordedKeepBody = z.object({ found: sha256 }).describe('The files as the page showed them (managed.changed.found)')
export const RestoreBody = z.object({ expected_sha: z.string().regex(/^[0-9a-f]{64}$/), found_sha: z.string().regex(/^([0-9a-f]{64})?$/) }).describe('The record and the file as the page showed them: a second tab cannot restore over a newer file')
export const NetworkState = z.object({
  interfaces: z.array(NetInterface), management: Management, box_address: BoxAddress, span: SpanConfig, span_status: SpanStatus, span_os: SpanOS.nullable(), ntp: NtpConfig,
  default_ntp: z.string(), decoy_ips: z.array(z.string()), pending: PendingManagement.nullable().describe('A management address change waiting for confirmation from the new address; the box reverts at expires_at'),
  management_drift: ManagementDrift.nullable().describe('Set when the network file Vedette keeps for this box is missing, edited or not a plain file: the box still runs its settings but would come up without them after a restart. null otherwise'),
  update_notice: z.boolean().describe('The box began to keep its network cards set up by itself with an update, and an administrator has not dismissed the notice yet'),
  managed: Managed.nullable().describe('What Vedette does with the box\'s own connection; null from a host too old to say'),
  unmanaged: NetUnmanaged.nullable().describe('Set when the box\'s network is set outside Vedette (the installer did not hand it over): the management address cannot be changed here (409 net_backend_unsupported); a SPAN port can still be chosen among the cards with no span_block (the box brings it up with no address and leaves the management card alone); NTP and the Box address work as ever. null when Vedette manages the network'),
})
export const ManagementBody = z.object({
  mode: z.enum(['dhcp', 'static']), address: z.string().optional(), prefix: z.number().int().optional(), gateway: z.string().optional(), dns: z.array(z.string()).optional(),
  confirm: z.boolean().optional().describe('Required when the address, prefix, gateway or mode changes: 409 confirm_required (with new_ip; null with DHCP, where the server picks the address) otherwise. DNS-only changes apply at once. dhcp with any static field: 400 dhcp_no_static'),
})

// ---- schedules (core/schedule): every schedule a person can set, one model and one editor ----
const clockTime = z.string().regex(/^([01][0-9]|2[0-3]):[0-5][0-9]$/).describe('HH:MM, 00:00 to 23:59, in the box\'s time zone')
const isoWeekday = z.number().int().min(1).max(7).describe('1 = Monday ... 7 = Sunday')
export const ScheduleFreq = z.enum(['interval', 'daily', 'weekly', 'monthly', 'once']).describe('interval: every every_minutes (with at_time, a whole number of days: every N days at that time); daily at at_time; weekly on weekdays at at_time; monthly on month_day at at_time; once at once_at')
export const ScheduleWindowMode = z.enum(['global', 'none', 'custom']).describe('global: it starts only inside the box\'s scan window (Scans › Scan policy), and a due time outside it waits for it to open; none: at any time; custom: only inside its own days and hours (window_days, window_from, window_to), and a due time outside them moves to their next opening')
export const ScheduleRule = z.object({
  freq: ScheduleFreq,
  every_minutes: z.number().int().min(1).max(527040).nullable().describe('interval only: 1 minute to 366 days'),
  at_time: clockTime.nullable().describe('daily, weekly, monthly; interval only when every_minutes is whole days. A time the clocks skip when summer time starts comes due when they jump; a time they show twice comes due once'),
  weekdays: z.array(isoWeekday).min(1).max(7).nullable().describe('weekly only'),
  month_day: z.number().int().min(0).max(31).nullable().describe('monthly only: 1 to 31, a month without that day runs on its last day; 0 = the last day'),
  once_at: ts.nullable().describe('once only'),
  tz: z.string().max(64).optional().describe('Always "org": every schedule reads its times in the box\'s time zone (Settings › General). Kept for clients of earlier versions: a value sent is ignored, and a zone an earlier version stored is read as the box\'s'),
  window: ScheduleWindowMode,
  window_days: z.array(isoWeekday).min(1).max(7).nullable().describe('custom window only'),
  window_from: clockTime.nullable().describe('custom window only: when it opens'),
  window_to: clockTime.nullable().describe('custom window only: when it closes; earlier than window_from = it crosses midnight and belongs to the day it opens on; equal = the whole day'),
}).describe('When a schedule comes due. The fields its frequency does not use are null (the box clears them when it saves)')
export const ScheduleLimits = z.object({
  freqs: z.array(ScheduleFreq).describe('The frequencies its owner allows'),
  min_every_minutes: z.number().int(), max_every_minutes: z.number().int(),
  windows: z.array(ScheduleWindowMode).describe('The window modes its owner allows'),
  reason: z.string().describe('Why the choices are limited, shown next to them (e.g. "Sources ask clients not to poll more often."); empty when they are not'),
})
export const Schedule = z.object({
  owner_key: z.string().describe('What the schedule starts: scan.vuln, inventory.sweep, exposure.target:<id>, reports.def:<id>, feeds.source:<id>, ...'),
  module: z.string().describe('The module that owns it: a due time is skipped while it is off'),
  saved: z.boolean().describe('false: nobody saved it yet; enabled and rule are its default'),
  enabled: z.boolean(),
  paused_until: ts.nullable().describe('Due times before it are skipped: the next one counts from it'),
  rule: ScheduleRule,
  zone: z.string().describe('The IANA zone the rule is read in: the box\'s (Settings › General)'),
  next_due_at: ts.nullable().describe('null while off or when it never comes due again (a once rule that ran)'),
  upcoming: z.array(ts).max(3).describe('The next three start times: a due time in the past starts now, and one outside the scan window when it opens'),
  waiting_for: z.string().nullable().describe('Due, and held: what it waits for ("The scan window to open")'),
  last_due_at: ts.nullable(),
  last_run_id: z.string().nullable().describe('The run it last started (also by Run once now): open it at /runs/<id>'),
  last_skip_reason: z.string().nullable().describe('Why the last due time did not start anything ("The run it started at 20 Nov 2026, 23:00 had not ended.", "Its module is off."); null once a due time starts'),
  last_skip_at: ts.nullable(),
  updated_by: z.string().nullable().describe('Who last changed it (an email, or system for a default); null while not saved'),
  updated_at: ts.nullable(),
  limits: ScheduleLimits,
  edit_role: z.enum(['operator', 'admin']).describe('Who may change it and run it once'),
})
export const ScheduleSave = z.object({
  enabled: z.boolean(),
  paused_until: ts.nullable().optional().describe('Skip the due times before this; null or a past time: not paused'),
  rule: ScheduleRule,
})
export const SchedulePreviewBody = z.object({
  owner_key: z.string().max(160).optional().describe('Apply this owner\'s limits (400 invalid with the reason when the rule breaks them)'),
  rule: ScheduleRule,
  paused_until: ts.nullable().optional(),
})
export const SchedulePreview = z.object({ zone: z.string(), upcoming: z.array(ts).max(3).describe('The next three start times if the rule were saved now') })
const scheduleKey = z.object({ owner_key: z.string().max(160).regex(/^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+(:[A-Za-z0-9._-]{1,96})?$/) })

export const endpoints = defineEndpoints([
  // base
  { method: 'get', path: '/me', summary: 'The signed-in user (401 when not signed in)', stories: ['S-CORE-3'], role: 'viewer', response: Me },
  { method: 'get', path: '/setup', summary: 'Whether first-run setup is done', stories: ['S-CORE-1'], role: 'public', response: SetupStatus },
  { method: 'post', path: '/auth/login', summary: 'Sign in with email and password (plus the two-step code when on: without it the answer is 200 with ok false and twofa, and email-code users get a code sent). An expired temporary password is 400 temp_password_expired', stories: ['S-CORE-3'], role: 'public', body: LoginBody, response: LoginResult },
  { method: 'post', path: '/auth/login/resend-code', summary: 'Send a new two-step email code during sign-in (needs the password again; 429 resend_too_soon within 60 s, too_many_codes after 5 per hour)', stories: ['S-CORE-3'], role: 'public', body: z.object({ email: z.string(), password: z.string() }), response: EmailCodeSent },
  { method: 'post', path: '/auth/logout', summary: 'Sign out', stories: ['S-CORE-3'], role: 'public', response: null },
  { method: 'get', path: '/modules', summary: 'On/off state of every module', stories: ['S-CORE-1'], role: 'viewer', response: ModulesResponse },
  { method: 'patch', path: '/modules/{id}', summary: 'Turn a module on or off; turning on with missing dependencies gives 409 missing_dependencies; turning on a module this install cannot run (available false) gives 409 not_appliance', stories: ['S-CORE-1'], role: 'admin',
    params: id, body: z.object({ enabled: z.boolean(), with_dependencies: z.boolean().optional() }), response: ToggleResponse },
  // initial setup
  { method: 'get', path: '/core/setup/modules', summary: 'Modules and dependencies for the bundle step (does not reveal what is on), the install kind for the setup code hint and the modules this install cannot run, and the built-in shared research relay address', stories: ['S-CORE-1'], role: 'public', response: z.object({ modules: z.array(SetupModule), install: InstallKind, lan: z.string().nullable().describe('The network of the box\'s management address (CIDR, like 10.142.0.0/24), offered as the first range of the network step; null when setup is done, on a container-only install, or when the box has no private IPv4 address'), box_network: z.enum(['changeable', 'recorded', 'left']).nullable().describe('What Vedette does with the box\'s own connection, for the network step: changeable = Box network can change its address; recorded = Vedette manages it and left it as it was, changing its address from Vedette comes in a later version for this setup; left = a test machine whose connection Vedette leaves as it is. No card or address is named. null when setup is done, on a container-only install, or when the box has not agreed (it was not installed with install.sh)'), community_relay: z.string().describe('The relay address built into this version that the shared research box of the setup form sends to (Privacy flow 17); empty: it ships none, so nothing is sent until an administrator sets one') }) },
  { method: 'post', path: '/core/setup/restore/upload', summary: 'First-run restore, step 1: upload a backup downloaded from Settings -> Data (the .tar.gz, or the password-protected .tar.gz.age with X-Backup-Password, as the body). Only before setup is done (409 already_setup) and with the setup code (403 invalid_setup_code, 429 rate_limited like setup). The box checks the file (400 not_a_backup: not a Vedette backup, damaged, or of a box never set up; 409 schema_newer: made by a newer Vedette), keeps it for an hour and says what it holds and what the decryption key changes. A password-protected file carries the decryption key inside its encryption (key_included); a key inside it that opens none of the saved secrets of the backup, or a damaged one, is 400 not_a_backup. 409 not_appliance on a container-only install, 409 busy while another upload is checked, 409 low_disk, 413 over 4 GiB', stories: ['S-CORE-1'], role: 'public',
    headers: z.object({ 'X-Setup-Code': z.string().optional().describe('The setup code from the box\'s log, as for POST /core/setup'), 'X-Backup-Password': z.string().optional().describe('The password of a backup downloaded with one, as base64 of its UTF-8 bytes. A password-protected file without it is 409 backup_password_required; a wrong one is 400 wrong_backup_password, counted like a wrong setup code (429 rate_limited)') }), body: 'file', response: BackupUpload },
  { method: 'post', path: '/core/setup/restore', status: 202, summary: 'First-run restore, step 2: restore the uploaded backup as the box\'s data, with the setup code. With key (the key file downloaded from Settings -> Data, base64), or without one when the upload carried the key (key_included), the saved secrets and two-step sign-in come back; a key that is not 32 bytes is 400 invalid_key, one that opens none of the backup\'s secrets 400 wrong_key, before anything changes. Without key, a backup that holds secrets needs confirm_without_key: true (409 confirm_required). 404 upload_unknown when the upload is gone (older than an hour); 409 already_setup, busy, low_disk, schema_newer, not_appliance as for a restore', stories: ['S-CORE-1'], role: 'public',
    body: z.object({ setup_code: z.string(), upload_id: z.string(), key: z.string().optional().describe('The decryption key file, base64'), confirm_without_key: z.boolean().optional().describe('Required (true) without key when the backup holds secrets: they are lost and two-step users cannot sign in'), accept_terms: z.boolean().optional().describe('true = the operator read, understood and agrees to the terms of use; anything else gives 400 terms_not_accepted, judged right after the setup code') }), response: SetupRestoreRun },
  { method: 'get', path: '/core/setup/restore', summary: 'The first-run restore while setup is open: running, or how it ended (reverted, failed); null before one. Once setup is done it is done (a restore that succeeded brings an organization that finished setup), whoever finished setup: nothing more than GET /setup says', stories: ['S-CORE-1'], role: 'public', response: SetupRestoreRun.nullable() },
  { method: 'post', path: '/core/setup', summary: 'First-run setup: create the organization and administrator, choose a module bundle, or use sample data. A bundle leaves out the modules this install cannot run (available false); naming one under custom gives 409 not_appliance', stories: ['S-CORE-1'], role: 'public', body: SetupPayload, response: Ok },
  { method: 'get', path: '/core/auth-options', summary: 'Whether the sign-in page shows the SSO button', stories: ['S-CORE-3'], role: 'public', response: AuthOptions },
  { method: 'post', path: '/auth/oidc/start', summary: 'Start an SSO sign-in: returns the identity provider address to open, with state, nonce and a PKCE challenge, and a binding the page keeps until the callback. 400 oidc_off when SSO is off or not set up, 502 idp_unreachable when the discovery document cannot be read, 429 rate_limited', stories: ['S-CORE-3'], role: 'public', response: OidcStart },
  { method: 'post', path: '/auth/oidc/callback', summary: 'Finish an SSO sign-in: the page posts the code and state from /sso/callback with its binding; the box exchanges the code, checks the ID token and signs the person in like a password sign-in (session and CSRF cookies). 400 sso_expired, 400 sso_failed, 403 no_access, 403 email_unverified, 403 disabled, 409 email_in_use, 502 idp_unreachable', stories: ['S-CORE-3'], role: 'public', body: OidcCallback, response: Ok },
  // chung
  { method: 'get', path: '/core/terms', summary: 'The terms of use this box ships and who accepted them, when and which version; the text is TERMS.md, which the interface carries', stories: ['S-CORE-1'], role: 'viewer', response: TermsState },
  { method: 'get', path: '/core/status', summary: 'Health basics of the box for every role: free and total disk space of the data directory, how the newest scheduled backup ended, and when the last match pass ran. Each part is null when its source is missing', stories: ['S-CORE-1'], role: 'viewer', response: BoxStatus },
  { method: 'get', path: '/core/general', summary: 'Organization name and the box\'s time zone, and whether the operating system uses that zone too', stories: ['S-CORE-1'], role: 'viewer', response: GeneralView },
  { method: 'put', path: '/core/general', summary: 'Save organization name and the box\'s time zone: the schedules move with it and the box sets the operating system to it (os_time_zone says how that went; the save stands either way)', stories: ['S-CORE-1'], role: 'admin', body: GeneralSettings, response: GeneralView },
  // account
  { method: 'get', path: '/core/account', summary: 'My profile and sign-in sessions', stories: ['S-CORE-3'], role: 'viewer', response: Account },
  { method: 'patch', path: '/core/account', summary: 'Change display name', stories: ['S-CORE-3'], role: 'viewer', body: z.object({ name: z.string() }), response: Ok },
  { method: 'post', path: '/core/account/password', summary: 'Change password (needs the current password). The same call ends the temporary-password limit: the new password must differ from the temporary one', stories: ['S-CORE-3'], role: 'viewer', body: z.object({ current: z.string(), next: z.string() }), response: Ok },
  { method: 'post', path: '/core/account/2fa/start', summary: 'Authenticator app: create a TOTP key waiting for confirmation (needs the current password; wrong password 400 wrong_password, counted like a failed sign-in)', stories: ['S-CORE-3'], role: 'viewer', body: z.object({ password: z.string() }), response: TotpStart },
  { method: 'post', path: '/core/account/2fa/confirm', summary: 'Authenticator app: confirm the TOTP key with a 6-digit code to turn on two-step sign-in', stories: ['S-CORE-3'], role: 'viewer', body: z.object({ code: z.string() }), response: Ok },
  { method: 'post', path: '/core/account/2fa/email/start', summary: 'Email code: send a 6-digit code to my own sign-in email (409 when the email channel is not ready or two-step is already on; same limits as sign-in codes; needs the current password)', stories: ['S-CORE-3'], role: 'viewer', body: z.object({ password: z.string() }), response: EmailCodeSent },
  { method: 'post', path: '/core/account/2fa/email/confirm', summary: 'Email code: enter the code to prove the mailbox works and turn on two-step sign-in (expires in 10 min, single use, 5 wrong tries cancel it)', stories: ['S-CORE-3'], role: 'viewer', body: z.object({ code: z.string() }), response: Ok },
  { method: 'post', path: '/core/account/2fa/disable', summary: 'Turn off two-step sign-in (needs the password)', stories: ['S-CORE-3'], role: 'viewer', body: z.object({ password: z.string() }), response: Ok },
  { method: 'delete', path: '/core/account/sessions/{id}', summary: 'End one of my other sessions', stories: ['S-CORE-3'], role: 'viewer', params: id, response: null },
  { method: 'post', path: '/core/account/sessions/revoke-others', summary: 'End all my other sessions', stories: ['S-CORE-3'], role: 'viewer', response: z.object({ ok: z.literal(true), revoked: z.number() }) },
  // users, OIDC
  { method: 'get', path: '/core/users', summary: 'List users', stories: ['S-CORE-3'], role: 'admin', response: z.object({ items: z.array(AdminUser) }) },
  { method: 'post', path: '/core/users', status: 201, summary: 'Create a user with a role; returns a temporary password once. The user must change it at first sign-in and it expires after 72 hours', stories: ['S-CORE-3'], role: 'admin', body: z.object({ name: z.string(), email: z.string(), role: Role }), response: UserCreated },
  { method: 'patch', path: '/core/users/{id}', summary: 'Change role or disable/re-enable; blocks disabling yourself and removing the last administrator', stories: ['S-CORE-3'], role: 'admin',
    params: id, body: z.object({ role: Role.optional(), disabled: z.boolean().optional() }), response: z.object({ user: AdminUser }) },
  { method: 'post', path: '/core/users/{id}/reset-password', summary: 'Reset password: temporary password once (changed at first sign-in, expires after 72 hours), ends all of that user\'s sessions', stories: ['S-CORE-3'], role: 'admin', params: id, response: z.object({ temp_password: z.string() }) },
  { method: 'post', path: '/core/users/{id}/2fa/reset', summary: 'Reset two-step sign-in for a user who lost the phone or mailbox: turns it off and writes an audit entry (an administrator cannot reset their own)', stories: ['S-CORE-3'], role: 'admin', params: id, response: Ok },
  // Internet access
  { method: 'get', path: '/core/internet', summary: 'How the box reaches the Internet: directly or through a proxy (the password is never returned)', stories: ['S-CORE-8'], role: 'admin', response: InternetAccess },
  { method: 'put', path: '/core/internet', summary: 'Set or remove the proxy; it applies at once to every download of the box, and the data sources that could not connect are tried again now', stories: ['S-CORE-8'], role: 'admin', body: InternetAccessSave, response: InternetAccess },
  { method: 'post', path: '/core/internet/test', summary: 'Try to reach the sites the box needs with these settings, without saving them', stories: ['S-CORE-8'], role: 'admin', body: InternetAccessSave, response: InternetTest },
  { method: 'get', path: '/core/oidc', summary: 'OIDC sign-in settings (secret shows only the last 4 characters)', stories: ['S-CORE-3'], role: 'admin', response: OidcConfig },
  { method: 'put', path: '/core/oidc', summary: 'Save OIDC settings', stories: ['S-CORE-3'], role: 'admin', body: OidcSave, response: OidcConfig },
  { method: 'post', path: '/core/oidc/test', summary: 'Try reading the IdP discovery document', stories: ['S-CORE-3'], role: 'admin', response: OidcTest },
  // audit
  { method: 'get', path: '/core/audit', summary: 'Audit log filtered by text, user, group and date, newest first, one page of at most 200 rows (offset, limit); total counts every matching row', stories: ['S-CORE-3'], role: 'admin', query: AuditListQuery, response: AuditResult, example: { query: { group: 'core' } } },
  { method: 'get', path: '/core/health/problems', summary: 'The system log: what worked and turned bad, open problems first, one page (offset, limit). Problems of accounts are left out for anyone but an administrator', stories: ['S-CORE-2'], role: 'viewer', query: HealthListQuery, response: HealthProblems, example: { query: { state: 'open' } } },
  { method: 'get', path: '/core/health/problems/export', summary: 'Export the system log to CSV with the same filters; the download is audited', stories: ['S-CORE-2'], role: 'admin', query: HealthFilter, response: 'file' },
  { method: 'get', path: '/core/health/lines', summary: 'Technical warnings and errors of the box, folded by message, latest first', stories: ['S-CORE-2'], role: 'admin', query: HealthLineQuery, response: HealthLines, example: { query: {} } },
  { method: 'get', path: '/core/audit/export', summary: 'Export the audit log to CSV with the same filters', stories: ['S-CORE-3'], role: 'admin', query: AuditQuery, response: 'file' },
  // updates
  { method: 'get', path: '/core/updates', summary: 'Versions, new builds, history and security advisories of Vedette', stories: ['S-CORE-2'], role: 'viewer', response: UpdatesState },
  { method: 'patch', path: '/core/updates', summary: 'Change channel (stable/beta) and mode (automatic/manual)', stories: ['S-CORE-2'], role: 'admin', body: z.object({ channel: UpdateChannel.optional(), mode: z.enum(['auto', 'manual']).optional() }), response: UpdatesState },
  { method: 'post', path: '/core/updates/check', summary: 'Check for updates now (409 when turned off under Privacy; 200 with nothing available when the source publishes no release)', stories: ['S-CORE-2'], role: 'operator', response: UpdateCheck },
  { method: 'post', path: '/core/updates/apply', summary: 'Install the new version of one component; for the software it starts a run (UpdatesState.run, 409 busy while one runs)', stories: ['S-CORE-2'], role: 'admin', body: z.object({ component: z.string() }), response: UpdatesState },
  { method: 'post', path: '/core/updates/rollback', summary: 'Go back to the previous version of one component; 409 confirm_required when it restores the database and confirm_data_loss is not true', stories: ['S-CORE-2'], role: 'admin', body: z.object({ component: z.string(), confirm_data_loss: z.boolean().optional().describe('Required (true) when the component has rollback_restores_data') }), response: UpdatesState },
  { method: 'get', path: '/core/updates/os', summary: 'Operating system of the box: release, kernel, end of support, pending packages, reboot state, maintenance window', stories: ['S-CORE-7'], role: 'viewer', response: OsState },
  { method: 'post', path: '/core/updates/os/check', summary: 'Run the equivalent of apt update now (409 when update checks are off under Privacy)', stories: ['S-CORE-7'], role: 'operator', response: OsState },
  { method: 'post', path: '/core/updates/os/install', status: 202, summary: 'Install security updates or all updates through vedette-host; one run at a time (409 when busy), database backup first', stories: ['S-CORE-7'], role: 'admin', body: z.object({ scope: z.enum(['security', 'all']) }), response: OsRun },
  { method: 'get', path: '/core/updates/os/run', summary: 'The current or latest install run with its live apt output; null before the first run', stories: ['S-CORE-7'], role: 'viewer', response: OsRun.nullable() },
  { method: 'patch', path: '/core/updates/os/settings', summary: 'Turn automatic security updates (unattended-upgrades) on/off and set the maintenance window', stories: ['S-CORE-7'], role: 'admin', body: z.object({ auto_security: z.boolean().optional(), window: MaintenanceWindow.optional() }), response: OsState },
  { method: 'post', path: '/core/updates/os/reboot', summary: 'Reboot now, at the next maintenance window, or at a chosen time inside the window; 409 while an install runs', stories: ['S-CORE-7'], role: 'admin', body: OsRebootBody, response: OsState },
  { method: 'delete', path: '/core/updates/os/reboot', summary: 'Cancel a scheduled reboot', stories: ['S-CORE-7'], role: 'admin', response: OsState },
  { method: 'get', path: '/core/updates/bundle', summary: 'Export a signed offline bundle for an air-gapped box', stories: ['S-CORE-2'], role: 'operator', response: 'file' },
  { method: 'post', path: '/core/updates/bundle', summary: 'Import an offline bundle; a bad signature is rejected', stories: ['S-CORE-2'], role: 'admin', body: BundleUpload, response: z.object({ applied: z.number(), state: UpdatesState }) },
  // privacy
  // optional prompts an administrator skipped
  { method: 'get', path: '/core/skips', summary: 'The optional prompts an administrator skipped', stories: ['S-NOT-1', 'S-CORE-7'], role: 'viewer', response: Skips },
  { method: 'post', path: '/core/skips', summary: 'Skip an optional prompt (skip: true) or bring it back. Keys: alert_channel, os_upgrade:<release>, ai_budget:<box or profile id>:<renewal day>; any other is 400 invalid_key', stories: ['S-NOT-1', 'S-CORE-7'], role: 'admin', body: z.object({ key: z.string().max(100), skip: z.boolean() }), response: Skips },
  { method: 'get', path: '/core/privacy', summary: 'The data flows leaving the box and the verbatim anonymous-signal payload', stories: ['S-CORE-4'], role: 'viewer', response: PrivacyState },
  { method: 'patch', path: '/core/privacy', summary: 'Turn the anonymous signal, update checks and the shared research (send, receive, relay address) on/off', stories: ['S-CORE-4'], role: 'admin', body: z.object({ telemetry: z.boolean().optional(), update_check: z.boolean().optional(), community_share: z.boolean().optional(), community_feed: z.boolean().optional(), community_relay_url: z.string().optional().describe('https on a public name, port 443; empty clears it, so the built-in address (relay_builtin) is used again. Anything else: 400 invalid_relay_url') }), response: PrivacyState },
  // MCP
  { method: 'get', path: '/core/connections', summary: 'Connections to devices and services that response actions and the AI use: HTTP API, SSH, RESTCONF, automation platform, MCP server', stories: ['S-AI-7', 'S-RESP-4'], role: 'admin', response: z.object({ items: z.array(Connector) }) },
  { method: 'post', path: '/core/connections', status: 201, summary: 'Add a connection with its allow-list. Write tools start off and run only through approved response actions. "mcp-stdio" is refused: 400 kind_unsupported. The address may be public when the administrator declares it (privacy flow 12)', stories: ['S-AI-7', 'S-RESP-4'], role: 'admin', body: ConnectorInput, response: Connector },
  { method: 'put', path: '/core/connections/{id}', summary: 'Edit a connection, its allow-list and per-tool enable (blank secret = keep the old one; clear_pin = forget the pin)', stories: ['S-AI-7', 'S-RESP-4'], role: 'admin', params: z.object({ id: z.string() }), body: ConnectorInput, response: Connector },
  { method: 'delete', path: '/core/connections/{id}', summary: 'Delete a connection; 409 in_use while a response change made through it is still in force', stories: ['S-AI-7', 'S-RESP-4'], role: 'admin', params: z.object({ id: z.string() }), response: null },
  { method: 'post', path: '/core/connections/{id}/test', summary: 'Test a connection, pin its certificate or host key on first use, and refresh its tool list', stories: ['S-AI-7', 'S-RESP-4'], role: 'admin', params: z.object({ id: z.string() }), response: ConnectorTestResult },
  { method: 'get', path: '/core/mcp', summary: 'MCP server state, tokens (last 4 characters only) and the read-only tool list. The server is the mcp-server module: turn it on and off with PATCH /modules/mcp-server; while it is off every /core/mcp path answers 404', stories: ['S-MCP-1'], role: 'admin', response: McpState },
  { method: 'post', path: '/core/mcp/tokens', status: 201, summary: 'Create a read-only token by scope; returns the full token once. At most 10 tokens (400 too_many)', stories: ['S-MCP-1'], role: 'admin', body: z.object({ name: z.string(), scopes: z.array(z.string()) }), response: McpTokenCreated },
  { method: 'delete', path: '/core/mcp/tokens/{id}', summary: 'Revoke an MCP token', stories: ['S-MCP-1'], role: 'admin', params: id, response: null },
  // data
  { method: 'get', path: '/core/data/backup', summary: 'Download a backup without a password (password hashes, never passwords or the decryption key): the same as POST /core/data/backup with no password', stories: ['S-CORE-1'], role: 'admin', response: 'file' },
  { method: 'post', path: '/core/data/backup', summary: 'Download a backup (password hashes, never passwords). With password, the file is encrypted while it streams in the age format (age-encryption.org/v1, scrypt passphrase; vedette-backup-<date>-<time>.tar.gz.age) and carries the decryption key inside the encryption, so a restore on a new box keeps the saved secrets and two-step sign-in: the first-run restore asks for the password, and `age -d` opens it offline into one tar.gz stream of vedette.key, manifest.json and vedette.db. 409 key_unreadable when the key file cannot be read (before anything is made). Without password the file never holds the key. The password follows the sign-in password policy (400 weak_password) and is never stored, logged or audited; it cannot be recovered. Without password, the plain .tar.gz as GET. 409 busy, 429 rate_limited, 409 low_disk, 409 not_appliance as GET', stories: ['S-CORE-1'], role: 'admin',
    body: z.object({ password: z.string().max(256).optional().describe('Encrypt the file with this password (12 to 256 characters). Omitted or empty: not encrypted') }), response: 'file' },
  { method: 'get', path: '/core/logs/export', summary: 'Download the box logs (audit, AI activity, response, scan probes, alerts, device logs, known-bad addresses, honeypot hits) as one JSON or CSV file; secrets are removed, hash-chained logs keep their hashes for offline verification; a category whose module has no log source yet is listed as missing; chained categories (audit, response, AI activity) are exported unscrubbed with their chain anchor and head; one download at a time (409 busy), at most one a minute (429 rate_limited), over 128 MB is refused (413 logs_too_large); the download, and a refusal, are audited', stories: ['S-CORE-6'], role: 'admin', query: z.object({ categories: z.string().optional().describe('Comma list: audit, ai_activity, response, scan_probes, alerts, device_logs, known_bad, honeypot; none or an unknown one is 400 invalid_categories'), from: z.string().optional().describe('Start date, YYYY-MM-DD, inclusive, in the organization time zone'), to: z.string().optional().describe('End date, YYYY-MM-DD, inclusive, in the organization time zone; before from is 400 invalid_range'), format: z.string().optional().describe('json (default) or csv; anything else is 400 invalid_format') }), response: 'file', example: { query: { categories: 'audit,ai_activity', format: 'json' } } },
  { method: 'get', path: '/core/data/backups', summary: 'Backups the operating system helper keeps on this box, and the state of the scheduled backups; 409 not_appliance on a container-only install', stories: ['S-CORE-1'], role: 'admin', response: BoxBackups },
  { method: 'post', path: '/core/data/restore', status: 202, summary: 'Restore a backup kept on this box: core first takes a copy of the current data, kept as a pre_restore backup, and the helper puts it back by itself when the restored data does not start. 409 confirm_required without confirm_data_loss: true; 404 backup_unknown; then the current password (400 wrong_password, counted like a failed sign-in, 429 rate_limited) and, when two-step sign-in is on, a fresh code (400 code_required / invalid_code), as for the purge; 409 busy, low_disk, schema_newer, not_appliance; 412 secrets_missing; 502 checksum_mismatch', stories: ['S-CORE-1'], role: 'admin', body: z.object({ backup_id: z.string(), confirm_data_loss: z.boolean().optional().describe('Required (true): everything written since the backup is replaced'), password: z.string(), code: z.string().optional() }), response: RestoreRun },
  { method: 'post', path: '/core/data/restore/upload', summary: 'Restore from a file, step 1: upload a backup downloaded from Settings -> Data (the .tar.gz, or the password-protected .tar.gz.age with X-Backup-Password, as the body). The box checks the file as the first-run upload does (400 not_a_backup: not a Vedette backup, damaged, or of a box never set up; 409 schema_newer: made by a newer Vedette), keeps it for an hour (one upload at a time: a new one replaces it) and says what it holds and whether the saved secrets come back (key_included: the key inside the protected file opens them; box_key: this box\'s own key opens them). Nothing on the box changes. A wrong password is 400 wrong_backup_password, counted like a wrong setup code (429 rate_limited); a protected file without one 409 backup_password_required. 409 busy while another upload is checked or a restore or update runs, 409 low_disk, 409 not_appliance, 413 over 4 GiB', stories: ['S-CORE-1'], role: 'admin',
    headers: z.object({ 'X-Backup-Password': z.string().optional().describe('The password of a backup downloaded with one, as base64 of its UTF-8 bytes') }), body: 'file', response: DataBackupUpload },
  { method: 'post', path: '/core/data/restore/file', status: 202, summary: 'Restore from a file, step 2: restore the uploaded backup as this box\'s data. As a restore of a kept backup: 409 confirm_required without confirm_data_loss: true, then the current password (400 wrong_password, counted like a failed sign-in, 429 rate_limited) and, when two-step sign-in is on, a fresh code (400 code_required / invalid_code); core first takes a copy of the current data, kept as a pre_restore backup and put back by the helper when the restored data does not start. The saved secrets come back with the key inside a protected file (key_included), with this box\'s own key when it opens them (box_key), or with key (the key file of the box the backup comes from, base64: 400 invalid_key when not 32 bytes, 400 wrong_key when it opens none of them); otherwise confirm_without_key: true is required (409 confirm_required). Everything is checked before anything changes. 404 upload_unknown when the upload is gone (older than an hour); 409 busy, low_disk, schema_newer, not_appliance as for a restore', stories: ['S-CORE-1'], role: 'admin',
    body: z.object({ upload_id: z.string(), confirm_data_loss: z.boolean().optional().describe('Required (true): everything written since the backup is replaced'), password: z.string(), code: z.string().optional(), key: z.string().optional().describe('The decryption key file, base64'), confirm_without_key: z.boolean().optional().describe('Required (true) when the backup holds secrets that neither its own key nor this box\'s key opens: they are lost and two-step users cannot sign in') }), response: RestoreRun },
  { method: 'get', path: '/core/data/restore/run', summary: 'The current or latest restore run; null before the first one', stories: ['S-CORE-1'], role: 'admin', response: RestoreRun.nullable() },
  { method: 'post', path: '/core/data/key', summary: 'Download the decryption key once, to keep apart from the backups: without it a backup restores on another box with its saved secrets and two-step sign-in lost. The current password (400 wrong_password, counted like a failed sign-in, 429 rate_limited) and, when two-step sign-in is on, a fresh code (400 code_required / invalid_code), as for the purge; audited (data.key_download). The 32 bytes of vedette.key, never logged', stories: ['S-CORE-1'], role: 'admin', body: z.object({ password: z.string(), code: z.string().optional() }), response: 'file' },
  { method: 'get', path: '/core/data/export', summary: 'Export my data as JSON (every table except secrets; 409 busy while another export runs)', stories: ['S-CORE-1'], role: 'admin', response: 'file' },
  { method: 'post', path: '/core/data/purge', summary: 'Delete all data back to a fresh install and replace the decryption key. Needs the exact organization name (400 confirm_mismatch), the current password (400 wrong_password, counted like a failed sign-in, 429 rate_limited) and, when two-step sign-in is on, a fresh code (400 code_required / invalid_code). 409 busy while a host run, an update or another purge runs; 502 host_unreachable when the configured helper does not answer, its socket missing included (nothing is deleted); 412 transition_pending; 500 backups_already_deleted when the purge fails after the helper deleted its backups (the data on the box is still there). kept lists what was not done or not touched (host_backups: this box is configured without a helper, so there were no helper backups to delete; honeypot_log: the raw log of the honeypot belongs to its container and stays; key_not_replaced: the new key could not be written, replace vedette.key by hand)', stories: ['S-CORE-1'], role: 'admin', body: z.object({ confirm: z.string(), password: z.string(), code: z.string().optional() }), response: z.object({ ok: z.literal(true), removed: z.record(z.string(), z.number()), kept: z.array(z.enum(['host_backups', 'key_not_replaced', 'honeypot_log'])) }) },
  { method: 'get', path: '/core/network', summary: 'Network interfaces, management address, SPAN capture settings and live status, NTP, decoy IPs', stories: ['S-CORE-8', 'S-INV-1'], role: 'viewer', response: NetworkState },
  { method: 'put', path: '/core/network/interfaces', summary: 'Set the role of every interface (management / SPAN capture / unused). Exactly one management interface, at most one SPAN interface; the management interface cannot be changed here (409)', stories: ['S-CORE-8'], role: 'admin', body: z.object({ roles: z.record(z.string(), IfaceRole) }), response: NetworkState },
  { method: 'put', path: '/core/network/management', summary: 'Management interface: DHCP or static. An address change applies for 5 minutes and reverts unless confirmed from the new address (you sign in again there). 409 management_drifted while the network file Vedette keeps is missing or edited and can be restored', stories: ['S-CORE-8'], role: 'admin', body: ManagementBody, response: NetworkState },
  { method: 'post', path: '/core/network/management/confirm', summary: 'Confirm the pending management change from the new address (409 when none is pending or it expired)', stories: ['S-CORE-8'], role: 'admin', response: NetworkState },
  { method: 'post', path: '/core/network/management/revert', summary: 'Cancel the pending management change now and go back to the old settings', stories: ['S-CORE-8'], role: 'admin', response: NetworkState },
  { method: 'post', path: '/core/network/management/restore', summary: 'Write the network file back from the box\'s record of the last confirmed one (409 with the box\'s own code and sentence when it cannot: net_record_changed, net_file_changed, net_restore_card_changed, net_restore_runtime_differs, net_backend_unsupported). Nothing is applied or restarted; no confirmation window. The body is the record and file the page showed', stories: ['S-CORE-8'], role: 'admin', body: RestoreBody, response: NetworkState },
  { method: 'put', path: '/core/network/span', summary: 'SPAN capture: port, what is extracted, exclusion filters, CPU and memory cap. The management interface cannot be the SPAN port (409); turning it on needs a port and at least one extraction', stories: ['S-CORE-8', 'S-INV-1', 'S-LOG-4'], role: 'admin', body: SpanConfigPut, response: NetworkState },
  { method: 'post', path: '/core/network/span/reapply', summary: 'Set up the saved SPAN card on the box again now (also takes back control after the box stopped putting the setting back, and manages a released card again). anyway: true uses a card a virtual machine or a container network uses (409 span_card_in_use for any other block). 409 span_not_saved, span_card_missing, span_network_managed, span_card_in_use', stories: ['S-CORE-8'], role: 'admin', body: z.object({ anyway: z.boolean().optional().describe('Use the card although a virtual machine or a container network uses it') }), bodyOptional: true, response: NetworkState },
  { method: 'post', path: '/core/network/span/release', summary: 'Stop managing: the box removes the settings it wrote for the SPAN card, puts back what it replaced and keeps nothing for the card until Re-apply. Capture keeps listening. 409 span_network_managed (the box manages the whole network), change_pending', stories: ['S-CORE-8'], role: 'admin', response: NetworkState },
  { method: 'post', path: '/core/network/recorded/restore', summary: 'Write the recorded network files back (managed.changed): each edited or missing file gets its recorded bytes, mode and owner, each new file is removed, and a copy of every file replaced or removed stays on the box. Cloud-init settings and files in /run are never written. Nothing is applied or restarted: the box uses the files from its next restart. 409 change_pending while a change waits; 409 with the box\'s own code and sentence when it cannot (net_file_changed, net_record_changed, net_restore_runtime_differs, net_backend_unsupported)', stories: ['S-CORE-8'], role: 'admin', body: RecordedRestoreBody, response: NetworkState },
  { method: 'post', path: '/core/network/recorded/keep', summary: 'Record the box\'s network files as they are now (managed.changed goes away). No file of the box is written. 409 change_pending while a change waits; 409 with the box\'s own code and sentence when the files changed since the page showed them', stories: ['S-CORE-8'], role: 'admin', body: RecordedKeepBody, response: NetworkState },
  { method: 'post', path: '/core/network/notice/dismiss', summary: 'Dismiss the one-time notice that an update made the box keep its network cards set up by itself (update_notice)', stories: ['S-CORE-8'], role: 'admin', response: NetworkState },
  { method: 'get', path: '/core/network/span/status', summary: 'Live mirrored-traffic status: packets/s, other MACs, last packet, health verdict', stories: ['S-CORE-8', 'S-INV-1'], role: 'viewer', response: SpanStatus },
  { method: 'put', path: '/core/network/ntp', summary: 'NTP servers: default pool or your own (1 to 4)', stories: ['S-CORE-8'], role: 'admin', body: NtpConfig, response: NetworkState },
  { method: 'put', path: '/core/network/box-address', summary: 'Box address: the host name or IPv4 address the LAN reaches the box at, used by every link the box makes; empty goes back to the management address. 400 bad_box_address for a URL, a port, a path or anything that is not a host name or IPv4 address. The box re-issues its own certificate with it', stories: ['S-CORE-8', 'S-NOT-1', 'S-RESP-3'], role: 'admin', body: BoxAddressBody, response: NetworkState },
  { method: 'post', path: '/core/network/box-address/forget', summary: 'Stop answering to an earlier Box address: it leaves the Host allowlist at once and the certificate at its next re-issue. 404 not_found when the box does not answer to it', stories: ['S-CORE-8'], role: 'admin', body: z.object({ address: z.string() }), response: NetworkState },
  // schedules (core/schedule)
  { method: 'get', path: '/schedules/{owner_key}', summary: 'One schedule with its next three start times, what it waits for, why its last due time was skipped and what its owner allows. Before anyone saves it: its owner\'s default (saved false). 404 not_found for a key no owner has, or a subject that does not exist', stories: ['S-SCAN-4'], role: 'viewer', params: scheduleKey, response: Schedule, example: { params: { owner_key: 'scan.vuln' } } },
  { method: 'put', path: '/schedules/{owner_key}', summary: 'Save a schedule: on/off, pause until, the rule. 400 invalid (with field) for a rule that cannot be saved or that its owner does not allow (the message ends with the owner\'s reason); 403 forbidden when edit_role is admin and the caller is not. Audited (schedule.save)', stories: ['S-SCAN-4'], role: 'operator', params: scheduleKey, body: ScheduleSave, response: Schedule },
  { method: 'post', path: '/schedules/{owner_key}/run', summary: 'Run once now: start what the schedule starts, as the caller, without changing when it is next due. Answers the run (null for work that is not a run; open it at /runs/<id>). 409 busy while the run it last started has not ended; 409 not_started when its owner does not start now (the message says why, e.g. its module is off); 403 forbidden as for PUT. Audited (schedule.run_now)', stories: ['S-SCAN-4'], role: 'operator', params: scheduleKey, response: z.object({ run_id: z.string().nullable() }) },
  { method: 'post', path: '/schedules/preview', summary: 'The next three start times of a rule as if it were saved now, read in its zone, with the scan window applied; with owner_key, its owner\'s limits apply. 400 invalid (with field)', stories: ['S-SCAN-4'], role: 'viewer', body: SchedulePreviewBody, response: SchedulePreview },
])
