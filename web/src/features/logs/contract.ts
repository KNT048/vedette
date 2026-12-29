// API contract of the logs module (S-LOG-1..4). UI types are derived from the schema here (types.ts), so UI ↔ mock ↔ OpenAPI do not drift apart.
import { z } from 'zod'
import { defineEndpoints } from '@/lib/contract'
import { KIND_IDS } from './kinds'

const iso = z.iso.datetime()
const ipv4 = z.string().regex(/^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/)

export const SourceKind = z.enum(KIND_IDS)
export const Proto = z.enum(['udp', 'tcp', 'tls'])
export const SourceState = z.enum(['receiving', 'silent', 'never'])

export const AssetVia = z.enum(['snmp_read'])
export const AssetMatch = z.object({ id: z.string(), name: z.string(), via: AssetVia.nullable() })

// How a source keeps its lines (INV-4). The mirror port has the same settings as a device that sends syslog.
export const KEEP_HOURS = [24, 168, 720, 2160, 4320] as const
export const SourceStorage = z.object({
  save_lines: z.boolean().describe('false: the lines are read (matched against the feeds, counted, alerted on) and not stored'),
  keep_hours: z.union([z.literal(24), z.literal(168), z.literal(720), z.literal(2160), z.literal(4320)]).describe('How long a stored line is kept: 24 hours, 7, 30, 90 or 180 days'),
  max_bytes: z.number().int().nullable().describe('About how much disk space the stored lines of this source may take, in bytes, from 100,000,000 (0.1 GB) to 100,000,000,000,000; out of that range: 400 bad_storage_limit. Past it the oldest are deleted, down to 90% of it. null = no limit of its own (the shared limit holds)'),
})
const kept = {
  kept_bytes: z.number().int().min(0).describe('About how much disk space the stored lines of this source take now'),
  oldest_line_at: iso.nullable().describe('Receive time of the oldest stored line of this source; null when none is stored'),
}

/** What Vedette reads from the lines of a source besides connections: sign-ins, changes, or nothing it knows by name. */
export const SourceReads = z.enum(['changes', 'signins', 'none'])
/** Of a device nobody wrote a reader for: what the box learned about its lines. like and ready wait for a person. */
export const LearnedState = z.enum(['none', 'used', 'ready', 'like'])
export const SourceCoverage = z.object({
  reads: SourceReads.describe('changes = sign-ins and changes of settings and accounts; signins = sign-ins only; none = the lines are stored and searched, nothing in them is read as an event'),
  signin_at: iso.nullable().describe('The latest accepted sign-in read from this source; null when none was seen'),
  refused_at: iso.nullable().describe('The latest refused sign-in read from this source'),
  change_at: iso.nullable().describe('The latest change of settings, accounts or logging read from this source'),
  events_24h: z.number().int().min(0).describe('Lines read as an event in the last 24 hours'),
  over_24h: z.number().int().min(0).describe('Events of the last 24 hours that were counted and not kept one by one: the source sent more than a day may hold'),
  learned: LearnedState.describe('used = Vedette reads its lines by rules it learned from them; ready = it learned rules that a person has to look at; like = its lines look like those of another device type (GET /logs/sources/{id}/learned); none = nothing of it'),
})

/** One kind of line the box learned to read. */
export const LearnedRule = z.object({
  id: z.string(),
  type: z.enum(['signin', 'signout', 'account_added']),
  ok: z.boolean().describe('Of a sign-in: it was accepted'),
  lines: z.number().int().min(0).describe('How many of the lines looked at it reads'),
  example: z.object({ at: iso, text: z.string(), account: z.string(), from: z.string(), object: z.string() }).nullable().describe('One of these lines and what is read from it ("" when it says none); null once the line is no longer stored'),
  others: z.array(z.string()).describe('Other values the device wrote where this one says how it ended: lines with them are not read'),
})
export const LearnedView = z.object({
  learnable: z.boolean().describe('false: Vedette has a reader for this device type, or keeps no line of the source, so nothing is learned'),
  like: SourceKind.nullable().describe('The device type its lines look like; it waits for a person (change the type of the source, or not_like)'),
  ready: z.object({ at: iso, rules: z.array(LearnedRule) }).nullable().describe('Rules that wait for a person'),
  used: z.object({ at: iso, by: z.string(), rules: z.array(LearnedRule) }).nullable().describe('Rules the lines are read by, since when, and who said so'),
  tried: z.object({ at: iso, outcome: z.enum(['ready', 'same', 'nothing', 'unproven', 'no_lines']), lines: z.number().int().min(0).describe('How many lines were looked at') }).nullable()
    .describe('The last time the AI looked: ready = it found rules; same = only what is read already; nothing = no line about a sign-in; unproven = there are some, but no rule was safe enough; no_lines = too few lines are stored'),
})

export const LogSource = z.object({
  id: z.string(),
  kind: SourceKind,
  name: z.string(),
  sender_ip: ipv4,
  asset_id: z.string().nullable().describe('The one inventory device that has this address (its listed IP, or the address its SNMP is read from); null when none, or when two do (see asset_matches)'),
  asset_name: z.string().nullable(),
  asset_via: AssetVia.nullable().describe('How the device was found when it is not by its listed IP; null for a listed IP or no device'),
  asset_matches: z.array(AssetMatch).describe('Every device that has the address when more than one does (asset_id and asset_name are then null); empty otherwise'),
  proto: Proto,
  port: z.number().int().min(1).max(65535),
  last_received: iso.nullable(),
  lines_per_hour: z.number().int().min(0),
  state: SourceState,
  created_at: iso,
  client_cert_sha256: z.string().nullable().describe('TLS sources only: the SHA-256 of the client certificate the device must present (64 lowercase hex characters); null = the sender is known by its IP address alone'),
  coverage: SourceCoverage,
  ...SourceStorage.shape,
  ...kept,
})
export const LogMirror = z.object({
  id: z.literal('span').describe('The id its lines carry (source_id of GET /logs/events) and that PUT /logs/sources/{id}/storage takes'),
  name: z.string(),
  iface: z.string().describe('The network card set as the mirror (SPAN) port'),
  state: z.enum(['receiving', 'silent']).describe('receiving = traffic of other devices arrives on the card; silent = no cable link, no traffic, or only the box\'s own'),
  packets_per_s: z.number().int().min(0),
  last_packet_at: iso.nullable(),
  lines_per_hour: z.number().int().min(0).describe('Lines stored in the last hour; 0 while they are not saved'),
  ...SourceStorage.shape,
  ...kept,
})
export const SourceInput = z.object({
  kind: SourceKind,
  name: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/),
  sender_ip: ipv4,
  proto: Proto,
  port: z.number().int().min(1).max(65535),
  client_cert_sha256: z.string().regex(/^[0-9a-f]{64}$/).nullable().optional().describe('TLS sources only: pin the device\'s client certificate by its SHA-256; absent or null = no pin'),
})
export const BoxTls = z.object({
  kind: z.enum(['box_ca', 'self_signed', 'issued']).describe('Which certificate `pem` holds: box_ca = the box\'s own certificate authority, which signs the box certificate (a device that trusts it keeps trusting the box through every renewal); self_signed = the box certificate itself; issued = the certificates the owner gave the box, because another authority issued it'),
  issuer: z.string().describe('Issuer of the certificate the box presents on the syslog TLS port'),
  port: z.number().int().min(1).max(65535).describe('The port a device sends syslog over TLS to'),
  fingerprint_sha256: z.string().describe('SHA-256 of the first certificate in `pem`, 64 lowercase hex characters'),
  subject: z.string().describe('Subject of the first certificate in `pem`'),
  not_after: iso.describe('Expiry of the first certificate in `pem`'),
  pem: z.string().describe('What a device must import as trusted, as PEM (public data), for the download'),
})
export const SourcesResponse = z.object({
  box: z.object({ ip: z.string().nullable().describe('Box address on the LAN; null when no LAN range is declared, or when the box has no address in it (a container cannot see the host\'s LAN address)'), hostname: z.string(), lan: z.string().nullable(), iface: z.string(), tls: BoxTls.nullable().optional().describe('The certificate of the syslog TLS port; null or absent when this box serves no TLS (plain HTTP)') }),
  sources: z.array(LogSource),
  mirror: LogMirror.nullable().describe('The mirror (SPAN) port as a log source; null when no network card is set as one'),
  logs_bytes: z.number().int().nullable().describe('Disk space the kept logs take, in bytes (the log database and its write-ahead log); null when it cannot be read'),
  disk_free_bytes: z.number().int().nullable().describe('Space still free on the filesystem of the box data directory, in bytes; null when it cannot be read'),
  shared_bytes: z.number().int().nullable().describe('The disk space the kept logs of every source together may take now, in bytes: the lowest of max_bytes, auto_bytes and what leaves the disk floor free. Past it the oldest lines of the source that keeps the most are deleted'),
  auto_bytes: z.number().int().nullable().describe('What shared_bytes is with no limit chosen: 70% of the space there is for logs (what they use plus what is free), less when the disk floor allows less; null when the disk cannot be read'),
  max_bytes: z.number().int().nullable().describe('The lower shared limit an administrator chose, in bytes; null = automatic'),
  logs_used_bytes: z.number().int().nullable().describe('About how much disk space the kept logs of every source use, in bytes: the sum of their kept_bytes, what the shared limit counts. The log database itself (logs_bytes) can be larger, about half as much again after limits have cut some sources for a while; null when it cannot be read'),
  disk_total_bytes: z.number().int().nullable().describe('Size of the filesystem of the box data directory, in bytes; null when it cannot be read'),
  disk_floor_bytes: z.number().int().nullable().describe('Space the logs always leave free on that filesystem (10% of it, at least 5 GB and at most 20 GB): past it the oldest lines are deleted whatever the limits; null when the filesystem cannot be read'),
  oldest_line_at: iso.nullable().describe('Receive time of the oldest line kept; null when none is kept'),
  space_cut: z.object({ by: z.enum(['limit', 'disk']).describe('limit = the shared limit; disk = the disk floor'), at: iso }).nullable().describe('The last time the oldest lines were deleted for space rather than age; null when never'),
  paused: z.object({
    since: iso.describe('When storing paused'),
    lines_dropped: z.number().int().describe('Lines of declared sources not stored since then (counted in memory: from 0 after a restart)'),
  }).nullable().describe('Storing new lines is paused: the disk is nearly full for reasons other than the logs, so the box keeps the newest 0.5 GB of logs and drops new lines until disk space is freed (it resumes by itself). null = lines are stored'),
})

/** Shared limit in bytes: 1 GB to 100,000 GB (decimal), or null for automatic. It lowers the automatic limit and never raises it. The range is checked by the module, not by the schema, so a
 *  size out of it gets 400 bad_storage_limit and a sentence that says the range (a value that is not a whole number gets 400 invalid). */
export const StorageLimit = z.object({ max_bytes: z.number().int().nullable().describe('Bytes, from 1,000,000,000 (1 GB) to 100,000,000,000,000 (100,000 GB), or null for automatic; out of that range: 400 bad_storage_limit') })

// A sender whose syslog the box dropped because no source declares it, or declares it with another protocol (FORBID-5). The address comes
// from the socket, never from the line text; the box keeps 256 such senders in memory, counted since the syslog listener last started,
// and returns the 10 seen most recently. A sender declared now with the protocol it used is left out.
export const UnknownSender = z.object({
  ip: z.string().max(45).describe('The sender address as the socket saw it (IPv4, or IPv6 when the box listens on IPv6)'),
  proto: Proto.describe('How these messages arrived: one item per address and protocol, so a sender that used two protocols is two items'),
  count: z.number().int().min(1).describe('Datagrams and connections dropped since the syslog listener last started'),
  last_seen: iso,
})
export const IgnoredSender = z.object({ ip: z.string().max(45), ignored_at: iso })
export const UnknownSendersResponse = z.object({ items: z.array(UnknownSender).max(10).describe('Ignored addresses are left out'), ignored: z.array(IgnoredSender).max(200).describe('The addresses an administrator ignored, the latest first') })

export const NewItem = z.object({ id: z.string(), signature: z.string(), source_id: z.string(), source_name: z.string(), count: z.number().int(), first_seen: iso, sample: z.string() })
export const SpikeItem = z.object({ id: z.string(), signature: z.string(), source_id: z.string(), source_name: z.string(), count: z.number().int(), baseline_per_day: z.number(), sample: z.string() })
// A connection from a LAN device to an address on a threat feed (S-LOG-2, S-LOG-4). Stored in collection logs_ioc_hits as
// { id, ts, asset_id, src_ip, dest, dest_kind, seen_via, feeds, confidence, blocked, looked_up, listed_as }; the response module reads the stored rows with peek.
// The API row adds asset_name, resolved from the inventory when read.
export const IocHit = z.object({
  id: z.string(), ts: iso,
  asset_id: z.string().nullable().describe('Inventory device with this IP; null when it is not in the inventory'),
  asset_name: z.string().nullable(),
  src_ip: ipv4,
  dest: z.string(),
  dest_kind: z.enum(['ip', 'domain']),
  seen_via: z.string().describe('How the box saw it. SPAN metadata: span_dns | span_sni | span_http | span_flow. Syslog: "syslog:<device name>"'),
  feeds: z.array(z.string()).describe('Threat feeds that list the destination'),
  confidence: z.number().min(0).max(1).describe('0 to 1; response rules only act automatically on high confidence'),
  blocked: z.boolean().describe('The device that sent the log blocked the connection (the line records an attempt, for example a FortiGate deny or a blocked web-filter request); false when the line went through or does not say'),
  looked_up: z.boolean().describe('The device only asked for the name (a DNS query on the mirror port, a DNS line of a firewall): no connection to it was seen. Never true with blocked'),
  listed_as: z.string().nullable().describe('The name a feed lists for itself and all of its subdomains when dest is one of them (hagezi TIF): look this name up in Feeds. null when a feed lists dest itself'),
})
// The hits as a person reads them (GET /logs/bad-connections): one row per source address and destination over a time range.
export const IocPair = z.object({
  src_ip: ipv4,
  asset_id: z.string().nullable().describe('Inventory device with this IP; null when it is not in the inventory'),
  asset_name: z.string().nullable(),
  dest: z.string(),
  dest_kind: z.enum(['ip', 'domain']),
  listed_as: z.string().nullable().describe('IocHit.listed_as of the hits (the name a feed lists with all of its subdomains); null when a feed lists dest itself'),
  hits: z.number().int().min(1).describe('Hits of the pair in the range (one per pair per 24 hours, INV-7)'),
  first_seen: iso, last_seen: iso,
  feeds: z.array(z.string()).describe('Every feed that listed the destination in one of the hits, sorted'),
  confidence: z.number().min(0).max(1).describe('The highest confidence of the hits'),
  seen_via: z.array(z.string()).describe('IocHit.seen_via of the hits, distinct, sorted'),
  blocked: z.number().int().min(0).describe('How many of the hits the device that logged them blocked'),
  looked_up: z.number().int().min(0).describe('How many of the hits only asked for the name (IocHit.looked_up)'),
  other_devices: z.number().int().min(0).describe('Other source addresses with hits on the same destination in the range'),
})
export const IocPairs = z.object({
  items: z.array(IocPair), total: z.number().int().min(0).describe('Rows that match the search, every page'),
  hits: z.number().int().min(0).describe('Hits in the range, whatever the search'),
  connections: z.number().int().min(0).describe('Rows of the range, whatever the search, with a hit that went through'),
  attempts: z.number().int().min(0).describe('Rows with no such hit and one that was blocked'),
  lookups: z.number().int().min(0).describe('Rows where the name was only asked for'),
  ioc_matching: z.boolean().describe('As Digest.ioc_matching'),
})
export const Digest = z.object({ generated_at: iso, lines_24h: z.number().int(), baseline_days: z.number().int(), history_days: z.number().int().min(0).describe('Whole days of logs so far, at most baseline_days: from the first line of the source heard from the longest. Below baseline_days the digest is still learning what is normal'), new: z.array(NewItem), spikes: z.array(SpikeItem), bad_connections: z.array(IocHit), ioc_matching: z.boolean().describe('false when no connection can be matched: Feeds off, or no switched-on feed lists an indicator (every IOC feed off, or none loaded yet)') })

export const LogEvent = z.object({
  id: z.string(), ts: iso, source_id: z.string(), source_name: z.string(), line: z.string().describe('The line as stored: what search and evidence use'),
  host: z.string().nullable().describe('The sending host the syslog header names (RFC 5424 or 3164); null when it does not say'),
  app: z.string().nullable().describe('The program the header names (sshd, CRON, …); null when it does not say'),
  message: z.string().describe('The line without its syslog header (no "<38>Nov 13 …"); the whole line when it has none'),
})
export const EventWindow = z.enum(['1h', '24h', '7d'])
export const EventsResponse = z.object({
  events: z.array(LogEvent),
  total: z.number().int().describe('Number of matching rows; events returns at most the 200 newest. With a keyword, the matches found so far (the search walks back from the newest line and stops at 200 matches or when its time is up)'),
  searched_back_to: iso.optional().describe('Present with next_cursor: the search has covered the lines from now back to this time and stopped before the start of the window (200 matches found, or the time budget ran out)'),
  next_cursor: z.string().max(64).nullable().describe('Opaque cursor (API_CONVENTIONS section 4): send it as cursor to search the older lines of the window. null = the whole window was searched'),
})

// The diary (S-LOG-1): what people and devices did, as Vedette read it from the lines. A row is one act, or many alike in a short time.
export const ACTIVITY_GROUPS = ['signins', 'refused', 'changes', 'connections'] as const
export const ActivityItem = z.object({
  id: z.string(),
  at: iso.describe('Receive time of its latest line'), first_at: iso.describe('Receive time of its first line'),
  type: z.string().regex(/^[a-z_]{1,40}$/).describe('What it is: signin, signout, session, account_added, account_rights, settings_changed, access_opened, config_exported, logging_off, mgmt_changed, script_added, service_installed, vm_off, snapshot_removed, backup_deleted, listed, scan. An open vocabulary'),
  ok: z.boolean().nullable().describe('signin: accepted (true) or refused; null for the others'),
  text: z.string().describe('One plain sentence, written by the box from the fields; never a raw line'),
  detail: z.string().nullable().describe('What exactly was done, as the device wrote it (a setting, a command, a name): text of the line, plain and on one line. null when the sentence says it already, or nothing more is known'),
  account: z.string().nullable(), address: z.string().nullable().describe('Where the person came from, never the device that sent the log'),
  device: z.object({ id: z.string(), name: z.string() }).nullable().describe('The one inventory device with that address'),
  source_id: z.string(), source_name: z.string(),
  count: z.number().int().min(1).describe('How many lines it stands for'),
  line: z.string().nullable().describe('What GET /logs/lines takes to show the line; null when the source does not save its lines'),
  story: z.string().nullable().describe('The story it is a step of, when that story is an incident: /incidents/<story> opens it'),
  weighty: z.boolean().describe('It matters by itself: a new administrator, logging switched off, settings downloaded'),
  reported: z.boolean().describe('A person said that this was not them'),
})
export const ActivityResponse = z.object({ items: z.array(ActivityItem), total: z.number().int().min(0),
  held_today: z.number().int().min(0).describe('Less serious stories of today that are only in this list: past 100 in a day they are not made incidents. Serious ones always are') })
export const LinesResponse = z.object({ items: z.array(LogEvent).describe('The stored lines whose id, source and time all match; a line that is no longer kept is left out') })
/** What a person said is theirs: it is not asked about again until it runs out. */
export const KnownItem = z.object({
  id: z.string(), kind: z.enum(['signin', 'scan', 'ai_break_in', 'ai_takeover', 'ai_data_leaving', 'ai_malware', 'ai_logging_off'])
    .describe('signin: this account signs in from there; scan: this computer is meant to look at the others; ai_*: what the AI noticed (a break-in, data leaving, ...) is expected of the account, else the address, else the source'),
  source_id: z.string(), source_name: z.string(), account: z.string().nullable(),
  address: z.string().nullable().describe('null = from any address'), device: z.object({ id: z.string(), name: z.string() }).nullable().describe('The one inventory device with that address'),
  until: iso, created_at: iso, created_by: z.string(),
})
export const KnownResponse = z.object({ items: z.array(KnownItem) })

export const SiemFormat = z.enum(['syslog', 'cef', 'json'])
export const SiemEvent = z.enum(['findings', 'alerts', 'honeypot', 'bad_conn'])
export const SiemConfig = z.object({
  enabled: z.boolean(),
  format: SiemFormat,
  host: z.string(),
  port: z.number().int(),
  proto: Proto,
  url: z.string(),
  secret_last4: z.string().nullable().describe('The signing key is never returned, only its last 4 characters (SYS-4)'),
  secret_lost: z.boolean().describe('A signing key is saved but this box cannot open it (a backup restored without its decryption key, or the box key changed, #847). Only the JSON webhook signs with it: while the format is json, Test and Save without a new key answer 409 secret_lost and nothing is forwarded until the key is entered again'),
  events: z.array(SiemEvent),
  last_test: z.object({ at: iso, ok: z.boolean(), detail: z.string() }).nullable(),
})
export const SiemInput = z.object({
  enabled: z.boolean(),
  format: SiemFormat,
  host: z.string(),
  port: z.number().int(),
  proto: Proto,
  url: z.string(),
  events: z.array(SiemEvent).min(1),
  secret: z.string().min(16).optional().describe('Leave blank to keep the saved key'),
})
export const SiemTestResult = z.object({ ok: z.boolean(), at: iso, detail: z.string() })

const id = z.object({ id: z.string() })

export const endpoints = defineEndpoints([
  { method: 'get', path: '/logs/sources', summary: 'Declared log sources, the mirror port as a source, what each keeps, where the box listens, the shared storage limit', stories: ['S-LOG-1'], role: 'viewer', response: SourcesResponse },
  { method: 'post', path: '/logs/sources', status: 201, summary: 'Create a log source (device type, sender IP, protocol, port)', stories: ['S-LOG-1'], role: 'admin', body: SourceInput, response: LogSource },
  { method: 'put', path: '/logs/sources/{id}', summary: 'Update a log source', stories: ['S-LOG-1'], role: 'admin', params: id, body: SourceInput, response: LogSource },
  { method: 'delete', path: '/logs/sources/{id}', summary: 'Delete a log source; already received logs are kept as long as the source kept them', stories: ['S-LOG-1'], role: 'admin', params: id, response: null },
  { method: 'get', path: '/logs/learned', summary: 'The sources about which the box learned something that waits for a person: rules to look at, or a device type its lines look like', stories: ['S-LOG-1'], role: 'viewer',
    response: z.object({ items: z.array(z.object({ source_id: z.string(), name: z.string(), state: z.enum(['ready', 'like']), kind: SourceKind.nullable().describe('With like: the device type') })) }) },
  { method: 'get', path: '/logs/sources/{id}/learned', summary: 'What the box learned about reading the lines of a source whose device type it has no reader for. 404 not_found', stories: ['S-LOG-1'], role: 'viewer', params: id, response: LearnedView },
  { method: 'post', path: '/logs/sources/{id}/learned', summary: 'Decide about it: use = read the lines by these rules of ready, beside those used already; not_now = drop ready; stop = drop what is used, the lines are read as before; not_like = it is no such device. 400 bad_rules, 404 not_found, 409 nothing_ready', stories: ['S-LOG-1'], role: 'admin', params: id,
    body: z.object({ do: z.enum(['use', 'not_now', 'stop', 'not_like']), rules: z.array(z.string().max(64)).max(60).optional().describe('With use: the ids of the rules') }), response: LearnedView },
  { method: 'get', path: '/logs/unknown-senders', summary: 'Senders whose syslog was dropped because no source declares them (the 10 seen most recently since the listener started)', stories: ['S-LOG-1'], role: 'operator', response: UnknownSendersResponse },
  { method: 'post', path: '/logs/unknown-senders/ignore', summary: 'Ignore one address among the dropped senders (ignore: true), or report it again. Its messages are dropped either way', stories: ['S-LOG-1'], role: 'admin', body: z.object({ ip: z.string().max(45), ignore: z.boolean() }), response: UnknownSendersResponse },
  { method: 'get', path: '/logs/digest', summary: 'Digest: known-bad addresses reached or looked up (from SPAN metadata and syslog), new log types, spikes', stories: ['S-LOG-1', 'S-LOG-2', 'S-LOG-4'], role: 'viewer', response: Digest },
  { method: 'get', path: '/logs/bad-connections', summary: 'Connections to known-bad addresses, one row per source address and destination over the range (grouped by the box): hits, first and last seen, feeds, highest confidence. Searched by the box over the device address and name, the destination, the listed name and the feed names; ordered by the newest last hit (sort=last) or the most hits (sort=hits); paged by offset and limit (at most 200). Empty while the Feeds module is off (PRE-3). 400 bad_window', stories: ['S-LOG-2', 'S-LOG-4'], role: 'viewer',
    query: z.object({ window: z.enum(['24h', '7d']), q: z.string().max(200).optional(), sort: z.enum(['last', 'hits']).optional().describe('Default last'),
      offset: z.string().regex(/^[0-9]{1,6}$/).optional().describe('Rows to skip, default 0'), limit: z.string().regex(/^[0-9]{1,3}$/).optional().describe('Rows of the page, 1 to 200 (default and above: 200)') }),
    response: IocPairs, example: { query: { window: '7d', q: '', sort: 'last', offset: '0', limit: '25' } } },
  { method: 'get', path: '/logs/events', summary: 'Search stored log events by time range, source and keyword', stories: ['S-LOG-1'], role: 'viewer',
    query: z.object({ window: EventWindow, source: z.string().optional(), q: z.string().max(200).optional(), cursor: z.string().max(64).optional().describe('The next_cursor of a previous answer: search the lines older than it. Only with q (else 400 bad_cursor)') }), response: EventsResponse, example: { query: { window: '24h', source: '', q: '' } } },
  { method: 'get', path: '/logs/activity', summary: 'What people and devices did, newest first, as read from the lines: sign-ins, refused sign-ins, changes, connections. Paged by offset and limit (at most 200). 400 bad_window', stories: ['S-LOG-1'], role: 'viewer',
    query: z.object({ window: z.enum(['24h', '7d', '30d']), type: z.enum(ACTIVITY_GROUPS).optional(), source: z.string().max(64).optional(), story: z.string().max(96).optional().describe('Only the steps of this story, whatever the window'), q: z.string().max(200).optional().describe('In the account, the address, the object and the device name'),
      offset: z.string().regex(/^[0-9]{1,6}$/).optional(), limit: z.string().regex(/^[0-9]{1,3}$/).optional().describe('1 to 200 (default 50)') }),
    response: ActivityResponse, example: { query: { window: '24h', q: '', offset: '0', limit: '50' } } },
  { method: 'post', path: '/logs/activity/{id}/not-us', summary: 'A person says that this was not them or their company: it becomes a critical incident with what the same person did around it. 409 already_reported', stories: ['S-LOG-1', 'S-ALERT-3'], role: 'operator', params: id, response: null },
  { method: 'get', path: '/logs/lines', summary: 'The stored lines behind steps and activity rows, by reference (at most 50, comma separated). 400 bad_ref', stories: ['S-LOG-1', 'S-ALERT-3'], role: 'viewer', query: z.object({ refs: z.string().min(1).max(8000) }), response: LinesResponse, example: { query: { refs: '1.ls-1.1766650000000' } } },
  { method: 'get', path: '/logs/known', summary: 'What people said is theirs, which Vedette does not ask about again: sign-ins, and computers meant to look at the others', stories: ['S-LOG-1', 'S-ALERT-3'], role: 'viewer', response: KnownResponse },
  { method: 'delete', path: '/logs/known/{id}', summary: 'Forget what a person said is theirs: the next one is asked about again', stories: ['S-LOG-1', 'S-ALERT-3'], role: 'operator', params: id, response: null },
  { method: 'put', path: '/logs/sources/{id}/storage', summary: 'Change how a source keeps its lines (id "span" is the mirror port): saved or only read, for how long, in how much space. A shorter time or a lower limit deletes the oldest lines now; turning saving off keeps the stored ones until their time is up. 400 bad_storage_limit, 404 not_found', stories: ['S-LOG-1', 'S-LOG-4'], role: 'admin', params: id, body: SourceStorage, response: SourceStorage },
  { method: 'put', path: '/logs/storage-limit', summary: 'Change the shared limit of the kept logs (every source together): 1 GB to 100,000 GB in bytes, or null for automatic (70% of the space there is for logs). It lowers the automatic limit and never raises it. A limit under what the logs use deletes the oldest lines of the source that keeps the most, down to 90% of it. 400 bad_storage_limit', stories: ['S-LOG-1'], role: 'admin', body: StorageLimit, response: StorageLimit },
  { method: 'get', path: '/logs/siem', summary: 'SIEM forwarding configuration (without the signing key)', stories: ['S-LOG-3'], role: 'admin', response: SiemConfig },
  { method: 'put', path: '/logs/siem', summary: 'Save SIEM forwarding configuration (syslog, CEF or JSON webhook)', stories: ['S-LOG-3'], role: 'admin', body: SiemInput, response: SiemConfig },
  { method: 'post', path: '/logs/siem/test', summary: 'Send a test record to the saved SIEM', stories: ['S-LOG-3'], role: 'admin', response: SiemTestResult },
])
