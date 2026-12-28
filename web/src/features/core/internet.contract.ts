// Settings > Internet access (S-CORE-8): how the box reaches the Internet, directly or through the company's proxy.
import { z } from 'zod'

const Settings = z.object({
  on: z.boolean().describe('false: the box connects directly; the other fields are then ignored'),
  host: z.string().max(253).describe('The proxy\'s name or IP address, without http:// and without the port'),
  port: z.number().int().min(0).max(65535),
  username: z.string().max(128).describe('Empty: the proxy asks for no sign-in'),
  bypass: z.array(z.string()).max(50).describe('Hosts reached without the proxy: a name (its sub-names too), an IP address or a network in CIDR form'),
  ca_pem: z.string().describe('PEM of the company\'s certificate authorities, for a proxy that opens encrypted connections; they count on connections through the proxy only. Empty: none'),
})
export const InternetAccess = Settings.extend({
  available: z.boolean().describe('false: this install has no system helper that keeps the proxy (or an older one), so it cannot be set here'),
  password_saved: z.boolean(),
  ca_certs: z.array(z.object({ subject: z.string(), expires_at: z.iso.datetime() })),
  changed_at: z.iso.datetime().nullable(),
  changed_by: z.string().nullable(),
})
export const InternetAccessSave = Settings.extend({
  password: z.string().max(256).optional().describe('Write-only. Absent keeps the saved one, only while host, port and username stay the same (400 password_required otherwise); empty removes it'),
})
const Cause = z.object({
  code: z.enum(['proxy_not_found', 'proxy_unreachable', 'proxy_address', 'not_a_proxy', 'proxy_auth_needed', 'proxy_auth_refused', 'proxy_auth_kind', 'certificate', 'site_blocked', 'site_unreachable', 'no_name', 'no_answer']),
  message: z.string(),
})
export const InternetTest = z.object({
  ok: z.boolean().describe('Every site answered'),
  cause: Cause.nullable().describe('The one reason nothing works, when every site failed for the same one; null when sites differ or all answered'),
  opens_encrypted: z.string().nullable().describe('Who issued the certificates seen through the proxy, when the proxy opens encrypted connections; null when TLS runs end to end'),
  sites: z.array(z.object({ host: z.string(), use: z.string().describe('What Vedette needs the site for'), ok: z.boolean(), error: Cause.nullable() })),
})
