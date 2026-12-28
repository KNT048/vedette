// "Ask my data" (S-AI-5), the mock version: ready-made answers (in English) but the tables and numbers are COMPUTED from
// assetsStore/findingsStore, so they always match the data at hand. The real version: the `ask-my-data` skill calls read-only tools (AI_ASSISTANT §2); there is no write tool.
// A question outside the data gets a plain "no answer", not a guess.
import { assetsStore, findingsStore } from '@/mocks/stores'
import { BOX_ID } from '@/features/inventory/mocks'
import type { Asset } from '@/lib/types'
import { fmtDate } from '@/lib/format'
import type { AskAction, AskCommand, AskTable, ToolCall } from './types'

export interface Answer { answer: string[]; table: AskTable | null; tool_calls: ToolCall[]; citations: { title: string }[]; commands?: AskCommand[]; actions?: AskAction[] }

const norm = (s: string) => s.toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/đ/g, 'd')
const name = (a: Asset) => a.name ?? a.hostname ?? a.model?.value ?? a.ip
const has = (q: string, words: string[]) => words.some((w) => q.includes(w))
const list = (xs: string[]) => (xs.length > 4 ? `${xs.slice(0, 4).join(', ')} and ${xs.length - 4} more` : xs.join(', '))
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

const KIND: Record<string, string> = { firewall: 'Firewall', router: 'Router', switch: 'Switch', ap: 'Wi-Fi', nas: 'NAS', server: 'Server', pc: 'Computer', printer: 'Printer', camera: 'Camera', nvr: 'Recorder', iot: 'IoT', web: 'Website', unknown: 'Unknown' }
const SEV: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' }
// Common words say nothing about the data: dropped from the keyword search so "weather today" does not match at random.
const STOP = new Set(['what', 'which', 'who', 'how', 'many', 'the', 'are', 'any', 'have', 'has', 'show', 'list', 'about', 'with', 'for', 'and', 'does', 'did', 'today', 'weather', 'tell', 'me', 'my', 'our', 'there', 'is', 'of', 'in', 'on', 'to', 'do', 'devices', 'device', 'machines', 'machine', 'still', 'now', 'this', 'that', 'whats', 'when', 'where', 'why', 'can', 'you'])
const DEV = (n: number) => `${plural(n, 'device')}`
/** The sample answer that reads log lines: a table of the sign-ins and the lines it rests on. */
function signInsFromOutside(): Answer {
  return {
    answer: ['Two accounts signed in to FW-HQ from outside your network this week: anna, every day from 203.0.113.24, and priya, three times from 198.51.100.40.',
      'This is what the lines read show. What was not found in them may still have happened.'],
    table: { columns: ['Account', 'From', 'Last sign-in', 'Times'], rows: [{ cells: ['anna', '203.0.113.24', 'Today, 08:04', '6'] }, { cells: ['priya', '198.51.100.40', '2 days ago, 09:30', '3'] }] },
    tool_calls: [{ tool: 'log_sources', args: '{}', result: '4 sources' }, { tool: 'log_lines', args: '{"sources": ["FW-HQ"], "all": ["logged in"], "window": "7d"}', result: '9 lines match, 9 shown' }],
    citations: [{ title: 'Log lines of FW-HQ, the last 7 days' }],
  }
}

/** Counts devices with the Vedette box named apart, as Devices and Reports do (modules/ai/ask_tools.go boxApart). */
export const boxApart = (rows: Asset[]) => {
  const others = rows.filter((a) => a.id !== BOX_ID).length
  return others === rows.length ? DEV(others) : others === 0 ? 'only the Vedette box' : `${DEV(others)} and the Vedette box`
}

export function answerQuestion(question: string): Answer {
  const q = norm(question)
  const assets = assetsStore.get()
  const findings = findingsStore.get()
  const inv = { title: `Inventory: ${boxApart(assets)} searched` } // the box itself is named apart (inventoryCite)
  const tc = (tool: string, args: string, rows: Asset[]): ToolCall => ({ tool, args, result: boxApart(rows) })

  function limitRdp(a: Asset): Answer {
    const code = "Get-NetFirewallRule -DisplayGroup 'Remote Desktop'\nSet-NetFirewallRule -DisplayGroup 'Remote Desktop' -RemoteAddress <ADMIN_NETWORK>"
    return {
      answer: [`Allow Remote Desktop on ${name(a)} from your admin network only.`, 'Run these lines on the device itself. Vedette runs nothing: check them, then paste them.'],
      table: null, citations: [inv], tool_calls: [tc('search_assets', JSON.stringify({ text: name(a) }), [a]), { tool: 'answer_with_commands', args: '{}', result: '1 block' }],
      commands: [{
        title: `Limit RDP on ${name(a)} to the admin network`, where: 'PowerShell as administrator', code,
        placeholders: [{ name: '<ADMIN_NETWORK>', label: 'Admin network', example: '192.168.1.0/24' }],
        side_effect: 'Remote Desktop from any other address stops working, including your own session if you connect from outside that network.',
        undo: "Set-NetFirewallRule -DisplayGroup 'Remote Desktop' -RemoteAddress Any",
        verify: `From a computer outside <ADMIN_NETWORK>, Test-NetConnection ${a.ip} -Port 3389 fails; from inside it succeeds.`,
        basis: 'general', based_on: 'Windows Defender Firewall rules', check: [], undo_warnings: [], device: { id: a.id, name: name(a) },
        warnings: [{ line: 2, kind: 'lockout', text: 'can cut off your own remote session' }],
      }],
    }
  }

  function assetTable(rows: Asset[], extra?: { col: string; of: (a: Asset) => string }): AskTable {
    return {
      columns: ['Device', 'IP', 'Type', extra?.col ?? 'Operating system'],
      rows: rows.map((a) => ({ href: `/devices/${a.id}`, cells: [name(a), a.ip, KIND[a.kind] ?? a.kind, extra ? extra.of(a) : a.os?.value ?? 'Unknown'] })),
    }
  }

  // A question about who signed in is answered from the log lines, as the box does with its log tools.
  if (has(q, ['signed in', 'sign in', 'sign-in'])) return signInsFromOutside()

  // With no inventory yet every "nothing found" answer would be misleading: say so plainly and point to what to do.
  if (assets.length === 0) {
    return { answer: ['The inventory has no devices yet, so Vedette has nothing to answer from. Open the Devices page to turn on inventory, import a CSV or add a device by hand, then ask again.'], table: null, tool_calls: [tc('search_assets', '{}', [])], citations: [inv] }
  }

  if (has(q, ['rdp', '3389', 'remote desktop'])) {
    const target = assets.find((a) => q.includes(norm(name(a))))
    if (target && has(q, ['limit', 'restrict', 'block', 'how do i', 'command'])) return limitRdp(target)
    const rows = assets.filter((a) => a.services.some((s) => s.port === 3389))
    const answer = rows.length
      ? [`${plural(rows.length, 'device')} ${rows.length === 1 ? 'has' : 'have'} RDP (port 3389) open on the internal network: ${list(rows.map(name))}.`, 'This port is open on the internal network; nothing shows it is exposed to the Internet. The External exposure page shows which ports are really visible from outside.']
      : ['No device in the inventory has RDP (port 3389) open.']
    if (rows.some((a) => a.id === 'a-srvad')) answer.push('Start with SRV-AD: it is the domain server and should only allow RDP through the VPN.')
    return { answer, table: rows.length ? assetTable(rows, { col: 'How the port was found', of: (a) => { const s = a.services.find((x) => x.port === 3389)!; return `${s.source}, confidence ${Math.round(s.confidence * 100)}%` } }) : null, tool_calls: [tc('search_assets', '{"port": 3389}', rows)], citations: rows.length ? [inv, { title: 'Open services from active and passive sensors' }] : [inv] }
  }

  if (has(q, ['unapproved', 'not approved', 'not added', 'new device', 'unknown device', 'pending', 'awaiting approval'])) {
    const rows = assets.filter((a) => !a.approved)
    return {
      answer: rows.length ? [`${plural(rows.length, 'device')} ${rows.length === 1 ? 'is' : 'are'} not added yet: ${list(rows.map(name))}.`, 'Open Devices to add, mark as unknown or delete. A device using a random MAC address is often a phone; still ask its owner.'] : ['No device is waiting to be added.'],
      table: rows.length ? assetTable(rows, { col: 'First seen', of: (a) => fmtDate(a.first_seen) }) : null,
      actions: rows.slice(0, 1).map((a) => ({ kind: 'approve_device' as const, id: a.id, name: name(a), href: `/devices/${a.id}` })),
      tool_calls: [tc('search_assets', '{"approved": false}', rows)], citations: [inv],
    }
  }

  if (!has(q, ['nas', 'qnap', 'synology', 'camera', 'hikvision']) && has(q, ['confirmed', 'vulnerab', 'finding', 'urgent', 'critical', 'exploit', 'attack', 'compromis', 'cve'])) {
    const onlyConfirmed = has(q, ['confirmed'])
    const rows = findings.filter((f) => (onlyConfirmed ? f.status === 'confirmed' : f.status === 'confirmed' || f.status === 'suspected'))
    const nameOf = (id: string) => { const a = assets.find((x) => x.id === id); return a ? name(a) : id }
    const conf = rows.filter((f) => f.status === 'confirmed')
    const lst = list(rows.map((f) => `${f.cve} on ${nameOf(f.asset_id)}`))
    return {
      actions: rows.slice(0, 1).map((f) => ({ kind: 'handle_finding' as const, id: f.id, name: `${f.cve} on ${nameOf(f.asset_id)}`, href: `/findings/${f.id}` })),
      answer: rows.length ? [onlyConfirmed ? `${plural(rows.length, 'finding')} ${rows.length === 1 ? 'is' : 'are'} confirmed: ${lst}.` : `${plural(rows.length, 'finding')} ${rows.length === 1 ? 'is' : 'are'} unresolved, ${conf.length} of them confirmed: ${lst}.`, conf.length ? 'A confirmed finding means a safe scan sample saw signs of the vulnerability, the device itself reports an affected version, or a person checked it; handle these first, then the suspected ones.' : 'All findings are suspected from the version or product; none is confirmed yet.'] : ['There are no unresolved findings.'],
      table: rows.length ? { columns: ['Device', 'CVE', 'Status', 'Severity'], rows: rows.map((f) => ({ href: `/findings/${f.id}`, cells: [nameOf(f.asset_id), f.cve, f.status === 'confirmed' ? 'Confirmed' : 'Suspected', SEV[f.severity] ?? f.severity] })) } : null,
      tool_calls: [{ tool: 'list_findings', args: onlyConfirmed ? '{"status": "confirmed"}' : '{"status": ["confirmed", "suspected"]}', result: plural(rows.length, 'finding') }], citations: [{ title: `Findings: ${plural(findings.length, 'record')} searched` }],
    }
  }

  if (has(q, ['nas', 'qnap', 'synology'])) {
    const rows = assets.filter((a) => a.kind === 'nas')
    const withF = (a: Asset) => findings.filter((f) => f.asset_id === a.id && (f.status === 'confirmed' || f.status === 'suspected')).length
    if (rows.length === 0) return { answer: ['The inventory has no NAS device.'], table: null, tool_calls: [tc('search_assets', '{"kind": "nas"}', [])], citations: [inv] }
    return {
      answer: [`There ${rows.length === 1 ? 'is' : 'are'} ${rows.length} NAS: ${list(rows.map((a) => `${name(a)} (${a.os?.value ?? 'version unknown'})`))}.`, ...rows.filter((a) => withF(a) > 0).map((a) => `${name(a)} has ${plural(withF(a), 'unresolved finding')}.`)],
      table: assetTable(rows, { col: 'Unresolved findings', of: (a) => String(withF(a)) }),
      actions: rows.slice(0, 1).map((a) => ({ kind: 'check_device' as const, id: a.id, name: name(a), href: `/devices/${a.id}` })),
      tool_calls: [tc('search_assets', '{"kind": "nas"}', rows), { tool: 'list_findings', args: `{"asset_id": [${rows.map((a) => `"${a.id}"`).join(', ')}]}`, result: plural(rows.reduce((n, a) => n + withF(a), 0), 'finding') }], citations: [inv, { title: 'Findings per device' }],
    }
  }

  if (has(q, ['camera', 'hikvision', 'nvr', 'recorder'])) {
    const rows = assets.filter((a) => a.kind === 'camera' || a.kind === 'nvr')
    if (rows.length === 0) return { answer: ['The inventory has no camera or recorder.'], table: null, tool_calls: [tc('search_assets', '{"kind": ["camera", "nvr"]}', [])], citations: [inv] }
    return {
      answer: [`There ${rows.length === 1 ? 'is' : 'are'} ${plural(rows.length, 'camera or recorder', 'cameras and recorders')}: ${list(rows.map(name))}.`, 'Cameras are fragile devices, so after one gentle scan Vedette does not scan them again. Block cameras from reaching the Internet.'],
      table: assetTable(rows, { col: 'Vendor and model', of: (a) => `${a.vendor?.value ?? '–'} ${a.model?.value ?? ''}`.trim() }),
      tool_calls: [tc('search_assets', '{"kind": ["camera", "nvr"]}', rows)], citations: [inv],
    }
  }

  if (has(q, ['end of support', 'end-of-support', 'unsupported', 'outdated', 'old os', 'operating system', 'windows 10', 'server 2016'])) {
    const rows = assets.filter((a) => /windows 10|server 2016/i.test(a.os?.value ?? ''))
    return {
      answer: rows.length ? [`${plural(rows.length, 'device')} run${rows.length === 1 ? 's' : ''} an operating system that is out of support or about to be: ${list(rows.map(name))}.`, 'Windows 10 free support ended in 10/2025; Windows Server 2016 extended support ends in 01/2027. Plan the upgrade before then.'] : ['No device in the inventory runs an operating system close to end of support.'],
      table: rows.length ? assetTable(rows) : null,
      tool_calls: [{ tool: 'search_assets', args: '{"os_matches": ["Windows 10", "Server 2016"]}', result: boxApart(rows) }], citations: [inv, { title: 'Microsoft support lifecycle' }],
    }
  }

  const words = norm(question).split(/[^a-z0-9.]+/).filter((w) => w.length >= 3 && !STOP.has(w))
  const rows = words.length ? assets.filter((a) => {
    const hay = norm([a.name, a.hostname, a.ip, a.vendor?.value, a.model?.value, a.os?.value, ...a.software.map((s) => s.display)].filter(Boolean).join(' ')).split(/[^a-z0-9.]+/)
    return words.some((w) => hay.some((h) => h === w || (w.length >= 4 && h.startsWith(w))))
  }) : []
  if (rows.length) return { answer: [`Found ${plural(rows.length, 'device')} matching keywords in the question: ${list(rows.map(name))}.`], table: assetTable(rows), tool_calls: [{ tool: 'search_assets', args: JSON.stringify({ text: words.join(' ') }), result: boxApart(rows) }], citations: [inv] }
  return { answer: ['Nothing in this box matches the question, so there is no answer. The AI only answers from the inventory and findings on this box. Try a device name, IP, vendor or port, for example "Which machines still expose RDP?".'], table: null, tool_calls: [{ tool: 'search_assets', args: JSON.stringify({ text: words.join(' ') }), result: DEV(0) }], citations: [] }
}
