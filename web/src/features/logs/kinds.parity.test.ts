/// <reference types="node" />
// content/logs/kinds.json is the Go side's copy of the log source kinds (modules/logs validates a source's protocol with it).
// The catalog of this feature is the approved GUI contract: they must say the same, kind for kind, so a kind or a protocol
// cannot be added to one side only.
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { CATALOG } from './catalog'
import { KIND_IDS } from './kinds'

const FILE = join(import.meta.dirname, '../../../../content/logs/kinds.json')
const kinds = JSON.parse(readFileSync(FILE, 'utf8')) as { id: string; protos: string[]; reads: string; events: string }[]

describe('log source kinds: the GUI catalog and content/logs/kinds.json agree', () => {
  it('the same kinds', () => {
    expect(kinds.map((k) => k.id).sort()).toEqual([...KIND_IDS].sort())
  })
  for (const k of kinds) {
    it(`${k.id}: protocols (first is the default) and what is read`, () => {
      const e = CATALOG[k.id as keyof typeof CATALOG]
      expect(e).toBeDefined()
      expect(k.protos).toEqual(e.protos)
      expect(k.reads).toBe(e.reads)
      expect(k.events).toBe(e.events)
    })
  }
})

// A setup that sends less than the box reads looks like it works: nothing of it arrives, and the page still says what is read.
const EVENT_FILES = join(import.meta.dirname, '../../../../modules/logs/data/events')
interface EventFile { id: string; kinds: string[] | null; include?: string[]; samples: { line: string; none?: boolean }[] }
const eventFiles = readdirSync(EVENT_FILES).map((f) => JSON.parse(readFileSync(join(EVENT_FILES, f), 'utf8')) as EventFile)
const samplesOf = (kind: string) => eventFiles.filter((f) => f.kinds?.includes(kind))
  .flatMap((f) => [f, ...eventFiles.filter((o) => f.include?.includes(o.id))])
  .flatMap((f) => f.samples).filter((s) => !s.none).map((s) => s.line)
const setupOf = (kind: keyof typeof CATALOG) => CATALOG[kind].snippets({ ip: '192.0.2.10', port: 514, proto: CATALOG[kind].protos[0]! }).map((s) => s.code).join('\n')
const LEVELS: Record<string, number> = { error: 3, errors: 3, warning: 4, warnings: 4, notice: 5, notifications: 5, info: 6, information: 6, informational: 6, debug: 7, debugging: 7 }

describe('the setup of a kind lets through what the box reads from it', () => {
  for (const k of kinds.filter((x) => x.events !== 'none')) {
    const id = k.id as keyof typeof CATALOG
    const asked = [...setupOf(id).matchAll(/(?:\bany|\blevel|logging trap|\bseverity:?|[Ll]ogging level:) (\w+)/gi)]
      .map((m) => LEVELS[m[1]!.toLowerCase()]).filter((n) => n !== undefined)
    if (!asked.length) continue
    it(`${id}: the severity of its sample lines`, () => {
      // PRI modulo 8 is the severity; a device sends a level and everything more severe.
      const worst = Math.max(0, ...samplesOf(id).map((l) => /^<(\d+)>/.exec(l)).filter((m) => m !== null).map((m) => Number(m[1]) % 8))
      expect(Math.min(...asked)).toBeGreaterThanOrEqual(worst)
    })
  }

  for (const id of ['cisco-ios', 'cisco-switch'] as const) {
    it(`${id}: turns on the messages its sign-ins and changes come in`, () => {
      const code = setupOf(id)
      const needs: Record<string, string[]> = {
        '%SEC_LOGIN-': ['login on-success log', 'login on-failure log'],
        '%PARSER-5-CFGLOG_LOGGEDCMD': ['archive', 'log config', 'logging enable', 'notify syslog'],
      }
      for (const [message, commands] of Object.entries(needs)) {
        expect(samplesOf(id).some((l) => l.includes(message)), message).toBe(true)
        for (const c of commands) expect(code.split('\n').map((l) => l.trim()).some((l) => l.startsWith(c)), c).toBe(true)
      }
    })
  }
})

// An event the block asks for never comes when the audit policy does not record it: each is recorded by default, or its subcategory is
// in the notes. The defaults are those of a Windows server or domain controller that nobody changed.
describe('the Windows setup names the audit policy of every event it asks for', () => {
  const BY_DEFAULT = null
  const SUBCATEGORY: Record<number, string | null> = {
    104: BY_DEFAULT, 1102: BY_DEFAULT, 7045: BY_DEFAULT, // written whatever the policy says
    4719: BY_DEFAULT, 4720: BY_DEFAULT, 4722: BY_DEFAULT, 4724: BY_DEFAULT, 4726: BY_DEFAULT,
    4728: BY_DEFAULT, 4732: BY_DEFAULT, 4740: BY_DEFAULT, 4756: BY_DEFAULT,
    4624: 'Audit Logon', 4625: 'Audit Logon', 4776: 'Audit Credential Validation', 4771: 'Audit Kerberos Authentication Service',
    4697: 'Audit Security System Extension', 4698: 'Audit Other Object Access Events', 4688: 'Audit Process Creation',
  }
  const asked = [...setupOf('windows').matchAll(/EventID=(\d+)/g)].map((m) => Number(m[1]))
  const notes = (CATALOG.windows.notes ?? []).join(' ')
  it('the query asks for events', () => expect(asked.length).toBeGreaterThan(10))
  for (const id of new Set(asked)) {
    it(`event ${id}`, () => {
      expect(Object.keys(SUBCATEGORY)).toContain(String(id))
      const name = SUBCATEGORY[id]
      if (name) expect(notes).toContain(name)
    })
  }
})
