import { Building2, Camera, CircleHelp, Cpu, Globe, HardDrive, Laptop, Monitor, Network, Phone, Printer, Router, Server, Shield, Smartphone, Video, Wifi, type LucideIcon } from 'lucide-react'
import { categoryLabel, categoryOf, kindLabel } from '@/lib/deviceTypes'
import type { AssetKind, KindGuess } from '@/lib/types'
import i18n from '@/lib/i18n'
import { UserError } from '@/lib/errorText'

/** One icon per category; the 13 types of before keep their own icon. */
const CATEGORY_ICON: Record<string, LucideIcon> = {
  network: Network, security: Shield, wireless: Wifi, server: Server, computer: Monitor, mobile: Smartphone, printer: Printer,
  video: Camera, telephony: Phone, storage: HardDrive, iot: Cpu, ot: Building2, web: Globe, unknown: CircleHelp,
}
const TYPE_ICON: Record<string, LucideIcon> = { router: Router, nvr: Video, laptop: Laptop }
export const kindIcon = (kind: AssetKind): LucideIcon => TYPE_ICON[kind] ?? CATEGORY_ICON[categoryOf(kind)] ?? CircleHelp

/** What the list and the device page show as the type: the type an applying source gave (INV-67: from what the device says, not
 *  confirmed: `applied`) whenever the backend sends it, which it does only where it outranks the kind (an unknown kind, or a network
 *  scan's guess: a person, an agent, SNMP and the device's own statement rank above it); else the kind, or while it is unknown what the
 *  rules say it most likely is. */
export function shownKind(d: { kind: AssetKind; guess?: KindGuess | null; applied?: { kind?: { value: string } } | null }): { kind: AssetKind; guessed: boolean; applied?: boolean } {
  if (d.applied?.kind) return { kind: d.applied.kind.value as AssetKind, guessed: true, applied: true }
  return d.kind === 'unknown' && d.guess ? { kind: d.guess.kind, guessed: true } : { kind: d.kind, guessed: false }
}
/** "Network · Switch": the category, then the type. */
export const typeLine = (kind: AssetKind) => `${categoryLabel(categoryOf(kind))} · ${kindLabel(kind)}`

/** Read the file the user chose: File.text() if available, otherwise FileReader. */
export function readText(file: File): Promise<string> {
  if (typeof file.text === 'function') return file.text()
  return new Promise((resolve, reject) => {
    const r = new FileReader()
    r.onload = () => resolve(String(r.result ?? ''))
    r.onerror = () => reject(new UserError(i18n.t('common:error.fileRead')))
    r.readAsText(file)
  })
}

export async function sha256Hex(text: string): Promise<string> {
  try {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
    return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('')
  } catch { return '' }
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
/** "Core switches (v3)": a credential's name with its SNMP version once. A name that already ends in the version ("Core switches (v3)",
 *  "Printers v2c", "[V3]") is shown as it is (#849, from a review of the Add dialog). */
export function credentialLabel(name: string, version: string, versionText: string): string {
  const says = new RegExp(`(^|[\\s([])${escapeRe(version)}[)\\]]?$`, 'i').test(name.trim())
  return says ? name : `${name} (${versionText})`
}
