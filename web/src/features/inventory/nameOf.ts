import i18n from '@/lib/i18n'
import type { Asset } from '@/lib/types'
import type { AppliedValue } from './types'

/** `software`: the device's lines (the device page); `product`: the one line the Devices list sends for a hand-added device (its first
 *  installed line by name), since the list carries no lines. `mac`: the device's own MAC (a host name that holds it is a factory name).
 *  `applied`: what the device pages show from an applying source, not confirmed (a Devices row's `applied`, the device page's
 *  `d.applied`); every other page names a device from what the sources observed, as the backend does. */
type Named = Pick<Asset, 'hostname' | 'vendor' | 'model' | 'ip'> & { name?: Asset['name']; origin?: Asset['origin']; os?: Asset['os']; mac?: Asset['mac']; software?: { display: string; not_installed?: boolean }[]; product?: { display: string } | null; applied?: { vendor?: AppliedValue; model?: AppliedValue } | null }

/** The name a person gave the device in Vedette, trimmed; '' when none. */
const userName = (a: Named) => a.name?.trim() ?? ''

const hasIp = (a: Named) => !!a.ip && a.ip !== '—'

/** The maker a network scan or the passive sensor reports is the one of the device's network card (the MAC's IEEE prefix), as the
 *  backend's `inventory.CardVendor`: who made the card, not what the device is. */
export const cardVendor = (o: Asset['vendor']) => !!o && !o.software_id && (o.source === 'nmap' || o.source === 'passive')

/** The product an OS or firmware text names, without its release (the backend's `inventory.OSProduct`): the words before the first
 *  one that starts with a digit or a bracket ("VMware ESXi 8.0 Update 3 (build 24022510)" is "VMware ESXi"). */
export function osProduct(os: string): string {
  const words: string[] = []
  for (const w of os.split(/\s+/).filter(Boolean)) {
    if (/^[0-9([-]/.test(w)) break
    words.push(w)
  }
  return words.join(' ')
}

/** The OS the naming rule may use (the backend's `inventory.NamingOS`): never a network scan's fingerprint guess, never a declared OS row. */
const namingOS = (o: Asset['os'] | undefined) => (o && o.basis !== 'guess' && !o.software_id && o.source !== 'declared' ? o.value.trim() : '')

/** The first word of a name with only its letters and digits ("Apple," is "Apple"). */
const firstWord = (s: string) => (s.trim().split(/\s+/)[0] ?? '').replace(/[^\p{L}\p{N}]/gu, '')

/** Two maker names are one company: their first words are the same, case and punctuation aside (the backend's `inventory.SameMaker`). */
export function sameMaker(a: string, b: string): boolean {
  const fa = firstWord(a), fb = firstWord(b)
  return !!fa && fa.toLowerCase() === fb.toLowerCase()
}

/** A maker and model as one name: the model alone when it starts with the maker's first word ("Brother DCP-T720DW"), else the two
 *  joined (the backend's `inventory.MakerModel`). */
export function makerModel(vendor: string, model: string): string {
  if (!model) return vendor
  return !vendor || sameMaker(vendor, model) ? model : `${vendor} ${model}`
}

/** A host name that holds the device's own MAC, all 12 hex digits or the last 6 ("BRW<mac>", "NPI<last 6>", "ESP_<last 6>"), is a
 *  factory default that names no machine (the backend's `inventory.FactoryName`). */
export function factoryName(host: string, mac: string): boolean {
  const hex = mac.toLowerCase().replace(/[^0-9a-f]/g, '')
  if (hex.length !== 12) return false
  return host.toLowerCase().replace(/[^0-9a-z]/g, '').includes(hex.slice(6))
}

/** The name and the applied value it rests on (for the "not confirmed" marker). */
function nameParts(a: Named): { name: string; applied?: AppliedValue } {
  if (userName(a)) return { name: userName(a) }
  const host = a.hostname?.trim() ?? ''
  const factory = !!host && factoryName(host, a.mac ?? '')
  if (host && !factory) return { name: host }
  // The backend lists software by display name (ORDER BY display): the first of them, whatever order this array has.
  // what it runs: never a line a person said is not installed
  const product = a.origin !== 'manual' ? undefined : a.software ? a.software.filter((s) => !s.not_installed).map((s) => s.display.trim()).filter(Boolean).sort()[0] : a.product?.display.trim() || undefined
  if (product) return { name: hasIp(a) ? product : i18n.t('common:device.noDevice', { product }) }
  // A maker or model read from a person's declared OS row (software_id) is not the observations' (inventory INV-45): the backend's
  // naming rule leaves it out, and so does this one, so a device has one name on every page.
  let vendor = a.vendor && !a.vendor.software_id ? a.vendor.value.trim() : ''
  let model = a.model && !a.model.software_id ? a.model.value.trim() : ''
  let card = !!vendor && cardVendor(a.vendor)
  // the pages only: an applied model fills a missing one, an applied maker takes a card maker's place when it is another company
  const appliedModel = !model && a.applied?.model?.value.trim() ? a.applied.model : undefined
  if (appliedModel) model = appliedModel.value.trim()
  const av = a.applied?.vendor
  const appliedVendor = av && av.value.trim() && (!vendor || (card && !sameMaker(av.value, vendor))) ? av : undefined
  if (appliedVendor) { vendor = appliedVendor.value.trim(); card = false }
  if (model && (!vendor || !card)) return { name: makerModel(vendor, model), applied: appliedVendor ?? appliedModel }
  if (!model && vendor && !card && !appliedVendor) return { name: vendor }
  if (factory) return { name: host }
  if (model) return { name: makerModel(vendor, model), applied: appliedModel }
  const os = osProduct(namingOS(a.os))
  if (os) return { name: os }
  if (vendor) return { name: i18n.t('common:device.makerDevice', { maker: vendor }), applied: appliedVendor }
  return { name: hasIp(a) ? a.ip : '' }
}

/** One naming rule for every module, exactly like the backend's `inventory.DisplayName` (findings, scans, reports, their mocks; the
 *  shared cases in modules/inventory/testdata/naming.json): the name a person gave in Vedette (`name`); the host name, unless it is a
 *  factory name that holds the device's own MAC; a hand-declared device follows its first product, with no IP "<product> (no device)";
 *  its maker and model when the maker is not only its network card's, a model with no maker, or a stated maker alone (on the device
 *  pages, an applied maker of another company in the card maker's place and an applied model filling a missing one); the factory host
 *  name; the card maker with the model; the product of the OS or firmware it states ("VMware ESXi"); "<maker> device"; the IP. A
 *  model that starts with its maker's first word is shown alone. '' when nothing is known. */
// Its words are in the bundled `common` namespace: other features (Runs, a finding's firewall list) call it outside any component that
// waits for `inventory`, and a lazy namespace would show the raw key there ("makerDevice").
export function displayName(a: Named): string {
  return nameParts(a).name
}

/** The applied value (maker or model) the device's name rests on, for its "not confirmed" marker; undefined when the name rests on
 *  what the sources observed or a person typed. */
export function namedByApplied(a: Named): AppliedValue | undefined {
  return nameParts(a).applied
}

/** The name every screen but the device pages gives a device (findings, scans, the search, as the backend's `Names` and scan titles):
 *  `nameOf` over what the sources observed, without what a source applied (INV-26, INV-67), even when the row carries it. */
export const observedName = (a: Named, fallback: string) => nameOf({ ...a, applied: null }, fallback)

/** The name on the Devices page: like `displayName`, but a device known only by IP gets its type too ("Router 192.168.1.1"), and one known by nothing gets the type. */
export function nameOf(a: Named, fallback: string) {
  if (userName(a)) return userName(a) // a person's name is shown as typed, even when it is the IP
  const name = displayName(a)
  return name && name === a.ip ? `${fallback} ${a.ip}` : name || fallback
}

/** A product someone said they run, with no address and no name (the add form's software path, CSV, the weekly "I have this"):
 *  declared software, not a device; nothing scans it, it is matched against exploited CVEs by its product. */
export const declaredSoftwareOnly = (a: Named) => a.origin === 'manual' && !a.hostname && !hasIp(a)

/** A device a person added by hand that no sensor, scan or agent has reported since. The inventory writes last_seen = first_seen =
 *  the time it was added, and only a report moves last_seen (max of the report's time), never a person's edit; so last_seen is a
 *  sighting only once it is past first_seen. Such a device reads "Never seen on the network" and "Added by hand", never "Last seen". */
export const neverSeen = (a: Pick<Asset, 'origin' | 'first_seen' | 'last_seen'>) => a.origin === 'manual' && Date.parse(a.last_seen) <= Date.parse(a.first_seen)

/** Whether the device page shows this device's Sources card (where its network scan is switched on): not ignored, not declared
 *  software only. The box has it too: its rows say what applies to it (not scanned, no SNMP, its own agent with Check now). A pointer
 *  to Sources elsewhere on the page links there only when it is shown. */
export const hasSourcesCard = (a: Named & { is_box: boolean; ignored_at?: string | null }) => !a.ignored_at && !declaredSoftwareOnly(a)

/** Whether the device page shows this device's SNMP card: an admin, active discovery on, a real device (not the box, not ignored,
 *  not declared software only). Last checks reads it too, so its "Set it up in Sources" link never points at no card. */
export const hasSnmpCard = (a: Named & { is_box: boolean; ignored_at?: string | null }, admin: boolean, on: boolean) => admin && on && !a.is_box && !a.ignored_at && !declaredSoftwareOnly(a)

/** Characters a name in Vedette cannot hold (as the backend's userName, #929): < >, C0 and C1 controls, bidi marks,
 *  overrides and isolates, zero-width characters, the soft hyphen, word joiners and U+FEFF. They would show the name reversed or blank. */
const BAD_NAME = /[<>\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/
/** Whether a trimmed name in Vedette is refused: more than 64 characters or a character of BAD_NAME. '' (none) is fine. */
export const badUserName = (s: string) => [...s].length > 64 || BAD_NAME.test(s)
