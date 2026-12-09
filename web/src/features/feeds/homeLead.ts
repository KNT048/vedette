// Home's order of work across the devices and the public addresses: the headline ("Do this first") and the rows of "After that".
// The devices' fixes come ordered by the box (Overview.first, by urgency layer); an exploited issue on a public address that is
// proved (strong) counts as layer Exploited. It yields to an active attack on the network and wins a tie at Exploited: anyone on
// the Internet can reach it, nobody needs to be inside the network first. An issue that is not proved never takes a place here
// (it may be a false alarm); Findings lists it with the others.
import { FIRST_TOP } from '@/features/findings/contract'
import type { FirstItem, Overview } from '@/features/findings/types'
import type { OpenFindingStatus } from '@/lib/statusCodes'

export type PublicItem = NonNullable<Overview['public']>['items'][number]
export type HomeItem = { kind: 'lan'; item: FirstItem; status: OpenFindingStatus } | { kind: 'public'; item: PublicItem; status: 'exploited' }

const lanOf = (item: FirstItem): HomeItem => ({ kind: 'lan', item, status: item.block.status })
const publicOf = (item: PublicItem): HomeItem => ({ kind: 'public', item, status: 'exploited' })

/** Every item in Home's order: active attacks on the network, then the proved public issues, then the rest of the devices' fixes. */
function ordered(o: Overview): HomeItem[] {
  const attack = o.first.filter((f) => f.block.status === 'under_attack')
  const rest = o.first.filter((f) => f.block.status !== 'under_attack')
  const proved = (o.public?.items ?? []).filter((i) => i.strong)
  return [...attack.map(lanOf), ...proved.map(publicOf), ...rest.map(lanOf)]
}

/** The headline and the rows after it (at most FIRST_TOP); no headline when nothing is to do first. */
export function homeOrder(o: Overview): { lead: HomeItem | null; next: HomeItem[] } {
  const all = ordered(o)
  return { lead: all[0] ?? null, next: all.slice(1, 1 + FIRST_TOP) }
}
