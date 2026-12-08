// The recipes of docs/cookbook, from the build (virtual:cookbook): the same files GitHub shows. README.md is GitHub's index; the
// Help page builds its own list from the recipes' titles and goals, so the index carries no notes for contributors.
import { IMAGES, PAGES } from 'virtual:cookbook'
import { parseMarkdown, plainText, type Block } from './parse'

/** A heading of a recipe the page can jump to: its anchor and words. */
export type Anchor = { id: string; text: string; level: 2 | 3 }

export type Recipe = {
  slug: string; title: string; goal: string
  /** How long it takes, as the recipe says it ("about 15 minutes"); '' when it does not say. */
  time: string
  blocks: Block[]
  /** The recipe's section headings, in order, for "On this page" and for deep links (`/help/<slug>#<id>`). */
  anchors: Anchor[]
  /** Everything the recipe says, lower case, for the Help search. */
  text: string
}

/** The anchor of a heading: its words in lower case, joined by hyphens ("Part B: backup and restore" → part-b-backup-and-restore). */
export const anchorOf = (text: string) => text.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')

function words(blocks: Block[]): string[] {
  return blocks.flatMap((b): string[] => {
    switch (b.kind) {
      case 'heading': return [b.text]
      case 'paragraph': return [plainText(b.children)]
      case 'list': return b.items.flatMap(words)
      case 'table': return [b.head, ...b.rows].flat().map(plainText)
      case 'code': return [b.text]
      default: return []
    }
  })
}

function recipeOf(file: string, markdown: string): Recipe {
  const blocks = parseMarkdown(markdown)
  const h1 = blocks.find((b) => b.kind === 'heading' && b.level === 1)
  const lead = (label: string) => blocks.find((b) => b.kind === 'paragraph' && plainText(b.children).startsWith(`${label}:`))
  const goal = lead('Goal')
  const time = lead('Time')
  const strip = (b: Block | undefined, label: string) => (b?.kind === 'paragraph' ? plainText(b.children).replace(new RegExp(`^${label}:\\s*`), '') : '')
  // The page shows the title, the goal and the time in its header: the body starts with the first section.
  const body = blocks.filter((b) => b !== h1 && b !== goal && b !== time)
  return {
    slug: file.replace(/\.md$/, ''),
    title: h1?.kind === 'heading' ? h1.text : file,
    goal: strip(goal, 'Goal'),
    // "about 15 minutes: 5 to 10 for the install, …" → "about 15 minutes"
    time: strip(time, 'Time').split(/[:;,]/)[0]!.replace(/\.$/, '').trim(),
    blocks: body,
    anchors: body.flatMap((b): Anchor[] => (b.kind === 'heading' && b.level >= 2 ? [{ id: anchorOf(b.text), text: b.text, level: b.level as 2 | 3 }] : [])),
    text: words(blocks).join(' ').toLowerCase(),
  }
}

export const RECIPES: Recipe[] = PAGES.filter((p) => p.file !== 'README.md').map((p) => recipeOf(p.file, p.markdown))

export const recipeBySlug = (slug: string | undefined) => RECIPES.find((r) => r.slug === slug)

/** The served URL of an image a recipe names ("images/x.webp"); undefined for an image that is not in docs/cookbook/images. */
export const imageUrl = (src: string) => IMAGES[src.replace(/^\.\//, '')]

/** Where a link of a recipe goes: another recipe (xx.md) is its Help page, the index (README.md) is /help, the web stays the web. */
export function linkTarget(href: string): { internal: string } | { external: string } | null {
  if (/^https?:\/\//.test(href)) return { external: href }
  const md = /^(?:\.\/)?([\w-]+)\.md(#[\w-]+)?$/.exec(href)
  if (!md) return null
  if (md[1] === 'README') return { internal: '/help' }
  return recipeBySlug(md[1]) ? { internal: `/help/${md[1]}${md[2] ?? ''}` } : null
}

/** The guides that match what was typed: every word must appear in the title, the goal or the text. Title hits first. */
export function searchRecipes(q: string): Recipe[] {
  const terms = q.toLowerCase().split(/\s+/).filter(Boolean)
  if (!terms.length) return RECIPES
  const hits = RECIPES.filter((r) => terms.every((w) => r.text.includes(w) || r.title.toLowerCase().includes(w)))
  const inTitle = (r: Recipe) => terms.every((w) => `${r.title} ${r.goal}`.toLowerCase().includes(w))
  return [...hits.filter(inTitle), ...hits.filter((r) => !inTitle(r))]
}
