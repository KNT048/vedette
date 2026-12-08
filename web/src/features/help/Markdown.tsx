import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { CodeBlock } from '@/components/common/CodeBlock'
import { cn } from '@/lib/utils'
import { anchorOf, imageUrl, linkTarget } from './cookbook'
import type { Block, Inline } from './parse'

function Image({ src, alt }: { src: string; alt: string }) {
  const url = imageUrl(src)
  if (!url) return null
  return <img src={url} alt={alt} loading="lazy" className="h-auto max-w-full rounded-lg border border-rule bg-surface" />
}

function Inlines({ items }: { items: Inline[] }): ReactNode {
  return items.map((x, i) => {
    switch (x.kind) {
      case 'text': return x.text
      case 'strong': return <strong key={i} className="font-semibold text-ink"><Inlines items={x.children} /></strong>
      case 'code': return <code key={i} className="rounded-xs bg-sunken px-1 py-0.5 font-mono text-meta text-ink">{x.text}</code>
      case 'image': return <Image key={i} src={x.src} alt={x.alt} />
      case 'link': {
        const to = linkTarget(x.href)
        if (!to) return <Inlines key={i} items={x.children} />
        return 'internal' in to
          ? <Link key={i} to={to.internal} className="link">{<Inlines items={x.children} />}</Link>
          : <a key={i} href={to.external} target="_blank" rel="noreferrer" className="link"><Inlines items={x.children} /></a>
      }
    }
  })
}

function BlockView({ block, nested }: { block: Block; nested?: boolean }): ReactNode {
  switch (block.kind) {
    case 'heading': {
      // the page's title is the recipe's h1: its sections are h2, their parts h3, each an anchor ("On this page", deep links)
      const id = anchorOf(block.text)
      return block.level <= 2
        ? <h2 id={id} className="mt-6 scroll-mt-20 border-t border-rule pt-6 text-lg font-semibold tracking-tight text-ink first:mt-0 first:border-t-0 first:pt-0"><Inlines items={block.children} /></h2>
        : <h3 id={id} className="mt-3 scroll-mt-20 text-base font-semibold text-ink"><Inlines items={block.children} /></h3>
    }
    case 'paragraph': return <p className={cn(!nested && 'max-w-[68ch]')}><Inlines items={block.children} /></p>
    case 'image': return <figure className="my-1"><Image src={block.src} alt={block.alt} /></figure>
    case 'code': return <CodeBlock code={block.text} wrapOnPhone />
    case 'list': {
      if (block.ordered) {
        // the steps: each number in a round marker beside its step, the step's paragraphs, shots and code under its first line
        return (
          <ol start={block.start} className="grid list-none gap-6">
            {block.items.map((item, i) => (
              <li key={i} className="grid grid-cols-[1.5rem_minmax(0,1fr)] gap-3">
                <span className="mt-px grid size-6 place-items-center rounded-full bg-accent-soft text-caption font-semibold text-accent tabular-nums">{block.start + i}</span>
                <div className="grid min-w-0 gap-3"><Blocks blocks={item} nested /></div>
              </li>
            ))}
          </ol>
        )
      }
      return <ul className="grid list-disc gap-1.5 pl-5 marker:text-faint">{block.items.map((item, i) => <li key={i} className="pl-1"><div className="grid gap-2"><Blocks blocks={item} nested /></div></li>)}</ul>
    }
    case 'table': return (
      <div className="overflow-x-auto rounded-lg border border-rule" tabIndex={0}>
        <table className="w-full text-sm">
          <thead className="bg-subtle text-left text-caption text-faint"><tr>{block.head.map((c, i) => <th key={i} className="px-3 py-2 font-medium"><Inlines items={c} /></th>)}</tr></thead>
          <tbody>{block.rows.map((r, i) => <tr key={i} className="border-t border-rule">{r.map((c, k) => <td key={k} className="px-3 py-2 align-top"><Inlines items={c} /></td>)}</tr>)}</tbody>
        </table>
      </div>
    )
  }
}

function Blocks({ blocks, nested }: { blocks: Block[]; nested?: boolean }) {
  return blocks.map((b, i) => <BlockView key={i} block={b} nested={nested} />)
}

/** A recipe's blocks as a page body: a reading line length, the screenshots as wide as the column. */
export function Markdown({ blocks }: { blocks: Block[] }) {
  return <div className="grid gap-4 text-sm leading-relaxed text-ink">{<Blocks blocks={blocks} />}</div>
}
