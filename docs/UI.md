# UI standard (web app)

The one standard for every screen of `web/` (#842). Order of work: this page → one independent review → shared
components built once in `web/src/components/` and `web/src/app/` → Devices as the reference page (light, dark, phone
screenshots) → other pages in groups → dashboard (#825). Done for each step = before/after screenshots of every
top-level page in the PR, checked on a real box. A page never styles itself; it composes the components named here.
`docs/FRONTEND.md` keeps the stack, voice and generic-look checklist; every visual rule lives here.
**exists** = use as is, **fix** = change named here, **build** = new, name given. These markers record the plan; as of 1.0.0 every
component marked **build** exists, so read a **build** name as the place that rule is implemented.

## 0. Customer ease first: every page follows these (on the #849 drafts)

Convenience is the first rule of the UI: in 2026 no product sends its customer somewhere else, unguided, to do a second task
before the first one can go on.

1. **Do it where you are.** When a step needs something that does not exist yet (an SNMP credential, a scope or LAN range, an
   alert channel, an agent or enrol token, an API key, a user…), the customer creates it right there: the select's last option
   "+ New …" opens a small dialog, saves, and the new item is selected (`CreatableSelect`, §8). The same item stays editable on
   its own page. Never "go to Settings first", never a dead end without a link. As Atlassian's creatable select
   ([Select](https://atlassian.design/components/select/examples#creatable-select)), Linear's label picker that creates the
   label you type ([Labels](https://linear.app/docs/labels)) and Vercel's project import that takes the environment variables
   in the same form ([Environment variables](https://vercel.com/docs/projects/environment-variables)).
2. **Need → place → action is obvious.** Each customer need has one clear place to start. Every dependency that cannot be
   created inline links straight to the exact tab and field (`DependencyLink`: one short reason + a link to
   `/settings/<section>?tab=<tab>#<field-id>`, the field gets focus on arrival), never "see Settings". As GOV.UK's error
   summary links each problem to its field ([Error summary](https://design-system.service.gov.uk/components/error-summary/)).
3. **No action with nothing behind it** (the box offered "Fix by updating the operating system" with no
   update to install). A link, button, banner, dialog or count is shown only when there is something to act on: "Install N
   updates" only at N > 0, "Fix by updating" only when an update fixes an open finding, no "Select all 0", no link a role cannot
   open, no action on a closed item. When work remains but nothing fixes it yet, one honest line says so ("No update fixes these
   yet: see each finding") instead of a dead link. A KPI of 0 is plain text (`KpiStrip`). Findings closed as not relevant are
   hidden wherever findings are listed, with one toggle "Show not relevant (N)" (`NotRelevantToggle`, `?notrelevant=show` on the
   Findings list); counts next to them leave them out. Guard: `web/src/test/emptyActionGuard.test.ts` fails on a `<Link>` or
   `<Button>` whose label states a count that nothing near it checks (named exceptions: `empty-guard:` and `ALLOWED`).
4. **Review check for every page** (§13): list each dependency the page needs; each one is created inline or deep-linked.

## 1. Tokens (`web/src/index.css`)

**Colour.** The app has its own palette, the theme tokens of `web/src/index.css` (the logo keeps its brand colours, `docs/brand/`):
ink-navy surfaces in hairlines, one cyan accent, and colour that carries meaning only (severity dots, the crimson exploited marker,
four status tones with fixed meaning, always with words). Use the Tailwind names (`bg-surface`, `text-muted`…), never a value.

| Token | Light | Dark | Use |
|---|---|---|---|
| `paper` / `side` | `#f6f8fb` / `#eef2f7` | `#0b1324` / `#08101f` | page background / sidebar |
| `surface` / `subtle` | `#ffffff` / `#f8fafc` | `#0e182c` / `#0c1628` | cards, tables, dialogs, popovers, switch thumb / header rows and section bands inside a surface |
| `sunken` / `selected` | `#f0f4f9` / `#e6eef8` | `#13203a` / `#172a4b` | hover and fills, code / the chosen item |
| `ink` / `muted` / `faint` | `#0c1526` / `#445169` / `#5f6c84` | `#e8eef8` / `#a3b0c6` / `#8492ad` | text / secondary text (also edges checkboxes and radios) / tertiary text |
| `rule` / `rule-strong` | `#e1e7ef` / `#cdd6e3` | `#1b2942` / `#273856` | dividers and card edges / control edges that decorate (decoration only) |
| `control` | `#7b889d` | `#5c6f95` | edge of inputs, selects, textareas; switch track when off |
| `accent` (+`-hover`, `-ink`, `-soft`, `-vivid`) | `#06789e` | `#38d4f2` | primary button, active nav bar and tab, links, illustrations |
| `exploited` (+`-deep`, `on-exploited`) | `#d9145f` | `#f43f6e` | the exploited marker |
| `danger` / `warn` / `ok` / `off` (+`-soft`) | `#c0104f` `#9a5b06` `#0b7a47` `#56627a` | `#ff7398` `#f2b04b` `#3dd68c` `#95a2b9` | confirmed or urgent / needs a look / fine or handled / off or unknown |
| `focus` | `#0786ad` | `#38d4f2` | focus ring |
| `sev-*` | | | severity dots (critical, high, medium, low, none, unscored): decoration beside words, no minimum |

The signal amber `#e7a748` is the logo dot only (`SIGNAL` in `components/brand/Logo.tsx`). `control` exists because `rule`
on `surface` is 1.2:1, below the 3:1 that WCAG 1.4.11 asks of a field's edge; Vercel Geist splits its scale the same way
(backgrounds, borders, text: [Geist colors](https://vercel.com/geist/colors)). Each token is set in all three blocks of
`index.css` (light, `[data-theme=dark]`, dark by system).

**Contrast**, computed with the WCAG formula (AA: text 4.5:1, UI edges, indicators and focus 3:1).
`app/tokenContrast.test.ts` reads the three blocks and checks every pair below.

| Pair | Light | Dark | Pair | Light | Dark |
|---|---|---|---|---|---|
| ink on paper / surface / sunken | 17.2 / 18.2 / 16.5 | 15.9 / 15.2 / 13.9 | muted on paper / surface / sunken | 7.5 / 8.0 / 7.2 | 8.5 / 8.1 / 7.4 |
| faint on paper / surface / sunken | 5.0 / 5.3 / 4.8 | 5.9 / 5.6 / 5.2 | ink on side / subtle / selected | 16.2 / 17.4 / 15.6 | 16.3 / 15.5 / 12.3 |
| accent on surface / paper | 5.0 / 4.7 | 10.0 / 10.5 | accent-ink on accent (primary button) | 5.0 | 9.4 |
| ink on accent-soft (active nav) | 16.5 | 11.9 | accent on accent-soft (Preview chip, active icon) | 4.5 | 7.8 |
| muted on any `-soft` (Notice line) | ≥ 7.1 | ≥ 6.3 | warn on warn-soft at 60 % over surface (dashed chip) | 5.1 | 8.3 |
| danger on surface / danger-soft | 6.1 / 5.5 | 6.9 / 6.2 | white (light) / paper (dark) on danger (solid chip, counter) | 6.1 | 7.2 |
| warn on surface / warn-soft | 5.4 / 4.9 | 9.4 / 7.6 | ok on surface / ok-soft | 5.4 / 4.9 | 9.4 / 7.5 |
| off on surface / off-soft | 6.1 / 5.4 | 6.9 / 6.2 | focus on paper / surface / accent-soft | 3.9 / 4.2 / 3.8 | 10.5 / 10.0 / 7.8 |
| control on surface / paper / sunken | 3.6 / 3.4 / 3.2 | 3.5 / 3.7 / 3.2 | switch thumb (surface) on accent / control | 5.0 / 3.6 | 10.0 / 3.5 |
| active nav bar, selected segment edge (accent on surface) | 5.0 | 10.0 | not allowed: rule on surface 1.2, accent-soft on surface 1.1 (light) / 1.3 (dark), white on dark accent 1.8 | | |

A fill of `accent-soft` alone (1.1:1 light, 1.3:1 dark) never marks a state: the active nav item adds a 3 px `accent` leading bar, a selected
segment an `accent` edge (Primer NavList marks the current item the same way: [NavList](https://primer.style/product/components/nav-list/)).

**Type.** Inter (one self-hosted variable file, weights 400/500/600); JetBrains Mono only in `CodeBlock`, logs and the CVSS vector. Six named sizes. The
tokens PR adds `text-caption` and `text-meta` to `@theme` and teaches tailwind-merge their names in `lib/utils.ts`
(`extendTailwindMerge({ extend: { theme: { text: ['caption', 'meta'] } } })`, unit test `lib/utils.test.ts`), or `cn()`
reads them as colours and drops them. The codemod PR (§12) then resets the namespace (`--text-*: initial`) and redefines
exactly these six, so `text-2xl` and the rest stop existing. Names as in [Geist typography](https://vercel.com/geist/typography);
12 px is the floor as in [Primer typography](https://primer.style/product/getting-started/foundations/typography/).

| Class | Size / line | Use |
|---|---|---|
| `text-caption` | 12 / 16 | chips, counters, table header, nav group label |
| `text-meta` | 13 / 20 | the header line, hints, errors, secondary cell text, InfoTip text, CVSS line |
| `text-sm` | 14 / 20 | body, table cells, buttons, nav |
| `text-base` | 16 / 24 | section, card and dialog title; inputs on phones (no iOS zoom) |
| `text-lg` | 18 / 28 | KPI number |
| `text-xl` | 20 / 28 | page title, only through the `page-title` utility (**build**, `@utility` in index.css: xl, 600, -0.01em) |

**Spacing**: the Tailwind 4 px scale only (layout uses 2, 3, 4, 5, 6, 8, 10; half steps inside components), no arbitrary
values, numbers `tabular-nums` ([Primer spacing](https://primer.style/product/primitives/spacing/)). **Radius**, three levels
by role: `rounded-sm` 4 px chips, checkboxes, segments; `rounded-md` 6 px buttons, inputs, cards, tables, Notice;
`rounded-lg` 8 px dialogs, popovers, menus, tooltips (**fix** `dialog.tsx`, `InfoTip`, `dropdown-menu.tsx`); `rounded-full`
counters, switches and the ⓘ. **Shadow**: none on anything in the page (edges are `rule` borders); `shadow-md` popovers,
menus, tooltips, `shadow-lg` dialogs and the drawer. In dark, overlays keep the border because shadows barely show
([Material elevation](https://m3.material.io/styles/elevation/overview)). **Motion**: one ease-out curve and
three durations (`--motion-fast` 120 ms, `--motion-base` 180 ms, `--motion-slow` 240 ms, index.css), only in answer to an action.
A page that opens is laid down from the top, once: its blocks rise 8 px and its list rows 12 px, each a beat after the one above, all in
place within 0.4 s (`page-enter`, Layout.tsx). A wait shows its grey only after 200 ms (`skeleton`, `late`), and a list that
still shows the last filter's rows dims under a moving line after 250 ms (`Settling`). Resting the pointer on a link reads its page ahead
(`app/warm.ts`). Everything that opens in the page opens the same way: `Collapse` (rows, "Details"; `ListRow` takes the part as `panel`)
and every `<details>` are pulled down to their height and fade in over 240 ms, and fold back over 180 ms. Never `{open ? … : null}`
under a toggle. The space above the part is its own padding, not a `gap` of the parent (a gap jumps). The mark of the chosen tab or
segment slides over (`useSlide`). What a tab, a chip, a segment or a section of Settings opens comes in as a page does, from one
place for every page (`app/viewMotion.ts`): a new tab or list needs nothing of its own. Not animated, on purpose: rows added
by "Show more", the rail toggle (it would reflow the whole page every frame), a list that refreshes itself. Progress fills may ease over 700 ms
(`JobProgress`); there is no motion setting: these moves are small, and everyone gets them. Where the
computer asks for less (`prefers-reduced-motion`), a panel fades instead of crossing the screen and nothing pulses or glides (index.css).

## 2. App shell (`app/Layout.tsx`; **build** `app/Sidebar.tsx`, `app/nav.ts`; one caller, so in `app/`, not `components/`)

Decisions from #842. Patterns: collapsible sections ([Atlassian navigation](https://atlassian.design/components/navigation-system)),
groups ([Primer NavList](https://primer.style/product/components/nav-list/)), icon rail and drawer ([Material rail](https://m3.material.io/components/navigation-rail/overview),
[drawer](https://m3.material.io/components/navigation-drawer/overview)), a quiet dense sidebar ([Linear redesign](https://linear.app/now/how-we-redesigned-the-linear-ui)).

- **Order**: logo and org, with "Collapse menu" at the right end of their row; the always-visible block **Home**, **Findings**, **Incidents** (decided
  2026-11-16: "the alert arrives" is a core user journey, and Wiz and CrowdStrike keep Issues and Detections top-level); then the
  groups **Assets** (Devices, External exposure, Vulnerability scans), **Intrusion detection** (Internal traps, Logs),
  **Assistant and reports** (AI assistant, Reports, Lookup); at the foot the `shell.status` slot, **Settings** (one entry,
  decided 2026-11-16: its sections stay in its own menu, as Linear and GitHub do), the user menu (with the running
  version). Each entry names its place (`group`: `pinned` or a group) where its feature declares it
  (`features/<m>/index.tsx`); `app/nav.ts` holds the group order and the "new" marks.
- **Groups**: a group with one visible item renders as that plain item (no header, no chevron); a group with none is not
  drawn ([Primer NavList](https://primer.style/product/components/nav-list/) groups related items, never one link). On a
  default v1 box (Preview modules off) Lookup is therefore a plain item and Intrusion detection is not drawn. A real group's header is a disclosure
  button (`aria-expanded`) that reads as a control: its own icon (`GROUP_ICON`, one no entry uses), semibold, a chevron always in sight; its
  entries are indented under it. **One group is open at a time**: opening one closes the other, so the menu stays short and every press answers.
  The entries are in place in the same frame and only their words fade in (`nav-reveal`, 260 ms; a fade, so reduced motion keeps it). The
  group of the page shown closes like any other: its header then carries the current mark and says "holds this page". Arriving in a group
  opens it; a page outside the groups leaves the menu as it is. The entries move under the pointer, so the second press of a double click
  opens nothing. Groups are drawn only once `/modules` has answered (no header that turns into an item). First visit: every group closed except
  the current page's. What the person opens or closes and the rail choice are saved per user in `localStorage` (`vedette.nav.<userId>`, reads
  and writes in try/catch; on failure the first-visit default).
- **Search and commands** (`app/ShellSearch.tsx`, `app/commands.ts`): the one field of the top bar, ⌘K or Ctrl+K from anywhere. Empty, it lists the
  pages opened last (per user, this browser) and a few things to do; typed in, the pages, settings and actions whose name begins with the words
  come first, then "Look up … on this box" (or the CVE's page), then those known under another word ("smtp"). So Enter on a product, an address
  or a CVE looks it up. It offers only what the role and the modules allow (`app/allowed.ts`, shared with the settings list), and an
  action only opens the page or dialog where it is done: nothing runs from the list.
- **Place**: from `xl` the top bar names the page in the menu's words ("Assets / Devices"), as words: the way back from a page below it is its own breadcrumb. The logo leads Home.
  A page of the menu carries its menu icon beside its title (`PageIcon`).
- **"New" marks, never a number**: Findings and Incidents carry an amber `TriangleAlert` while something urgent came since the person last
  opened that list; how much is open is on the page and on Home. They come from one cheap read, `GET /findings/overview` (cached on the box, shared with Home through the same
  query key `['findings','model','overview']`, 60 s refresh, paused in a hidden tab). A plain table in `app/nav.ts` maps it to
  items: Findings ← `open.news_at` (a finding of the four urgent statuses was made, rose there as alerts tell it, or opened again), Incidents ←
  `incidents.news_at` (a high or critical one opened, rose, or was made new again). Opening the list clears the mark; a detail page does
  not, the list may hold others. What the person saw is kept per user in localStorage. The mark is at the end of the entry, on the icon's
  corner in the rail; its meaning is the hover text and `sr-only` words after the label (no `aria-label` that would hide the visible
  label, WCAG 2.5.3). An error stops the polling. No list fetch in the shell. No summary (findings off, error): no marks.
- **Rail**: from `lg`, "Collapse menu" beside the logo shrinks 240 px to 56 px (then "Expand menu", under the logo; one element, so it keeps the focus; the name always equals the tooltip); groups flatten into icons,
  each group a `role=group` with its own `aria-label` (not a `ul`: page tests query their page's one list), split by a rule. Every nav icon is unique (Internal traps moves from
  `ShieldAlert` to `Radar`). Each icon has a `Tooltip` (**build** `components/ui/tooltip.tsx`, Radix, in `radix-ui`) with the
  label, the mark's words and "Preview" when it is one; the link keeps its label as `sr-only` text and the tooltip
  (`describe={false}`) is not its description, so nothing is read twice. One `TooltipProvider` in `App.tsx`. Focus rings of nav
  entries are drawn inside the entry (`-outline-offset-2`), so a group's clipping never cuts them. The logo becomes the mark; the org name hides; the user
  menu is an icon button with a tooltip; the version lives inside the user menu. The column paints its background and rule the
  full page height at 56 px too (UI-4).
- **Below `lg`** (tablets included, a choice: no persistent nav under 1024 px): a 56 px top bar (menu button, logo, the
  `shell.status` slot on the right) and the same `Sidebar`, expanded, in a left drawer, 288 px, max 85 vw, focus trapped
  (**build** `DrawerContent` in `components/ui/dialog.tsx`; the menu button is its `DialogTrigger`). A header row holds the brand,
  the org and the ✕. A link click (user-menu entries too) closes it and focus goes to `#main` (as on every page change); Esc
  and ✕ return focus to the menu button.
- Active item: `aria-current`, `bg-accent-soft`, `font-medium`, 3 px `accent` leading bar, icon in `accent`; items 36 px tall,
  40 px in the drawer. Preview entries keep `ScopeBadge` (expanded) or "Preview" in the tooltip (rail).
- **`shell.status` slot**: a feature registers `slots: { 'shell.status': Component }` (existing `Slot`), rendered in the
  phone top bar and in the sidebar foot, with prop `compact` (rail, phone). #850's `ScansRunningIndicator` goes here. Both
  copies are mounted at every width (one hidden by CSS), so a slot component stays pure: query state only, no toasts or effects.
  Its icon must not be one the nav uses (`Radar` is Internal traps), and its compact form is named by `Tooltip`, not `title`.

## 3. Page frame (`PageHeader`, `KpiStrip`, `PageTabs`: exist; **build** `components/common/Breadcrumbs.tsx`)

- Content: max 1280 px, gutter 16 / 24 / 40 px (base / `sm` / `lg`), top 24 / 32 px (exists in Layout). Order:
  breadcrumbs → `PageHeader` (20 px under) → at most one page `Notice` (20 px) → `KpiStrip` (20 px) → `PageTabs` (panel 16 px
  under the row) → content; `Section`s 32 px apart. These are the values in the code today; none changes.
- `PageHeader`: `h1` (`page-title`) + one short line (`meta`) + ⓘ (`info`) on the left, actions on the right (one primary at
  most), wraps under on phones ([Primer PageHeader](https://primer.style/product/components/page-header/)). New prop
  `breadcrumbs` renders `Breadcrumbs` above the title.
- Breadcrumbs on every detail page, parents only ("Devices ›"), `text-meta` muted, `nav aria-label="Breadcrumb"` with an `<ol>`
  (correct semantics; page tests then scope their list queries, e.g. `within(main)`); the `h1`
  names the current page ([Atlassian page header](https://atlassian.design/components/page-header)).
- **Standalone pages** (sign-in, first-run setup, change password, SSO return, not found) sit outside the shell: **build**
  `components/common/StandalonePage.tsx`: centred column (`size` sm/md/lg), stacked logo, `h1` in `page-title` (sign-in: the logo is the h1), one `Card`,
  optional footer links; first-run steps may show the `welcome` / `setup-done` illustrations (GitHub and Vercel sign-in work
  this way). Sign-in adopts it with the shell; the setup pages move with the core page group.

## 4. Tabs and link rows (`PageTabs` exists; **build** `components/common/UnderlineNav.tsx`)

Two components, one look, as Primer splits UnderlineNav and UnderlinePanels ([UnderlineNav](https://primer.style/product/components/underline-nav/)):
`PageTabs` for panels of one page (`role=tablist`, `?tab=`, replace history, arrows/Home/End: [APG tabs](https://www.w3.org/WAI/ARIA/apg/patterns/tabs/));
`UnderlineNav` for links between pages (`aria-current="page"`; Settings: a row below `lg`, the vertical menu from `lg`).
A page shown as a tab of another (the audit log under System log) is wrapped in `EmbeddedHeader`: its header keeps
the summary line, the ⓘ and its actions and drops the title, which is the outer page's.
`components/ui/tabs.tsx` stays private to `PageTabs` (guard in `PageFrame.test.tsx`). Underline 2 px `accent`
under the open item (the only mark of the open tab: a tab clicked with a pointer draws no focus ring, the keyboard still does), label `text-sm`, open item `font-medium ink`, counts as a `Counter`. Narrow screens: the row scrolls
sideways inside itself and the open item scrolls into view; it never wraps and never becomes a select (Material's scrollable
tabs: [tabs](https://m3.material.io/components/tabs/guidelines)). At most 6 tabs, one or two words each. `Segmented` (exists;
**fix**: selected = `accent-soft` + `accent` edge) is for filters, never for sections.

## 5. Card and table

- **Card** (**build** `components/common/Card.tsx`: `title`, `info`, `actions`, `flush`, `level`): `rule` border, `rounded-md`,
  `surface`, no shadow, `p-4` (`flush`: no padding, for a divided list of rows; its title row is `px-4 py-3` over a rule),
  title row `text-base` 600 with actions on the right; `level={3}` inside a `Section` (h2). **A DataTable is its own card:
  never inside a Card**; title it with a `Section` or its `caption`. `Panel` (exists, no padding) stays as is until its pages migrate, then goes. No card in a card. Lists of things are
  tables, not a grid of identical cards. `Section` (exists) is a titled block without a box.
- **Table** = `DataTable` (exists; **fix**): header 36 px, `text-caption` muted on `sunken`, not sticky (the scroll box of a
  wide table would make "sticky" a lie); rows 40 px, `rule` between, hover `sunken` only when the row opens something; the
  row's first cell holds a real link (keyboard), the row click is a pointer shortcut; risk bar 3 px inset left (danger, warn);
  numbers right-aligned; 50 rows a page with `Pager` (exists). Below `md` (768 px, as the code) a `mobileRow` list (required
  over 3 columns), and at any window where the table's own box is under 36rem (576 px); `listBelow` names more for a table of many or
  wordy columns. `empty` is "nothing yet"; when filters hide every row (its own text filter, or the page's: `filtered`) it shows
  `emptyFiltered`, by default "No rows match these filters." with "Clear filters" (`onClearFilters` clears the page's). Anatomy as
  [Primer DataTable](https://primer.style/product/components/data-table/).
- **List anatomy** (`components/common/ListParts.tsx`), the same on every page and tab, top to bottom:
  1. `ListToolbar` (DataTable draws it; a page that keeps the search above a server-paged list uses it directly): search
     first, then the filters (`Segmented`, an unlabelled `Select` whose first option names "every …", toggles), then the list's
     actions at the right end (Export, Add …; the primary one last). The add action of a list lives here, not in the page header.
  2. `ListSummary` (DataTable `summary`): one `text-meta` muted line, "<count> <rows>" with an optional qualifier after a comma
     ("7 devices, 16 open findings", "9 fixes, 16 open findings", "3 handled findings"); what the list is and how it is ordered
     goes behind its ⓘ; buttons that act on the whole list as shown (Add all, Export CSV) sit at its right end.
  3. The table, or a list of cards (DataTable `list`; `RowList` for a short list outside a table or the rows inside an opened
     row). Every card row is a `ListRow`, built from props, so no page styles its own row (as GitHub's issue list, Linear's
     and Tailscale's machine rows): `rank` when the list is ordered by priority (By device, By fix, Fix first) | `toggle`
     (`ExpandToggle`) | the title line: `title` (`to` or `href` makes it a link), a short muted `sub` (an address, a count),
     then its `badges` | at most two short muted `meta` lines | `actions` on the right, vertically centred; the opened part
     is indented under the title. One row padding: `px-4 py-3` in a list of its own, `py-3` inside an opened row.
  4. One title style (`RowTitle`): the name of a row's object, in a card row or a table's name cell, is the primary text
     colour, weight medium, and a link only by its underline on hover, never by another colour. A link inside text (a meta
     line, a sentence) is the accent link, without a weight of its own.
  A tab whose panel is one list has no heading repeating the tab's name. `ExpandToggle` is the one disclosure: a chevron
  pointing right when closed and down when open, as an icon before a row's title or as a small text button ("Settings").
  `src/test/layoutGuard.test.ts` fails on a tab row, list search, count line, disclosure chevron, card row (a `list` row that is not
  a `ListRow`, an `<li>` laid out title-left actions-right), row title link with a colour of its own, or "Back to …" link built by hand.

- **Lists that change by themselves** (Incidents, intrusion alerts) are read again every minute in a visible tab (`useLiveRead`), never while rows
  are selected, a menu or dialog is open, or the pointer or keyboard is on the rows. They, and the Logs tables, say how old they are with
  `Fresh` and offer a refresh. A failed background read keeps the rows.
- A table the server answers passes `settling={isPlaceholderData}`. A sortable column that is not sorted shows a faint double arrow. A value
  in a row that narrows the list is a button with a dotted underline.

## 6. Empty state (`EmptyState` exists; **fix**: `art` prop; **build** `components/common/Illustration.tsx`)

- Nothing exists yet (first run, no devices, no findings): centred, illustration 180×120 (120×80 on phones) in `text-accent`,
  title, one line, one action ([Primer empty states](https://primer.style/product/ui-patterns/empty-states/),
  [Blankslate](https://primer.style/product/components/blankslate/)). `art` is typed as the six names, not a node.
- A filter or search finds nothing: text only, inside the table (`filtered` + `onClearFilters`, or `emptyFiltered`: "No devices
  match. Clear filters"), never the "nothing yet" art.
- Illustrations (`web/src/assets/illustrations/`, #827): `no-devices` Devices, `no-findings` Findings and Plan (good news),
  `no-alerts` Incidents, `scanning` a running first scan, `welcome` and `setup-done` first-run setup. `Illustration` inlines the
  static build-time SVG (`?raw`); it is the only `dangerouslySetInnerHTML` in `src`, never fed with data; `aria-hidden`.

## 7. Chip, counter, badge; the status model

- `Chip` (`StatusChip.tsx`): 24 px, `rounded-sm`, `text-caption` 500, always words, soft in four tones for generic states
  (on/off, linked, sent). It never shows a finding's status, a severity, how a match is verified or how a finding was handled:
  those have one component each in `components/common/status`, and `web/src/test/statusGuard.test.ts` fails on any other chip
  of them (a named exception says why it stays).
- **Status** (`StatusBadge`): one badge per finding status and device badge, most urgent first: Active attack (the only
  filled one, `danger`), Exploited (`danger` soft), Public exploit (`warn` with a full border), Critical on edge (`warn`
  outline), No known exploit (`warn` soft), Patched (`ok` soft), Mitigated (`ok` outline), Risk accepted
  until a day, Not relevant, False positive (`off`), Needs your input (`accent`). Each has its own icon, so colour is never
  alone; its meaning is the hover text. With a count it is a device's badge ("2 exploited") and a link to that device's findings.
- **Reasons** (`ReasonsLine`): under the badge, every urgency layer that applies with its sources, date and link
  ("Exploited: Rapid7 (19 Nov); not yet in CISA KEV · Public exploit: GitHub, 244 stars (18 Nov)").
- **Verification** (`VerificationLine`): a second line, never a second chip: "Confirmed by a safe check", "Confirmed: the
  device reports this version", "Confirmed by <user>", "Not confirmed yet: based on a scan banner".
- **Handling** (`HandledLine`): who and how, from stored fields: "Patched by Vedette: version moved 6.24 → 7.23 (18 Nov)".
- **Severity** (`SeverityBadge`): the CVE's CVSS band and score, "Critical 9.8", soft in the four tones (Critical and High
  `danger`, Medium `warn`, Low, None and Info `off`) with a `SeverityMeter` of four bars (4 Critical … 0 None), as Tenable gives
  each severity its own icon ([Tenable severity indicators](https://docs.tenable.com/vulnerability-management/Content/getting-started/VulnerabilitySeverityIndicators.htm)).
  Separate from the status and never instead of it. No score: "Not scored yet", never 0. Version and vector on hover; on the
  finding page behind an ⓘ with FIRST's credit; bands from [FIRST CVSS](https://www.first.org/cvss/v3.1/specification-document)
  (NVD's three bands for CVSS 2.0).
- **CVE lists** (`CveList`): every list of CVEs, most severe first, each with its severity and a link, a count line
  ("2 Critical · 18 High · 5 Medium"), Critical and High shown and the rest behind one click ("+12 Medium/Low"). No joined
  string of CVE ids and no hand-built run of links elsewhere (the status guard counts them).
- `Counter` (**build** `components/common/Counter.tsx`, taken out of `PageTabs`): pill, `text-caption` 600, "99+" cap, `danger`
  solid when work waits for the user, `off` soft for a plain count, words for screen readers inside; used by tabs, nav, KPI
  ([Primer CounterLabel](https://primer.style/product/components/counter-label/)). `ScopeBadge` (exists): Preview / not in v1.
## 8. Notice, form, dialog

- `Notice` (exists): page or section state; tones danger, warn, accent, off; title + one line + ⓘ + actions.
- **Something the box learned that waits for a person** (how to read a device it has no reader for): one accent `Notice` with one
  button that opens the drawer where it is decided, the same words in the list in the accent color. The drawer shows one state at
  a time (what is already in use stays under it, with the way to stop), and shows the person their own data: a real line with the values read from it marked (`mark`, accent soft), those values
  named beneath, never how the box reads it (no "rule", "pattern", "parser" or "mapping").
- **CreatableSelect** (**build** `components/common/CreatableSelect.tsx`, §0): a `Select` whose last option is "+ New …";
  the caller supplies the small create dialog and its save call (`renderCreate`); on save the item is selected, focus is back on
  the select and a status line says "… added and selected". **DependencyLink** (**build** `components/common/DependencyLink.tsx`):
  one short reason + a link to the exact tab and `#field`; `useDeepLinkTarget` in Layout focuses that field on arrival.
- **Field** (`Field`, `Input`, `Select`, `Textarea`: exist; **fix**: `Field` gives the control whose `id` equals `htmlFor`
  `aria-describedby` (error, else hint) and `aria-invalid` when there is an error, through context, unless the call site sets
  them; edges use `control`; `Checkbox`, `RadioGroup` keep `muted` edges, `Switch` off-track `control`, thumb `surface`): label
  above (`text-sm` 500), control 40 px phone / 36 px desktop, hint one line `text-meta` muted, error under the control in
  `danger`. Explanations go behind the label's ⓘ (Material keeps helper text to one line: [text fields](https://m3.material.io/components/text-fields/guidelines)).
  One column, max 576 px; two short fields side by side from `md` only. Mark the fewer: "(optional)" when most fields are
  required. Primary action at the end of the form, left-aligned with the fields ([Primer forms](https://primer.style/product/ui-patterns/forms/)).
- **Button** (exists): one `primary` per region; `secondary` default; `ghost` in toolbars; `danger` for destructive verbs;
  icon-only buttons have `aria-label` and a `Tooltip`. Labels are verbs ("Remove device"), no trailing arrows.
- **Toolbar and header actions** (`components/common/ActionPopover.tsx`): a row of actions never grows or moves as its state
  changes. An action that cannot run now is an `InactiveButton`: it looks off but stays focusable, its reason is its description,
  and a press opens the reason with the fix (as Primer's inactive button); never a disabled button with the reason in a `title`
  nobody can hover, nor a line under the button. A long run started there shows in its `RunningButton` (spinner and "Scanning…" at
  the button's width), whose press opens the run's progress. Selection actions stay in place with nothing ticked (inactive).
- **Busy state** (2026-11-17: "Ask my AI" went grey for 20 s with no sign of work): a button whose action waits on the
  server takes `busy={x.isPending}` and `busyLabel` ("Saving…", "Asking…": `common:busy.*` or the feature's). The Button then
  disables itself, sets `aria-busy="true"`, keeps its full colour, and shows a spinner with the busy label in place of its icon
  and label; its width never changes (label, busy content and busy label share one grid cell). Only the button whose own action
  runs is busy; Cancel and its siblings are only disabled. A wait that is usually longer than about 3 s (AI calls, scans or checks
  started from a button, report generation, connection tests, test messages) also says what is happening next to or under the
  button with `BusyNote` ("Asking your AI… this can take up to a minute · 12 s"), a polite status line; jobs with progress use
  `JobProgress` (§10). As Atlassian's loading button and Polaris's `loading` keep the button's size and show a spinner
  ([Atlassian button](https://atlassian.design/components/button/examples#loading-button),
  [Polaris button](https://polaris-react.shopify.com/components/actions/button)). Guard: `web/src/test/busyGuard.test.ts`
  fails on a `<Button>` without `busy` whose `disabled` reads a pending state or whose `onClick`/`onSelect` calls a mutation or a
  download (itself or through a function of the file), a form's submit button whose `onSubmit` does, a label or spinner swapped
  by hand, `busy` without a `busyLabel` (only an icon-only button may rely on its `aria-label`), and a raw `<button>` or a menu
  item that waits; a named exception needs a `busy-guard:` comment and an `ALLOWED` entry. Downloads use `DownloadButton`
  ("Downloading…"). With an `aria-label`, the busy name starts with the busy label (WCAG 2.5.3). A wait the person did not start
  (a timer's poll, a background refetch) shows no busy state.
- **AI cost mark** (`components/common/AiCost.tsx`): every action that calls the customer's AI profile (Ask, Ask my AI, explain a
  finding, check not-decided CVEs, Look now and Check now on the logs, Test again of the logs test, the AI summary of a report, Test of an AI profile) is a
  `<Button ai>`: a sparkle before its label (the button's own colour), "Uses AI tokens from your AI profile" in its title, after
  the button's own title (why it is locked): on hover and as its accessible description; its name and text stay its label. A
  button with its own `aria-describedby` gets the same words from hidden elements beside it (so a `<Button ai>` is never the
  direct child of an `asChild` parent). Tokens, never money: the provider bills the customer. Guard: `web/src/test/aiCostGuard.test.ts`
  fails on a hook that posts to an AI endpoint and is not listed, on a `<Button>` that reads such a hook without `ai`, and on a
  `<Button ai>` with its own sparkle or directly inside an `asChild` parent. Its limits: it knows the AI endpoints by a list
  (a new one is added there), and it follows a hook's value only as `const x = useHook()` (not a destructured one) and one level
  of local names built from it.
- **Dialog** (`DialogContent`, `DialogFooter`: exist): 512 px, `wide` 768 px, full width minus 32 px on phones; title
  `text-base` 600, one-line description, ⓘ; footer right-aligned, primary last; Esc and the 40/32 px close; focus returns to
  the opener. A form of more than about 6 fields, or one the user may leave half done, is a page, not a dialog
  ([Primer Dialog](https://primer.style/product/components/dialog/)). Destructive confirms name object and verb, never "Are you sure?".
  When the dialog's action fails, the dialog stays open and says why above its buttons (`DialogFooter error={mutation}`,
  `role="alert"`; only a failure from this opening shows), not only in a toast that vanishes with the dialog. It shows the
  server's message, "The box did not answer…" when the request never reached the box, a sentence with the code for a status
  without a body, or a plain "Something went wrong" for a program error (all from `errorText`, `web/src/lib/errorText.ts`, the
  one way any failure becomes words). It closes on success, saying in a toast what the server answered; when the result needs
  reading where it was chosen (part of it done, nothing changed and why) the dialog stays open on it (`DialogFooter result=`)
  with Done. A one-click action on a field (no dialog) reports its result in a status line under that field: always mounted,
  `role="status"`, its text swapped, and focus moves to it when the button that ran the action is gone. Guard: `web/src/test/dialogErrorGuard.test.ts`.
- **Action result**: every action ends with what came of it, written from the server's answer: the result, "nothing changed,
  because …", or "Not saved: …". Never a sentence written before the answer that promises a later check ("Vedette checks it
  again", "updates in a moment"). A switch that saves at once announces the change (`saved`) only once a read shows the new state;
  when the reads that follow the save end without it, it says "Not saved"; when no read showed it in time, "Saved; the box has not
  shown it yet". It never goes back silently. A confirmation dialog that ends the action says it instead (`saved` returns null).
  An app-written failure is a `UserError`; any other Error's message never shows. Guard: `web/src/test/outcomeGuard.test.ts`.
  A write that changes what findings reads of a device (a version, the OS or type, software added or removed, a product confirmed
  or rejected, a question answered) answers `outcome` (`web/src/lib/outcome.ts`): the box matched the device in the request. The page
  says it through `useOutcomeWords` (`components/common/ActionResult.tsx`), after the write's own sentence: "2 findings closed
  (CVE-…)", the box's reason when nothing changed, "Vedette is still matching <device> with the change; the result will show on its
  page" while a match still runs, and plain words when it failed, findings are off or nobody can tell. A dialog stays open on it
  (`useDialogResult`, `DialogFooter result=`, Done; Undo beside Done where the answer can be taken back); a one-click action says it
  in a toast. An action whose point is not the findings (a source switched, a merge) passes `quiet`, so a match that changed nothing
  is not mentioned. Every such write passes its answer through `follow` (`web/src/lib/outcomeFollow.ts`): a result still coming is
  read on the device page as "Your last change (09:21): …" (`LastChange`, `GET /findings/outcome`) until it settled. That later read
  is one query per device and write (`useLaterOutcome`): any other line that says the same write's result (the status line under a
  device's OS or type) reads it too, so two lines never say two results. The guard also holds that every such write is typed with
  its outcome, passes through `follow`, and is said where it is sent.

- **Unsaved typing**: a form in a dialog or drawer never loses it. Pass `dirty` to `DialogContent` (`useChanged` compares with the values it
  opened with; a form deeper inside calls `useDialogDirty`; a `Drawer` takes `dirty` too). Left out, a field typed in and not put back counts by itself; `dirty={false}` when the text is kept. A choice from a list is nothing to lose, except in an editor built of choices (a response rule). Cancel is
  a `DialogClose`, or carries `cancelProps`. Back and links inside the form ask too; a save closes without asking. On a page, `SaveBar`
  (or `Unsaved` beside a small form's Save) does it: a link, Back, another tab or a reload asks first (`UnsavedGuard`).
- **A press is always answered in sight**: why a save did not happen goes into the `error` of the `SaveBar`, beside the button, never to the
  top or the end of the form. A message or a wrong field that a press brings out of view is scrolled to, and the field takes the focus
  (`lib/pressFeedback`, for every form). A greyed button says why in words on the page; a tooltip alone does not count. "Add" in a dialog adds: the
  box stores it at once.
- **No question that has one answer**: adding an internal network, or turning scanning on, is the administrator's word that it may be scanned. The box
  records who and when; it asks for no tick.
- **Secrets**: a key or token of another system, typed or generated, uses `SecretInput` (a person's own password stays masked). A saved secret is never fetched or shown.
- **Format errors** show when a filled field is left (`useBlurCheck`, with the check submit runs). Submit focuses the first wrong field.
- **Messages** (`toast`): top right over the top bar (under an open drawer's header), 82% surface with a blur, each with a ✕ ("Hide message"). One pressed over an open dialog does not close it.
- **Copy**: every copy goes through `copyText` (plain http has no `navigator.clipboard`) and says when it failed; addresses people copy get a `CopyButton`.
- **A warning about something that happened can be marked as seen** by the person who knows it ("Seen", with Undo): it leaves the counts,
  the dots and Home, stays in its list in grey with who and when, and a new occurrence warns again. Never for a security or data-loss warning.
- **Before turning off or removing something others depend on**, name what stops, with links; if that cannot be read, say so.

## 9. Guidance behind ⓘ (`InfoTip` exists, #824)

Every section, tab, dialog, form, field, empty state and first-run wizard step shows a title and at most one short line (about
12 words). How it works, why, examples, edge cases and legal detail go behind an ⓘ next to the title or label: click, Enter or
Space opens it, Esc or a click outside closes it, the text is the button's description. Always visible (one line, detail
behind ⓘ): warnings that prevent harm, errors, status, legal text the TERMS require on screen, the "AI-generated" label. Pass
it through `info` on `PageHeader`, `Section`, `Card`, `Notice`, `DialogContent`, `Field`, `EmptyState`; no page writes its
own help paragraph. `Tooltip` names an icon, `InfoTip` explains; never both on one control ([WCAG 1.4.13](https://www.w3.org/WAI/WCAG22/Understanding/content-on-hover-or-focus.html)).
`InfoLine` draws the short line with its ⓘ. `web/src/test/helpTextGuard.test.ts` fails on a muted paragraph, an `InfoLine` line,
a `description` or a `meta` whose English text is over 25 words, unless it is a named exception with its reason.

## 10. Long jobs (`JobProgress` exists, `components/progress/`, #834)

Any job the box reports progress for (scan, public-IP scan; later feed sync, backup, update) shows `JobProgress` inline where
it was started (the row or the card; from a toolbar or header button, in the popover of its `RunningButton`), never in a modal
or a toast: the step in words, a determinate bar with percent or a sliding one, "3 of 8 checks", elapsed, "about 4 min left in this step", the pass note, a neutral "Last report 45 s ago ⓘ"
when quiet. `Loading` (`States.tsx`) only for waits under about 5 s with nothing to report.

## 11. Breakpoints, phone, keyboard

Below 768 px (`md`): top bar + drawer, tables as `mobileRow`. 768–1023: top bar + drawer, tables scroll inside their card (one too wide
for its box is a list instead: `listBelow`, §5).
From 1024 (`lg`): sidebar 240 px or rail 56 px. Check at 360, 390, 768, 1024, 1280 and 1440 px, light and dark: no sideways
scroll of the page, ever ([Tailwind breakpoints](https://tailwindcss.com/docs/responsive-design)). Inputs 16 px text on
phones. Targets: 40 px for buttons and the ⓘ on phones, at least 36 px for small buttons, checkboxes and the table filter,
never under 24 px ([WCAG 2.5.8](https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum.html)). Keyboard: "Skip to
content" first (exists); every action reachable by Tab in visual order; focus ring 2 px `focus`, offset 2; groups are
disclosure buttons ([APG disclosure](https://www.w3.org/WAI/ARIA/apg/patterns/disclosure/)); dialogs and the drawer trap
focus. Status is never colour alone (words, shape). axe runs in the component tests (exists).

**Settings follows its own width, never the window's.** Beside the main menu and the settings menu its page area is 460 px wide in a
window of 1024 px and 716 px in one of 1280 px, narrower than on a tablet, so `sm:` and `md:` choose the wrong layout there. The page
area is a container named `page` (`features/core/SettingsLayout.tsx`): what stands in a section uses `@xl/page:`, and a shared part
that also stands elsewhere (`Notice`, `StatGroup`) corrects itself with `@max-2xl/page:`. A `SettingsGroup` sets its controls beside
its title only in a card of 50rem, where 480 px are left for them; in a narrower card they go under it. Its controls' column is a
container too (`@md:`), and so is a `ResourceList`. Measured on every settings page by `web/e2e/qa/settings-fit.spec.ts`.

## 12. Keeping it standard: codemod, then the style guard

1. **Codemod PR** (one, mechanical, after the Devices #849 and Scanning #850 pages merge, so their branches don't conflict):
   `text-[13px]` → `text-meta`, `text-[12px]` → `text-caption` (819 exact renames in `features/`, plus the ones in
   `components/` and `app/`); the 34 others (12.5, 11.5, 11, 15 px) and `text-2xl` ×4 by hand to the nearest name; the five
   other arbitrary values by hand; `--text-*: initial`; QR renderers (`core/QrCode.tsx`, `notify/ZaloPersonal.tsx`) merged into
   `components/common/QrCode.tsx` (black on white in both themes); the print CSS of `reports/PrintPage.tsx` into `index.css`
   `@media print`. The guard lands in the same PR and starts at zero: no baseline file.
2. **Guard** (**build** `web/src/test/styleGuard.test.ts`, vitest, like the `ui/tabs` guard in `PageFrame.test.tsx`): reads every
   non-test `.ts`/`.tsx` under `features/`, `components/` and `app/` and fails on: colour literals in value positions only
   (inside `-[…]`, JSX `fill|stroke|color|stopColor="#…"`, `color|background|border…: #…` in style objects or CSS strings), so
   `#824` in a comment and `#bad` anchors never match; Tailwind palette colours (`bg-red-500`, `text-white`, `border-black`;
   allowed keywords `transparent`, `current`, `inherit`); arbitrary values in colour, spacing, font size, radius or shadow
   utilities; sizes outside the six (`text-xs`, `text-2xl`…); `style={{…}}` setting colour, background, margin, padding or font
   size. Named exceptions, each with a `// ui-guard: <reason>` on the line: `components/common/QrCode.tsx`, `components/brand/Logo.tsx`
   (`SIGNAL`), hit areas `after:-inset-*`, `translate-x-[…]` of the switch thumb, the inset rule `shadow-[inset…]` of
   `PageTabs`/`UnderlineNav`/`DataTable`, `max-h-[min(…)]` of popovers, layout values (`grid-cols-[minmax(0,1fr)…]`,
   `grid-rows-[0fr|1fr]` and `transition-[grid-template-rows]` of the nav groups, `max-w-[…]`). The current-entry bar is the
   `nav-current` utility, not an arbitrary shadow. Not oxlint: it has no Tailwind class rule, and an ESLint Tailwind plugin is a second linter; the guard needs
   no dependency and runs in PR CI with the web tests. Review-only (not guarded): opacity-modified tokens such as
   `border-danger/40` and hand-drawn `rounded-md border border-rule bg-surface` boxes, which move to `Notice` and `Card` as
   pages migrate. (Wiz and Falcon docs are behind sign-in, so no choice here cites them.)

## 13. Review

**Checklist for every page and dialog**: (1) list every dependency the page needs (credential, scope,
channel, token, key, user, module on…); (2) each is created inline (`CreatableSelect` with its small dialog, new item selected)
or deep-linked to the exact tab and field (`DependencyLink`); (3) no text says "go to Settings" without that link; (4) the same
item is still editable on its own page. A dependency that fails (2) is a defect, not a follow-up.

Spacing: the doc states the code's values. Targets follow the code (§11). Checkboxes keep `muted`. The guard names its
keywords; opacity-modified tokens and hand-drawn boxes are review-only, as said in §12. The shell keeps the `<ol>` (note in
§3).

## 14. Decisions

1. **Incidents always visible** in the pinned block (§2).
2. **Settings is one entry at the foot** of the sidebar; its sections keep their own menu.
3. **Severity: a level meter inside the existing four tones** (§7); only "Active attack" is filled.

No open questions remain for this standard; new ones go to the issue of the page that raises them.
