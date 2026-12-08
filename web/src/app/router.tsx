import { lazy, Suspense } from 'react'
import type { RouteObject } from 'react-router'
import { features } from './feature'
import { Layout } from './Layout'
import { RequireSession } from './RequireSession'
import LoginPage from './LoginPage'
import { NotFound, RouteError } from './NotFound'
import { Loading } from '@/components/common/States'

// the component gallery is a development page: outside dev the import is never written, so the release build has no chunk of it
const GalleryPage = import.meta.env.DEV ? lazy(() => import('@/gallery/GalleryPage')) : null

const PageLoading = () => <div className="mx-auto max-w-5xl px-4 py-8 sm:px-8"><Loading /></div>

export function buildRoutes(): RouteObject[] {
  return [
    { path: '/login', Component: LoginPage, errorElement: <RouteError /> },
    // The design-system gallery: every token and shared component in each state, full-page, behind the session.
    // Development builds only: a release build drops the route and the gallery code.
    ...(import.meta.env.DEV && GalleryPage
      ? [{ path: '/ui', element: <RequireSession><Suspense fallback={<PageLoading />}><GalleryPage /></Suspense></RequireSession>, errorElement: <RouteError /> }]
      : []),
    ...features.flatMap((f) => f.publicRoutes ?? []).map((r) => ({ ...r, errorElement: <RouteError />, hydrateFallbackElement: <PageLoading /> })),
    {
      element: <RequireSession><Layout /></RequireSession>,
      errorElement: <RouteError />,
      // A `lazy` page opened straight from a URL: the shell at once with a loading state in the page's place (never a full-page
      // skeleton), and no React Router HydrateFallback warning.
      hydrateFallbackElement: <RequireSession><Layout loading /></RequireSession>,
      children: [...features.flatMap((f) => f.routes), { path: '*', Component: NotFound }],
    },
  ]
}
