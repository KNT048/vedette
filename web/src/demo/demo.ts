// The public demo (`make demo-build`): the interface on its built-in sample data, served as static files (GitHub Pages) with no
// backend. The sample API runs in the visitor's browser (MSW), the visitor is signed in as the sample administrator, and nothing
// can be changed (src/demo/mocks.ts). This file holds only what the interface reads, so a release build carries no mock code.

/** True in the demo build only (VITE_DEMO=on). */
export const DEMO = import.meta.env.VITE_DEMO === 'on'

/** Where a demo visitor goes to install Vedette for real. */
export const INSTALL_URL = 'https://github.com/KNT048/vedette#quick-start'
export const SOURCE_URL = 'https://github.com/KNT048/vedette'

/** The code of the answer the demo gives to every request that would change something (src/demo/mocks.ts). */
export const DEMO_READ_ONLY = 'demo_read_only'
