import type { Feature } from '@/app/feature'

// The scan module: safe confirmation scans (S-SCAN-1..4). #850: no menu entry of its own; its settings, history and request log are
// parts of Scans (features/scanning, which also takes the old `/scans?…` links), and Scan now sits where the person is
// (features/scanning/ScanNow.tsx).
export const feature: Feature = {
  id: 'scan',
  routes: [],
}
