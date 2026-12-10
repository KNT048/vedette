import { beforeEach } from 'vitest'
import { toast } from 'sonner'

// Toasts live in one store for the whole file, outside React: a toast left by one test was shown again by the next test's Toaster and
// held that test's own toasts back until it timed out (about 4 s). Every test starts with none (before it renders: no Toaster listens).
beforeEach(() => { toast.dismiss() })
