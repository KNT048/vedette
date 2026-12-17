// The project page: plays each animation while it is on screen (none at all when the visitor asks for reduced motion, then each gets
// its controls), and copies the install commands.
(() => {
  const still = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  const videos = document.querySelectorAll('video')
  if (still) {
    videos.forEach((v) => { v.removeAttribute('autoplay'); v.pause(); v.controls = true })
  } else if ('IntersectionObserver' in window) {
    const seen = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        const v = e.target
        if (e.isIntersecting) v.play().catch(() => { v.controls = true })
        else v.pause()
      })
    }, { threshold: 0.35 })
    videos.forEach((v) => seen.observe(v))
  }

  document.querySelectorAll('[data-copy]').forEach((b) => {
    b.addEventListener('click', async () => {
      const text = document.getElementById(b.dataset.copy).textContent
      try {
        await navigator.clipboard.writeText(text)
        b.textContent = 'Copied'
      } catch {
        b.textContent = 'Select and copy'
      }
      setTimeout(() => { b.textContent = 'Copy' }, 1800)
    })
  })
})()
