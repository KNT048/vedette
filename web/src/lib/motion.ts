/** A browser driven by a program (`navigator.webdriver`: the end-to-end tests, the guide's screenshots) gets the pages in place at once,
 *  so nothing is read or pressed halfway through a move. index.css reads data-still. Everyone else gets the motion. */
export function initMotion() {
  if (navigator.webdriver) document.documentElement.dataset.still = ''
}

export const isStill = () => document.documentElement.dataset.still !== undefined
