// Fails when the site's theme drifts from the dashboard's, so the homepage and the console stay one product.
import { readFileSync } from 'node:fs'

const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8')

function themeBlock(css, from) {
  const start = css.indexOf('@custom-variant dark')
  const theme = css.indexOf('@theme inline {', start)
  const end = css.indexOf('\n}\n', theme)
  if (start < 0 || theme < 0 || end < 0) throw new Error(`no theme block in ${from}`)
  return css.slice(start, end + 2)
}

const site = themeBlock(read('../src/styles/theme.css'), 'site/src/styles/theme.css')
const dashboard = themeBlock(read('../../dashboard/src/styles.css'), 'dashboard/src/styles.css')
if (site !== dashboard) {
  console.error('site/src/styles/theme.css differs from the theme in dashboard/src/styles.css; copy it over again.')
  process.exit(1)
}
console.log('theme matches the dashboard')
