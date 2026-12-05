// Renders public/og.png, public/apple-touch-icon.png, and public/favicon.ico from SVG with the Geist font.
// Run with `pnpm og` after changing the artwork; the outputs are committed.
import { writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { join } from 'node:path'
import { Resvg } from '@resvg/resvg-js'

const fonts = fileURLToPath(new URL('../node_modules/geist/dist/fonts/geist-sans', import.meta.url))
const font = { fontFiles: ['Geist-Regular.ttf', 'Geist-Medium.ttf', 'Geist-SemiBold.ttf'].map((f) => join(fonts, f)), loadSystemFonts: false, defaultFontFamily: 'Geist' }
const out = (name) => new URL(`../public/${name}`, import.meta.url)
const render = (svg, width) => new Resvg(svg, { font, fitTo: { mode: 'width', value: width } }).render().asPng()

const mark = (x, y, size, bg, fg) => `
  <g transform="translate(${x} ${y}) scale(${size / 24})">
    <rect width="24" height="24" rx="6" fill="${bg}"/>
    <path d="M6 18V8.5L12 5l6 3.5V18M9 18v-6h6v6" fill="none" stroke="${fg}" stroke-width="1.8" stroke-linejoin="round"/>
  </g>`

// The dashboard's dark theme: background oklch(0.17 0.006 260), foreground oklch(0.95 0.004 260), primary oklch(0.62 0.15 258).
const bg = '#121317'
const fg = '#eef0f3'
const muted = '#a2a6ad'
const line = '#23252b'
const chip = (x, label) => `
  <rect x="${x}" y="470" width="${label.length * 12 + 40}" height="44" rx="10" fill="#1a1c21" stroke="#2c2f36"/>
  <text x="${x + 18}" y="499" font-size="22" font-weight="500" fill="${fg}" font-family="Geist">${label}</text>`

const grid = Array.from({ length: 26 }, (_, i) => `<line x1="${i * 48}" y1="0" x2="${i * 48}" y2="630" stroke="${line}"/>`).join('') +
  Array.from({ length: 14 }, (_, i) => `<line x1="0" y1="${i * 48}" x2="1200" y2="${i * 48}" stroke="${line}"/>`).join('')

const og = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630">
  <defs>
    <radialGradient id="fade" cx="0.3" cy="0" r="1">
      <stop offset="0" stop-color="${bg}" stop-opacity="0"/>
      <stop offset="0.75" stop-color="${bg}" stop-opacity="1"/>
    </radialGradient>
    <radialGradient id="glow" cx="0.15" cy="0.1" r="0.6">
      <stop offset="0" stop-color="#3f73d9" stop-opacity="0.22"/>
      <stop offset="1" stop-color="#3f73d9" stop-opacity="0"/>
    </radialGradient>
  </defs>
  <rect width="1200" height="630" fill="${bg}"/>
  ${grid}
  <rect width="1200" height="630" fill="url(#fade)"/>
  <rect width="1200" height="630" fill="url(#glow)"/>
  ${mark(80, 80, 56, fg, bg)}
  <text x="156" y="119" font-size="34" font-weight="600" fill="${fg}" font-family="Geist" letter-spacing="-0.5">Gantry</text>
  <text x="80" y="268" font-size="68" font-weight="600" fill="${fg}" font-family="Geist" letter-spacing="-2.4">One private registry for</text>
  <text x="80" y="348" font-size="68" font-weight="600" fill="${fg}" font-family="Geist" letter-spacing="-2.4">containers, npm, and cargo</text>
  <text x="80" y="412" font-size="26" fill="${muted}" font-family="Geist">A single container on your object storage. Hosted or self-hosted.</text>
  ${chip(80, 'OCI')}${chip(168, 'npm')}${chip(256, 'cargo')}
  <text x="1120" y="499" text-anchor="end" font-size="24" fill="${muted}" font-family="Geist">gantry.willothy.dev</text>
</svg>`

writeFileSync(out('og.png'), render(og, 1200))

const icon = (pad) => `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">
  <rect width="24" height="24" rx="${pad ? 0 : 6}" fill="#1f2330"/>
  <path d="M6 18V8.5L12 5l6 3.5V18M9 18v-6h6v6" fill="none" stroke="#fff" stroke-width="1.8" stroke-linejoin="round"/>
</svg>`
writeFileSync(out('apple-touch-icon.png'), render(icon(true), 180))

// An ICO holding one 32x32 PNG, which every browser accepts.
const png = render(icon(false), 32)
const header = Buffer.alloc(22)
header.writeUInt16LE(0, 0)
header.writeUInt16LE(1, 2)
header.writeUInt16LE(1, 4)
header.writeUInt8(32, 6)
header.writeUInt8(32, 7)
header.writeUInt16LE(1, 10)
header.writeUInt16LE(32, 12)
header.writeUInt32LE(png.length, 14)
header.writeUInt32LE(22, 18)
writeFileSync(out('favicon.ico'), Buffer.concat([header, png]))
console.log('wrote og.png, apple-touch-icon.png, favicon.ico')
