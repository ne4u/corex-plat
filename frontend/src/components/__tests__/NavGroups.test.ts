/// <reference types="vitest/globals" />
import { readdirSync, readFileSync } from 'fs'
import { join } from 'path'

const dir = join(process.cwd(), 'public', 'locales')
const layout = readFileSync(join(process.cwd(), 'src', 'components', 'Layout.tsx'), 'utf-8')
const groupKeys = Array.from(layout.matchAll(/labelKey: 'nav:groups\.(\w+)'/g), (m) => m[1])

describe('nav groups', () => {
  it('Layout declares the expected groups in order', () => {
    expect(groupKeys).toEqual(['traffic', 'protection', 'aiGateway', 'observability', 'administration'])
  })

  it.each(readdirSync(dir))('%s translates every nav group', (lng) => {
    const nav = JSON.parse(readFileSync(join(dir, lng, 'nav.json'), 'utf-8'))
    expect(groupKeys.filter((k) => !nav.groups?.[k])).toEqual([])
  })
})
