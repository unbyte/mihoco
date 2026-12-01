import { spawnSync } from 'node:child_process'
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, beforeEach, expect, it } from 'vitest'
import { parse } from 'yaml'

const entry = fileURLToPath(new URL('../src/bin.ts', import.meta.url))
const wrapper = fileURLToPath(new URL('..', import.meta.url))
let cwd: string
function cli(...args: string[]) {
  return spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), entry, ...args], {
    cwd,
    encoding: 'utf8',
  })
}

beforeEach(async () => {
  cwd = await mkdtemp(join(tmpdir(), 'mihoco-cli-'))
  await mkdir(join(cwd, 'node_modules'))
  await symlink(wrapper, join(cwd, 'node_modules', 'mihoco'), 'dir')
})
afterEach(() => rm(cwd, { recursive: true, force: true }))

it('loads a multi-file ESM profile with top-level await and writes identical YAML to stdout or a file', async () => {
  await writeFile(join(cwd, 'package.json'), '{"type":"module"}')
  await writeFile(
    join(cwd, 'policy.ts'),
    "import { DIRECT, route, rule } from 'mihoco'\nexport const policy = route(rule.match(), DIRECT)",
  )
  await writeFile(
    join(cwd, 'profile #1.ts'),
    "import { defineProfile, routes } from 'mihoco'\nimport { policy } from './policy'\nexport default defineProfile({rules:routes([await Promise.resolve(policy)])})",
  )
  const stdout = cli('profile #1.ts')
  expect(stdout.stderr).toBe('')
  expect(stdout.status).toBe(0)
  expect(parse(stdout.stdout)).toEqual({ rules: ['MATCH,DIRECT'] })
  const file = cli('-o', 'result.yaml', 'profile #1.ts')
  expect(file.status).toBe(0)
  expect(file.stdout).toBe('')
  expect(await readFile(join(cwd, 'result.yaml'), 'utf8')).toBe(stdout.stdout)
})

it('loads the default export of a TS profile outside an ESM package', async () => {
  await writeFile(join(cwd, 'policy.ts'), 'export const mode = "rule"')
  await writeFile(join(cwd, 'profile.ts'), "import {mode} from './policy'\nexport default {mode}")
  const result = cli('profile.ts')
  expect(result.status).toBe(0)
  expect(parse(result.stdout)).toEqual({ mode: 'rule' })
})

it('reports a missing default export without replacing the existing output', async () => {
  await writeFile(join(cwd, 'profile.ts'), 'export const profile = {}')
  await writeFile(join(cwd, 'result.yaml'), 'old contents')
  const result = cli('profile.ts', '--output', 'result.yaml')
  expect(result.status).not.toBe(0)
  expect(result.stderr).toContain('default-export')
  expect(result.stdout).toBe('')
  expect(await readFile(join(cwd, 'result.yaml'), 'utf8')).toBe('old contents')
})
