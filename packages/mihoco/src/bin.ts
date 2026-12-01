#!/usr/bin/env node
import { writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { tsImport } from 'tsx/esm/api'
import { stringify } from 'yaml'

const usage = 'Usage: mihoco <profile.ts> [-o, --output <profile.yaml>]'

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { output: { type: 'string', short: 'o' }, help: { type: 'boolean', short: 'h' } },
  })
  if (values.help) {
    console.log(usage)
    return
  }
  if (positionals.length !== 1) throw new Error(usage)
  const input = pathToFileURL(resolve(positionals[0])).href
  const loaded = await tsImport(input, import.meta.url)
  // TSX may expose a transpiled CommonJS module as the namespace's default.
  const profile = loaded.default?.__esModule === true ? loaded.default.default : loaded.default
  if (
    !profile ||
    (Object.getPrototypeOf(profile) !== Object.prototype && Object.getPrototypeOf(profile) !== null)
  ) {
    throw new Error(`${positionals[0]} must default-export a configuration object`)
  }
  const yaml = stringify(profile, { aliasDuplicateObjects: false })
  if (values.output !== undefined) await writeFile(values.output, yaml, 'utf8')
  else process.stdout.write(yaml)
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error))
  process.exitCode = 1
})
