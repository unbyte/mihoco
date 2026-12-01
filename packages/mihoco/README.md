# mihoco

Write a Mihomo profile in TypeScript and export it as YAML. Declare a proxy or group once and reference it from routing rules, DNS settings, and other groups. `mihoco` is an unofficial CLI and library for Node.js.

## Installation

Install `mihoco` in the project that contains your profiles. This gives you both the CLI and the helpers you import in TypeScript.

```sh
npm install --save-dev mihoco
```

With pnpm, use `pnpm add -D mihoco`. If pnpm flags the `esbuild` install script, run `pnpm approve-builds` to review it. Run the project-local CLI with `npx mihoco` or `pnpm exec mihoco`.

To put the `mihoco` command on your shell's PATH, install it globally.

```sh
npm install --global mihoco
```

## Usage

```text
mihoco <profile.ts> [options]
```

`<profile.ts>` is the path to a TypeScript file whose default export is a configuration object. The file can import other TypeScript modules. Its package imports resolve from the profile's project, including when you run the global CLI.

| Option | Description |
| --- | --- |
| `-o, --output <file>` | Write YAML to this file. By default, YAML goes to stdout. |
| `-h, --help` | Print the command syntax and exit. |

```sh
mihoco ./profile.ts
mihoco ./profile.ts --output profile.yaml
```

For a one-off export of a self-contained profile, run `npx mihoco ./profile.ts`.

## Example

Save this as `profile.ts` in the project where you installed `mihoco`.

```ts
import { defineProfile, DIRECT, group, proxy, route, routes, rule } from 'mihoco'

const office = proxy.socks5('Office', { server: '192.0.2.8', port: 1080 })
const work = group.select('Work', [office, DIRECT], { 'default-selected': office })

export default defineProfile({
  mode: 'rule',
  'mixed-port': 7890,
  rules: routes([
    route(rule.domain.suffix('example.org'), work),
    route(rule.match(), DIRECT),
  ]),
})
```

Generate `profile.yaml` with the local CLI.

```sh
npx mihoco ./profile.ts -o profile.yaml
```

The file includes the `Office` proxy, the `Work` selector, and these routing rules.

```yaml
rules:
  - DOMAIN-SUFFIX,example.org,Work
  - MATCH,DIRECT
```

## Using the library

`mihoco` re-exports the authoring API from `mihoco-core`. The result of `defineProfile` is a plain JavaScript object, so another script can import the same default export and pass it to a YAML serializer.
