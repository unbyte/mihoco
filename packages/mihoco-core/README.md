# mihoco-core

TypeScript helpers and configuration types for composing Mihomo profiles. Use `mihoco-core` when your application consumes the configuration object or handles serialization itself. The `mihoco` package re-exports the same API and includes a YAML CLI.

## Installation

```sh
npm install mihoco-core
```

With pnpm, use `pnpm add mihoco-core`.

## Usage

```ts
import { defineProfile, DIRECT, nameserver, proxy, route, routes, rule, rules } from 'mihoco-core'

const entry = proxy.socks5('Entry', { server: '192.0.2.8', port: 1080 })
const exit = proxy.http('Exit', { server: '198.51.100.7', port: 8080 })
const office = proxy.chain('Office', [entry, exit])

const workSites = rules([
  rule.domain('git.example.org'),
  rule.domain.suffix('internal.example.org'),
])

export default defineProfile({
  dns: {
    enable: true,
    nameserver: [nameserver('https://1.1.1.1/dns-query', { via: office })],
  },
  rules: routes([route(workSites, office), route(rule.match(), DIRECT)]),
})
```

## Connecting outbounds

`proxy.chain('Office', [entry, exit])` lists hops in connection order. The profile contains the original `Entry` and a copy of the HTTP proxy named `Office` with `dialer-proxy: Entry`. The DNS resolver uses that same chain and becomes `https://1.1.1.1/dns-query#Office`.

To let the user choose an outbound, pass the choices to `group.select(name, members, options?)`. All group constructors accept nested member lists and preserve their order. For example, `group.select('Google', [pool, pool.proxies])` offers the `pool` group itself, followed by each of its explicitly listed members. To expose an additional choice in the profile, include it in `defineProfile({ outbounds: [...] })` even if no rule refers to it.

`proxy.copy('Backup', office)` gives a proxy or chain a new name and keeps its options and references. Likewise, `group.copy('YouTube', google)` creates a separate selector with the same members and settings as `google`. Each selector has its own selection in Mihomo.

## Composing rules

`rule.domain('git.example.org')` matches an exact name. `rules([...])` collects matches that can be reused across profiles. `route(workSites, office)` binds every match to the same egress. `routes([...])` flattens nested route collections in order, so the catch-all stays last. The example produces these routing rules.

```yaml
rules:
  - DOMAIN,git.example.org,Office
  - DOMAIN-SUFFIX,internal.example.org,Office
  - MATCH,DIRECT
```

Use the exported `ProfileInput` type for shared authoring settings and `MihomoConfig` for the plain object returned by `defineProfile`. Native settings such as DNS options keep their Mihomo spelling and nesting.
