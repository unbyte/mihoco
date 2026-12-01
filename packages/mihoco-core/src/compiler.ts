import type { MihomoConfig, NativeGroup, ProfileInput } from './config'
import {
  builtins,
  type Chain,
  type Egress,
  type Group,
  isChainHop,
  kind,
  type ProxyNode,
  type Resolver,
} from './egress'
import type { NativeProxy, NativeValue } from './protocols'
import { operand, type Routes, type RuleTable } from './rules'

type Definition = Exclude<Egress, { [kind]: 'builtin' }>
type Slot = 'egress' | 'table' | 'resolver' | { readonly [field: string]: Slot }
const proxySlots: Slot = { dns: 'resolver', 'target-sub-rule': 'table', 'dialer-proxy': 'egress' }
const profileSlots: Slot = {
  listeners: { proxy: 'egress', rule: 'table' },
  tunnels: { proxy: 'egress' },
  ntp: { 'dialer-proxy': 'egress' },
  dns: {
    nameserver: 'resolver',
    fallback: 'resolver',
    'default-nameserver': 'resolver',
    'proxy-server-nameserver': 'resolver',
    'direct-nameserver': 'resolver',
    'nameserver-policy': { '*': 'resolver' },
    'proxy-server-nameserver-policy': { '*': 'resolver' },
  },
  'proxy-providers': {
    '*': {
      proxy: 'egress',
      'dialer-proxy': 'egress',
      override: { 'dialer-proxy': 'egress' },
      payload: proxySlots,
    },
  },
  'rule-providers': { '*': { proxy: 'egress' } },
}

function nameAt(name: string, path: string) {
  if (typeof name !== 'string' || !name.trim()) throw new Error(`${path}: expected a nonempty name`)
}

function targetName(name: string, path: string) {
  if (name.includes(',') || name.trim() !== name)
    throw new Error(`${path}: cannot encode target "${name}" in a routing rule`)
  return name
}

function resolverAddress({ address, via }: Resolver, path: string) {
  const hash = address.indexOf('#')
  const base = hash < 0 ? address : address.slice(0, hash)
  const fragment = hash < 0 ? '' : address.slice(hash + 1)
  if (
    fragment &&
    decodeURIComponent(fragment)
      .split('&')
      .some((part) => !part.includes('='))
  ) {
    throw new Error(`${path}: resolver already has a proxy or interface selector`)
  }
  if (/[&=]/.test(via.name) || via.name === 'RULES')
    throw new Error(`${path}: ambiguous DNS selector "${via.name}"`)
  return `${base}#${encodeURIComponent(via.name)}${fragment ? `&${fragment}` : ''}`
}

function checkCycles(
  edges: Map<string, readonly string[]>,
  label: string,
  origins?: Map<string, string>,
) {
  const active = new Set<string>()
  const done = new Set<string>()
  function visit(name: string) {
    if (done.has(name)) return
    if (active.has(name)) {
      const path = Array.from(active)
      const cycle = [...path.slice(path.indexOf(name)), name]
      const locations = origins
        ? cycle
            .slice(0, -1)
            .map((node) => origins.get(node))
            .join(', ')
        : ''
      throw new Error(`${label} cycle: ${cycle.join(' → ')}${locations ? ` (${locations})` : ''}`)
    }
    active.add(name)
    for (const next of edges.get(name) ?? []) visit(next)
    active.delete(name)
    done.add(name)
  }
  for (const name of edges.keys()) visit(name)
}

function discoversMembers(group: Group) {
  const options = group.options
  return !!(
    options.use?.length ||
    options['include-all'] ||
    options['include-all-proxies'] ||
    options['include-all-providers']
  )
}

class Compiler {
  private definitions = new Map<Definition, string>()
  private origins = new Map<string, string>(builtins.map((node) => [node.name, 'built-in policy']))
  private visited = new Set<Definition>()
  private templates = new Set<Definition>()
  private proxyFields = new Map<ProxyNode, Record<string, NativeValue>>()
  private groupFields = new Map<Group, Record<string, NativeValue>>()
  private tables = new Map<string, RuleTable>()
  private tableRules = new Map<string, string[]>()
  private tableEdges = new Map<string, string[]>()
  private proxies: NativeProxy[] = []
  private groups: NativeGroup[] = []
  private providerNames: Set<string>

  constructor(private input: ProfileInput) {
    this.providerNames = new Set(Object.keys(input['proxy-providers'] ?? {}))
    if (this.providerNames.has('default'))
      throw new Error('proxy-providers.default: reserved provider name')
  }

  compile(): MihomoConfig {
    const { outbounds = [], rules, ...settings } = this.input
    for (const field of ['proxies', 'proxy-groups', 'sub-rules']) {
      if (Object.hasOwn(settings, field)) throw new Error(`${field} is emitted by defineProfile`)
    }
    for (const [i, node] of outbounds.entries()) this.reserve(node, `outbounds[${i}]`)
    for (const [i, node] of outbounds.entries()) this.discover(node, `outbounds[${i}]`)
    const bound = rules === undefined ? undefined : this.encodeRoutes(rules, 'rules')
    const native = this.fields(settings, '', profileSlots)
    checkCycles(this.tableEdges, 'Rule table')
    // Every public name is reserved before assigning private names to chain copies.
    for (const [node, path] of this.definitions)
      this.emit(node, node.name, undefined, path, new Set())
    this.checkForwarding()
    const config: MihomoConfig = { ...native }
    if (this.proxies.length) config.proxies = this.proxies
    if (this.groups.length) config['proxy-groups'] = this.groups
    if (this.tableRules.size) config['sub-rules'] = Object.fromEntries(this.tableRules)
    if (bound) config.rules = bound
    return config
  }

  private reserve(node: Egress, path: string) {
    if (node[kind] === 'builtin' || this.definitions.has(node)) return
    nameAt(node.name, path)
    const other = this.origins.get(node.name)
    if (other) throw new Error(`${path}: duplicate outbound "${node.name}" (already at ${other})`)
    this.origins.set(node.name, path)
    this.definitions.set(node, path)
  }

  private discover(node: Egress, path: string, template = false) {
    if (node?.[kind] === 'builtin') return
    if (!node || !['proxy', 'group', 'chain'].includes(node[kind]))
      throw new TypeError(`${path}: expected an egress`)
    if (!template) this.reserve(node, path)
    const seen = template ? this.templates : this.visited
    if (seen.has(node)) return
    seen.add(node)
    switch (node[kind]) {
      case 'proxy': {
        if (Object.hasOwn(node, 'dialer-proxy'))
          throw new Error(`${path}: use proxy.chain to assign a dialer`)
        const { name: _name, type: _type, ...options } = node
        this.proxyFields.set(node, this.fields(options, path, proxySlots))
        break
      }
      case 'chain':
        for (const [i, hop] of node.hops.entries())
          this.discover(hop, `${path}.hops[${i}]`, template || i > 0)
        break
      case 'group': {
        const {
          'default-selected': selected,
          'empty-fallback': fallback,
          ...options
        } = node.options
        this.groupFields.set(node, this.fields(options, path))
        for (const [i, member] of node.proxies.entries())
          this.discover(member, `${path}.proxies[${i}]`, template)
        if (selected) this.discover(selected, `${path}.default-selected`, template)
        if (fallback) this.discover(fallback, `${path}.empty-fallback`, template)
        break
      }
    }
  }

  private table(table: RuleTable, path: string) {
    if (table?.[kind] !== 'table') throw new TypeError(`${path}: expected a rule table`)
    nameAt(table.name, path)
    const other = this.tables.get(table.name)
    if (other === table) return table.name
    if (other) throw new Error(`${path}: duplicate rule table "${table.name}"`)
    this.tables.set(table.name, table)
    const edges: string[] = []
    this.tableEdges.set(table.name, edges)
    this.tableRules.set(table.name, [])
    this.tableRules.set(
      table.name,
      this.encodeRoutes(table.entries, `sub-rules.${table.name}`, edges),
    )
    return table.name
  }

  private encodeRoutes(routes: Routes, path: string, edges?: string[]) {
    return Array.from(routes, (entry, i) => {
      const at = `${path}[${i}]`
      if (entry?.[kind] === 'branch') {
        const name = targetName(this.table(entry.table, at), at)
        edges?.push(name)
        return `SUB-RULE,(${operand(entry.guard)}),${name}`
      }
      if (entry?.[kind] !== 'route') throw new TypeError(`${at}: expected a bound route or branch`)
      this.discover(entry.egress, at)
      const match = entry.match
      if (match[kind] !== 'match' && match[kind] !== 'predicate')
        throw new TypeError(`${at}: expected a rule`)
      const flag = match[kind] === 'predicate' && match.noResolve ? ',no-resolve' : ''
      return `${match.expression},${targetName(entry.egress.name, at)}${flag}`
    })
  }

  private fields(
    value: object,
    path: string,
    slots?: Slot,
    active = new Set<object>(),
  ): Record<string, NativeValue> {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([, item]) => item !== undefined)
        .map(([key, item]) => {
          const slot =
            typeof slots === 'object' ? slots[Object.hasOwn(slots, key) ? key : '*'] : undefined
          return [key, this.value(item, path ? `${path}.${key}` : key, slot, active)]
        }),
    )
  }

  private value(
    value: unknown,
    path: string,
    slot: Slot | undefined,
    active: Set<object>,
  ): NativeValue {
    if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
    if (typeof value === 'number' && Number.isFinite(value)) return value
    if (!value || typeof value !== 'object')
      throw new TypeError(`${path}: expected a native configuration value`)
    if (kind in value) {
      const node = value as Egress | Resolver | RuleTable
      if (slot === 'table' && node[kind] === 'table') return this.table(node, path)
      if (slot === 'resolver' && node[kind] === 'resolver') {
        this.discover(node.via, path)
        return resolverAddress(node, path)
      }
      if (slot === 'egress' && node[kind] !== 'resolver' && node[kind] !== 'table') {
        this.discover(node, path)
        return node.name
      }
      throw new TypeError(`${path}: unexpected DSL value`)
    }
    if (active.has(value)) throw new Error(`${path}: circular configuration value`)
    active.add(value)
    let result: NativeValue
    if (Array.isArray(value)) {
      result = Array.from(value, (item, i) => this.value(item, `${path}[${i}]`, slot, active))
    } else {
      const prototype = Object.getPrototypeOf(value)
      if (prototype !== Object.prototype && prototype !== null)
        throw new TypeError(`${path}: expected a plain configuration object`)
      result = this.fields(value, path, slot, active)
    }
    active.delete(value)
    return result
  }

  private privateName(base: string, path: string) {
    let name = base
    for (let n = 2; this.origins.has(name) || this.providerNames.has(name); n++)
      name = `${base} (${n})`
    this.origins.set(name, path)
    return name
  }

  private emit(
    node: Egress,
    name: string,
    via: string | undefined,
    path: string,
    active: Set<Egress>,
  ) {
    if (active.has(node)) throw new Error(`${path}: recursive chain through "${node.name}"`)
    active.add(node)
    switch (node[kind]) {
      case 'builtin':
        throw new Error(`${path}: ${node.name} cannot be chained through another outbound`)
      case 'proxy':
        if (name === 'GLOBAL') throw new Error(`${path}: GLOBAL is reserved for a group`)
        if (via && !isChainHop(node)) throw new Error(`${path}: ${node.type} cannot use a dialer`)
        this.proxies.push({
          ...this.proxyFields.get(node),
          name,
          type: node.type,
          ...(via && { 'dialer-proxy': via }),
        } as NativeProxy)
        break
      case 'group':
        this.emitGroup(node, name, via, path, active)
        break
      case 'chain':
        this.emitChain(node, name, via, path, active)
        break
    }
    active.delete(node)
  }

  private emitChain(
    chain: Chain,
    name: string,
    via: string | undefined,
    path: string,
    active: Set<Egress>,
  ) {
    let previous = via
    for (const [i, hop] of chain.hops.entries()) {
      const at = `${path}.hops[${i}]`
      if (i === 0 && previous === undefined) {
        previous = hop.name
        continue
      }
      const next = i === chain.hops.length - 1 ? name : this.privateName(`${name} [${i + 1}]`, at)
      this.emit(hop, next, previous, at, active)
      previous = next
    }
  }

  private emitGroup(
    node: Group,
    name: string,
    via: string | undefined,
    path: string,
    active: Set<Egress>,
  ) {
    const options = node.options
    if (
      via &&
      (!node.proxies.length ||
        discoversMembers(node) ||
        options.filter ||
        options['exclude-filter'] ||
        options['exclude-type'])
    ) {
      throw new Error(
        `${path}: a group after the first hop needs nonempty, explicit, unfiltered members`,
      )
    }
    const selected = options['default-selected']
    if (selected && !discoversMembers(node) && !node.proxies.includes(selected)) {
      throw new Error(`${path}.default-selected: "${selected.name}" is not a member`)
    }
    const copies = new Map<Egress, string>()
    const memberName = (member: Egress, position: string, at: string) => {
      if (!via) return member.name
      const existing = copies.get(member)
      if (existing) return existing
      const copy = this.privateName(`${name} [${position}]`, at)
      this.emit(member, copy, via, at, active)
      copies.set(member, copy)
      return copy
    }
    const members = node.proxies.map((member, i) =>
      memberName(member, String(i + 1), `${path}.proxies[${i}]`),
    )
    const fallback = options['empty-fallback']
    this.groups.push({
      ...this.groupFields.get(node),
      type: node.type,
      name,
      proxies: members,
      ...(selected && { 'default-selected': copies.get(selected) ?? selected.name }),
      ...(fallback && {
        'empty-fallback': memberName(fallback, 'fallback', `${path}.empty-fallback`),
      }),
    })
  }

  private checkForwarding() {
    const edges = new Map<string, string[]>()
    const groupNames = new Set(this.groups.map((group) => group.name))
    const explicit = new Map<string, string[]>()
    const concrete = this.proxies.map((proxy) => proxy.name)
    for (const proxy of this.proxies) {
      const dialer = proxy['dialer-proxy']
      if (dialer) edges.set(proxy.name, [dialer])
    }
    for (const group of this.groups) {
      const members = group.proxies ?? []
      explicit.set(
        group.name,
        members.filter((name) => groupNames.has(name)),
      )
      const include = group['include-all'] || group['include-all-proxies']
      const providers =
        group['include-all'] || group['include-all-providers']
          ? this.providerNames.size
          : group.use?.length
      // Mihomo registers explicit and included members as a provider named after the group.
      const claimsName =
        members.length || (include && ((!group.filter && concrete.length) || !providers))
      if (claimsName && this.providerNames.has(group.name))
        throw new Error(`Group "${group.name}" conflicts with proxy-providers.${group.name}`)
      const fallback = group['empty-fallback']
      if (fallback && groupNames.has(fallback))
        throw new Error(`${group.name}.empty-fallback must be a concrete outbound`)
      if (group['exclude-filter'] || group['exclude-type']) continue
      const known = [...members]
      if (include && !group.filter) known.push(...concrete)
      if (!known.length && !providers && !(include && group.filter) && fallback)
        known.push(fallback)
      edges.set(group.name, known)
    }
    checkCycles(explicit, 'Group', this.origins)
    checkCycles(edges, 'Outbound', this.origins)
  }
}

/** Compile a profile to a fresh, plain Mihomo configuration. */
export function defineProfile(input: ProfileInput): MihomoConfig {
  return new Compiler(input).compile()
}
