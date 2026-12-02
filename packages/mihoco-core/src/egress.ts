import { type CollectionInput, collect } from './collections'
import type { Protocol, ProtocolOptions } from './protocols'
import type { RuleTable } from './rules'

export const kind = Symbol.for('mihoco.dsl.kind')

export function named<const T extends { readonly name: string }>(definition: T): Readonly<T> {
  if (typeof definition.name !== 'string' || !definition.name.trim()) {
    throw new TypeError('Expected a nonempty definition name')
  }
  return Object.freeze(definition)
}

export type Builtin = { readonly [kind]: 'builtin'; readonly name: string }
function builtin(name: string): Builtin {
  return named({ [kind]: 'builtin', name })
}

export const DIRECT = builtin('DIRECT')
export const REJECT = builtin('REJECT')
export const REJECT_DROP = builtin('REJECT-DROP')
export const PASS = builtin('PASS')
export const PASS_RULE = builtin('PASS-RULE')
export const COMPATIBLE = builtin('COMPATIBLE')
export const builtins = [DIRECT, REJECT, REJECT_DROP, PASS, PASS_RULE, COMPATIBLE]

export interface Resolver {
  readonly [kind]: 'resolver'
  /** Resolver address including its outbound selector. */
  readonly value: string
  readonly address: string
  readonly via: Egress
}

export function nameserver(
  address: string,
  options: {
    /** Outbound carrying DNS connections to this resolver. */
    via: Egress
  },
): Resolver {
  const { via } = options
  if (!isEgress(via)) throw new TypeError('Expected a nameserver egress')
  const hash = address.indexOf('#')
  const base = hash < 0 ? address : address.slice(0, hash)
  const fragment = hash < 0 ? '' : address.slice(hash + 1)
  if (
    fragment &&
    decodeURIComponent(fragment)
      .split('&')
      .some((part) => !part.includes('='))
  ) {
    throw new Error('Nameserver already has a proxy or interface selector')
  }
  if (/[&=]/.test(via.name) || via.name === 'RULES') {
    throw new Error(`Ambiguous DNS selector "${via.name}"`)
  }
  const value = `${base}#${encodeURIComponent(via.name)}${fragment ? `&${fragment}` : ''}`
  return { [kind]: 'resolver', address, via, value }
}

type Options = ProtocolOptions<string | Resolver, string | RuleTable>
export type ProxyNode<P extends Protocol = Protocol> = {
  [K in P]: Readonly<Options[K]> & {
    readonly [kind]: 'proxy'
    readonly name: string
    readonly type: K
  }
}[P]
export type GroupType = 'select' | 'fallback' | 'url-test' | 'load-balance'

export interface GroupOptions<Fallback = string> {
  /** Proxy providers supplying additional members. */
  use?: readonly string[]
  /** Address requested for health checks. */
  url?: string
  /** Seconds between health checks. */
  interval?: number
  /** Health check timeout in milliseconds. */
  timeout?: number
  /** Number of failures that trigger a health check. */
  'max-failed-times'?: number
  /** Outbound used when the group has no selectable members. */
  'empty-fallback'?: Fallback
  /** Run periodic health checks only while the group is in use. */
  lazy?: boolean
  /** Disable UDP through the group. */
  'disable-udp'?: boolean
  /** Include discovered members matching this native filter. */
  filter?: string
  /** Exclude members matching this native name filter. */
  'exclude-filter'?: string
  /** Exclude the specified adapter types. */
  'exclude-type'?: string
  /** HTTP status ranges accepted by health checks. */
  'expected-status'?: string | number
  /** Include all configured proxy nodes and providers. */
  'include-all'?: boolean
  /** Include all configured proxy nodes. */
  'include-all-proxies'?: boolean
  /** Include all configured proxy providers. */
  'include-all-providers'?: boolean
  /** Hide this group from compatible client interfaces. */
  hidden?: boolean
  /** Icon URL shown by compatible clients. */
  icon?: string
}

export interface SelectOptions<Member = string, Fallback = string> extends GroupOptions<Fallback> {
  /** Member selected initially. */
  'default-selected'?: Member
}

export interface UrlTestOptions<Fallback = string> extends GroupOptions<Fallback> {
  /** Delay difference in milliseconds tolerated before changing members. */
  tolerance?: number
}

export interface LoadBalanceOptions<Fallback = string> extends GroupOptions<Fallback> {
  /** Algorithm used to distribute connections across members. */
  strategy?: 'consistent-hashing' | 'round-robin' | 'sticky-sessions'
  /** Fields used to hash connections for member selection. */
  'hash-key'?: string
}

export interface Group {
  readonly [kind]: 'group'
  readonly name: string
  readonly type: GroupType
  readonly proxies: readonly Egress[]
  readonly options: Readonly<SelectOptions<Egress, FallbackEgress>>
}

export interface Chain {
  readonly [kind]: 'chain'
  readonly name: string
  readonly hops: readonly [ChainHop, ChainHop, ...ChainHop[]]
}

export type FallbackEgress = Builtin | ProxyNode | Chain
const policyProtocols = ['direct', 'dns', 'reject', 'rematch'] as const
export type ChainHop =
  | ProxyNode<Exclude<Protocol, (typeof policyProtocols)[number]>>
  | Group
  | Chain
function isChainHop(node: Egress): node is ChainHop {
  if (node[kind] === 'group' || node[kind] === 'chain') return true
  return node[kind] === 'proxy' && !policyProtocols.some((type) => node.type === type)
}
export type Egress = Builtin | ProxyNode | Group | Chain

export function isEgress(value: unknown): value is Egress {
  if (!value || typeof value !== 'object' || !(kind in value)) return false
  const tag = value[kind]
  return tag === 'builtin' || tag === 'proxy' || tag === 'group' || tag === 'chain'
}

function protocol<P extends Protocol>(type: P) {
  return (name: string, options: Options[P]): ProxyNode<P> => {
    if (options && Object.hasOwn(options, 'dialer-proxy')) {
      throw new Error(`${name}: use proxy.chain to assign a dialer`)
    }
    return named({ ...options, [kind]: 'proxy', name, type }) as ProxyNode<P>
  }
}

function discoversMembers(options: GroupOptions<FallbackEgress>) {
  return !!(
    options.use?.length ||
    options['include-all'] ||
    options['include-all-proxies'] ||
    options['include-all-providers']
  )
}

// A later group needs a copy of each member reached through the preceding hop.
function checkChainedExit(node: Egress, path: string, active: Set<Egress>) {
  if (!isChainHop(node)) {
    const type = node[kind] === 'proxy' ? node.type : node.name
    throw new Error(`${path}: ${type} cannot use a dialer`)
  }
  if (node[kind] === 'proxy') return
  if (active.has(node)) throw new Error(`${path}: recursive chain through "${node.name}"`)
  active.add(node)
  if (node[kind] === 'chain') {
    // Its later hops were checked when the inner chain was constructed.
    checkChainedExit(node.hops[0], `${path}.hops[0]`, active)
  } else {
    const options = node.options
    if (
      !node.proxies.length ||
      discoversMembers(options) ||
      options.filter ||
      options['exclude-filter'] ||
      options['exclude-type']
    ) {
      throw new Error(
        `${path}: a group after the first hop needs nonempty, explicit, unfiltered members`,
      )
    }
    for (const [i, member] of node.proxies.entries()) {
      checkChainedExit(member, `${path}.proxies[${i}]`, active)
    }
    if (options['empty-fallback'])
      checkChainedExit(options['empty-fallback'], `${path}.empty-fallback`, active)
  }
  active.delete(node)
}

/** Give a proxy or chain its own name while reusing its settings and references. */
function copyProxy<P extends Protocol>(name: string, source: ProxyNode<P>): ProxyNode<P>
function copyProxy(name: string, source: Chain): Chain
function copyProxy<P extends Protocol>(
  name: string,
  source: ProxyNode<P> | Chain,
): ProxyNode<P> | Chain
function copyProxy(name: string, source: ProxyNode | Chain): ProxyNode | Chain {
  if (source?.[kind] !== 'proxy' && source?.[kind] !== 'chain')
    throw new TypeError('Expected a proxy or chain to copy')
  return named({ ...source, name })
}

export const proxy = {
  copy: copyProxy,
  ssr: protocol('ssr'),
  snell: protocol('snell'),
  ssh: protocol('ssh'),
  mieru: protocol('mieru'),
  gostRelay: protocol('gost-relay'),
  anytls: protocol('anytls'),
  hysteria: protocol('hysteria'),
  hysteria2: protocol('hysteria2'),
  tuic: protocol('tuic'),
  shadowquic: protocol('shadowquic'),
  sudoku: protocol('sudoku'),
  trusttunnel: protocol('trusttunnel'),
  masque: protocol('masque'),
  openvpn: protocol('openvpn'),
  tailscale: protocol('tailscale'),
  zerotier: protocol('zerotier'),
  easytier: protocol('easytier'),
  direct: protocol('direct'),
  reject: protocol('reject'),
  dns: protocol('dns'),
  socks5: protocol('socks5'),
  http: protocol('http'),
  vless: protocol('vless'),
  vmess: protocol('vmess'),
  trojan: protocol('trojan'),
  ss: protocol('ss'),
  wireguard: protocol('wireguard'),
  rematch: protocol('rematch'),
  chain(name: string, hops: Chain['hops']): Chain {
    if (hops.length < 2) throw new Error(`Chain ${name} needs at least two hops`)
    if (!isChainHop(hops[0])) throw new Error(`Chain ${name} requires a transport entry hop`)
    for (let i = 1; i < hops.length; i++) checkChainedExit(hops[i], `${name}.hops[${i}]`, new Set())
    return named({ [kind]: 'chain', name, hops: Object.freeze([...hops] as const) })
  },
}

function groupOf<O extends SelectOptions<Egress, FallbackEgress>>(type: GroupType) {
  return (name: string, members: CollectionInput<Egress>, options?: O): Group => {
    const proxies = collect(members)
    const selected = options?.['default-selected']
    if (selected && !discoversMembers(options) && !proxies.includes(selected)) {
      throw new Error(`${name}.default-selected: "${selected.name}" is not a member`)
    }
    return named({
      [kind]: 'group',
      type,
      name,
      proxies: Object.freeze(proxies),
      options: Object.freeze({
        ...options,
        ...(options?.use && { use: Object.freeze([...options.use]) }),
      }),
    })
  }
}

export const group = {
  /** Create an independent group with the same strategy, members, and options. */
  copy(name: string, source: Group): Group {
    if (source?.[kind] !== 'group') throw new TypeError('Expected a group to copy')
    return named({ ...source, name })
  },
  select: groupOf<SelectOptions<Egress, FallbackEgress>>('select'),
  urlTest: groupOf<UrlTestOptions<FallbackEgress>>('url-test'),
  fallback: groupOf<GroupOptions<FallbackEgress>>('fallback'),
  loadBalance: groupOf<LoadBalanceOptions<FallbackEgress>>('load-balance'),
}
