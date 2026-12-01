import { isIP } from 'node:net'
import { type Egress, isEgress, kind, named } from './egress'

export interface Predicate {
  readonly [kind]: 'predicate'
  readonly expression: string
  readonly noResolve: boolean
}
export interface MatchRule {
  readonly [kind]: 'match'
  readonly expression: 'MATCH'
}
export type Rule = Predicate | MatchRule
export type Rules = readonly Rule[]

export interface RoutingRule {
  readonly [kind]: 'route'
  /** Native routing rule, including its target and any flags. */
  readonly value: string
  readonly match: Rule
  readonly egress: Egress
}
export interface RuleTable {
  readonly [kind]: 'table'
  readonly name: string
  readonly entries: Routes
}
export interface Branch {
  readonly [kind]: 'branch'
  /** Native SUB-RULE entry referencing this table. */
  readonly value: string
  readonly guard: Predicate
  readonly table: RuleTable
}
export type RoutingEntry = RoutingRule | Branch
export type Routes = readonly RoutingEntry[]
export type CollectionInput<T> = readonly (T | CollectionInput<T>)[]

function isList<T>(item: T | readonly T[]): item is readonly T[] {
  return Array.isArray(item)
}

function isCollection<T>(item: T | CollectionInput<T>): item is CollectionInput<T> {
  return Array.isArray(item)
}

function collect<T>(items: CollectionInput<T>): T[] {
  const result: T[] = []
  function add(items: CollectionInput<T>) {
    for (const item of items) {
      if (isCollection<T>(item)) add(item)
      else result.push(item)
    }
  }
  add(items)
  return result
}

export function rules(items: CollectionInput<Predicate>): readonly Predicate[]
export function rules(items: CollectionInput<Rule>): Rules
export function rules(items: CollectionInput<Rule>): Rules {
  return collect(items)
}
export function routes(items: CollectionInput<RoutingEntry>): Routes {
  return collect(items)
}
function targetName(name: string) {
  if (!name || name.includes(',') || name.trim() !== name) {
    throw new Error(`Cannot encode target "${name}" in a routing rule`)
  }
  return name
}

export function route(match: Rule, egress: Egress): RoutingRule
export function route(matches: Rules, egress: Egress): readonly RoutingRule[]
export function route(matches: Rule | Rules, egress: Egress): RoutingRule | readonly RoutingRule[]
export function route(matches: Rule | Rules, egress: Egress): RoutingRule | readonly RoutingRule[] {
  if (!isEgress(egress)) throw new TypeError('Expected a route egress')
  const target = targetName(egress.name)
  const bind = (match: Rule): RoutingRule => {
    if (match[kind] !== 'match' && match[kind] !== 'predicate')
      throw new TypeError('Expected a rule')
    const flags = match[kind] === 'predicate' && match.noResolve ? ',no-resolve' : ''
    return { [kind]: 'route', match, egress, value: `${match.expression},${target}${flags}` }
  }
  return isList(matches) ? matches.map(bind) : bind(matches)
}
export function ruleTable(name: string, entries: Routes): RuleTable {
  return named({ [kind]: 'table', name, entries })
}
export function branch(guard: Predicate, table: RuleTable): Branch {
  if (table?.[kind] !== 'table') throw new TypeError('Expected a rule table')
  return {
    [kind]: 'branch',
    guard,
    table,
    value: `SUB-RULE,(${operand(guard)}),${targetName(table.name)}`,
  }
}

export type IpOptions =
  | { source: true; noResolve?: never }
  | {
      source?: false
      /** Match only when the destination IP is already known. */
      noResolve?: boolean
    }

function predicate(expression: string, noResolve = false): Predicate {
  return { [kind]: 'predicate', expression, noResolve }
}
function field(keyword: string) {
  return (value: string | number) => predicate(`${keyword},${value}`)
}
function textField(keyword: string) {
  return (value: string) => predicate(`${keyword},${value}`)
}
function patternFamily(keyword: string) {
  return Object.assign(textField(keyword), {
    wildcard: textField(`${keyword}-WILDCARD`),
    regex: textField(`${keyword}-REGEX`),
  })
}
function ipField(keyword: string, value: string | number, options?: IpOptions) {
  return predicate(`${options?.source ? 'SRC-' : ''}${keyword},${value}`, options?.noResolve)
}
function cidrFamily(prefix: string) {
  const parts = prefix.split('/')
  const version = isIP(parts[0])
  if (
    parts.length !== 2 ||
    !version ||
    !/^\d+$/.test(parts[1]) ||
    Number(parts[1]) > (version === 4 ? 32 : 128)
  ) {
    throw new Error(`Invalid IP prefix: ${prefix}`)
  }
  return version
}

export function operand(value: Predicate) {
  if (value[kind] !== 'predicate') throw new TypeError('Expected a targetless predicate')
  return value.expression + (value.noResolve ? ',no-resolve' : '')
}
function logical(keyword: string, children: readonly Predicate[]) {
  if (!children.length) throw new Error(`${keyword} needs at least one predicate`)
  return predicate(`${keyword},(${children.map((child) => `(${operand(child)})`).join(',')})`)
}

type Operands = readonly [Predicate, ...Predicate[]]
export const rule = {
  domain: Object.assign(patternFamily('DOMAIN'), {
    suffix: textField('DOMAIN-SUFFIX'),
    keyword: textField('DOMAIN-KEYWORD'),
  }),
  processName: patternFamily('PROCESS-NAME'),
  processPath: patternFamily('PROCESS-PATH'),
  geosite: textField('GEOSITE'),
  geoip: (region: string, options?: IpOptions) => ipField('GEOIP', region, options),
  ip: {
    cidr(prefix: string, options?: IpOptions) {
      cidrFamily(prefix)
      return ipField('IP-CIDR', prefix, options)
    },
    cidr6(prefix: string, options?: { noResolve?: boolean }) {
      if (cidrFamily(prefix) !== 6) throw new Error(`Expected an IPv6 prefix: ${prefix}`)
      return ipField('IP-CIDR6', prefix, options)
    },
    suffix: (suffix: string, options?: IpOptions) => ipField('IP-SUFFIX', suffix, options),
    asn: (asn: number, options?: IpOptions) => ipField('IP-ASN', asn, options),
  },
  dstPort: field('DST-PORT'),
  srcPort: field('SRC-PORT'),
  inbound: {
    port: field('IN-PORT'),
    type: textField('IN-TYPE'),
    user: textField('IN-USER'),
    name: textField('IN-NAME'),
  },
  uid: field('UID'),
  network: (network: 'TCP' | 'UDP') => predicate(`NETWORK,${network}`),
  dscp: field('DSCP'),
  rematchName: textField('REMATCH-NAME'),
  and: (children: Operands) => logical('AND', children),
  or: (children: Operands) => logical('OR', children),
  not: (child: Predicate) => logical('NOT', [child]),
  match: (): MatchRule => ({ [kind]: 'match', expression: 'MATCH' }),
}
