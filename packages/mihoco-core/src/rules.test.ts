import { expect, it } from 'vitest'
import { DIRECT, group, REJECT } from './egress'
import { branch, route, routes, rule, rules, ruleTable } from './rules'

it('flattens nested rule and route collections in order and preserves their targets', () => {
  const domain = rule.domain.suffix('example.org')
  const network = rule.network('TCP')
  const matches = rules([domain, [network, []], domain])
  const outbound = group.select('Services', [DIRECT, REJECT])
  const bound = route(matches, outbound)
  const fallback = route(rule.match(), DIRECT)
  const table = ruleTable('Office', routes([bound]))
  const jump = branch(network, table)
  expect(bound.map((row) => row.value)).toEqual([
    'DOMAIN-SUFFIX,example.org,Services',
    'NETWORK,TCP,Services',
    'DOMAIN-SUFFIX,example.org,Services',
  ])
  expect(fallback.value).toBe('MATCH,DIRECT')
  expect(jump.value).toBe('SUB-RULE,(NETWORK,TCP),Office')
  expect(route(rule.geoip('CN', { noResolve: true }), outbound).value).toBe(
    'GEOIP,CN,Services,no-resolve',
  )
  expect(matches).toEqual([domain, network, domain])
  expect(bound.map((row) => row.egress)).toEqual([outbound, outbound, outbound])
  expect(routes([fallback, [jump, bound], []])).toEqual([fallback, jump, ...bound])
})

it('reports ambiguous route and branch targets when binding a predicate', () => {
  const target = group.select('a,b', [DIRECT])
  const table = ruleTable('local,net', [])
  expect(() => route(rule.match(), target)).toThrow(/target "a,b"/)
  expect(() => branch(rule.network('TCP'), table)).toThrow(/target "local,net"/)
  expect(() => ruleTable('  ', [])).toThrow(/name/)
})

it('rejects IPv4 prefixes in IPv6 rules', () => {
  expect(() => rule.ip.cidr6('192.0.2.0/24')).toThrow(/IPv6/)
})
