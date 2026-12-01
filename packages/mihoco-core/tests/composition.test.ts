import { expect, it } from 'vitest'
import { branch, DIRECT, group, proxy, REJECT, route, routes, rule, rules, ruleTable } from '../src'

it('flattens reusable rule and route collections before a profile is compiled', () => {
  const domain = rule.domain.suffix('example.org')
  const network = rule.network('TCP')
  const matches = rules([domain, [network, []], domain])
  const outbound = group.select('Services', [DIRECT, REJECT])
  const bound = route(matches, outbound)
  const fallback = route(rule.match(), DIRECT)
  const table = ruleTable('Office', routes([bound]))
  const jump = branch(network, table)
  expect(matches).toEqual([domain, network, domain])
  expect(bound.map((row) => row.egress)).toEqual([outbound, outbound, outbound])
  expect(routes([fallback, [jump, bound], []])).toEqual([fallback, jump, ...bound])
})

it('keeps independently declared endpoints usable after composing hops', () => {
  const ingress = proxy.socks5('Entry', { server: '192.0.2.1', port: 1080 })
  const exit = proxy.http('Exit', { server: '192.0.2.2', port: 8080 })
  const chain = proxy.chain('Via Entry', [ingress, exit])
  expect(chain.hops).toEqual([ingress, exit])
  expect(exit).not.toHaveProperty('dialer-proxy')
  expect(() => rule.ip.cidr6('192.0.2.0/24')).toThrow(/IPv6/)
})
