import { expect, expectTypeOf, it } from 'vitest'
import { type Chain, DIRECT, group, nameserver, type ProxyNode, proxy, REJECT } from './egress'

it('copies a named definition and retains the source protocol, options, and references', () => {
  const via = proxy.http('Entry', { server: '192.0.2.1', port: 8080 })
  const dns = nameserver('1.1.1.1', { via })
  const vpn = proxy.openvpn('VPN', { server: '192.0.2.2', port: 1194, ca: 'ca.pem', dns: [dns] })
  const copy = proxy.copy('Office', vpn)
  expectTypeOf(copy).toEqualTypeOf<ProxyNode<'openvpn'>>()
  expect(copy).toEqual({ ...vpn, name: 'Office' })
  expect(copy.dns?.[0]).toBe(dns)
  expect(vpn.name).toBe('VPN')

  const chain = proxy.chain('Home', [via, copy])
  const otherChain = proxy.copy('Backup', chain)
  expectTypeOf(otherChain).toEqualTypeOf<Chain>()
  expect(otherChain.hops).toEqual([via, copy])

  const pool = group.select('Google', [chain, DIRECT], { 'default-selected': chain })
  const otherPool = group.copy('YouTube', pool)
  expect(otherPool).toEqual({ ...pool, name: 'YouTube' })
  expect(otherPool.options['default-selected']).toBe(chain)
})

it('keeps independently declared endpoints usable after composing hops', () => {
  const ingress = proxy.socks5('Entry', { server: '192.0.2.1', port: 1080 })
  const exit = proxy.http('Exit', { server: '192.0.2.2', port: 8080 })
  const chain = proxy.chain('Via Entry', [ingress, exit])
  expect(chain.hops).toEqual([ingress, exit])
  expect(exit).not.toHaveProperty('dialer-proxy')
})

it('flattens reusable member lists in order and keeps each group as a selectable member', () => {
  const a = proxy.socks5('A', { server: '192.0.2.1', port: 1080 })
  const b = proxy.socks5('B', { server: '192.0.2.2', port: 1080 })
  const pool = group.select('Proxies', [a, b])
  const shared = [pool, pool.proxies] as const
  const extra = [DIRECT]
  const service = group.select('Google', [shared, [[], extra], a], { 'default-selected': b })

  extra.push(REJECT)
  expect(service.proxies).toEqual([pool, a, b, DIRECT, a])
  expect(service.options['default-selected']).toBe(b)
  expect(group.fallback('Fallback', [shared]).proxies).toEqual([pool, a, b])
  expect(() => group.select('Nested only', [[pool]], { 'default-selected': b })).toThrow(
    /not a member/,
  )
})

it('formats a DNS resolver when it is declared and retains the referenced egress', () => {
  const via = group.select('Home Office', [DIRECT])
  const address = 'https://1.1.1.1/dns-query#h3=true'
  const resolver = nameserver(address, { via })
  expect(resolver.value).toBe('https://1.1.1.1/dns-query#Home%20Office&h3=true')
  expect(resolver.via).toBe(via)
  expect(nameserver('1.1.1.1', { via: DIRECT }).value).toBe('1.1.1.1#DIRECT')
  expect(() => nameserver('1.1.1.1#eth0', { via })).toThrow(/selector/)
  expect(() => nameserver(address, { via: group.select('A&B', [DIRECT]) })).toThrow(/selector/)
})

it('checks group and chain constraints as soon as the required inputs are available', () => {
  const exit = proxy.http('Exit', { server: '192.0.2.2', port: 8080 })
  const staticMembers = [DIRECT, REJECT]
  expect(() => group.select('Pool', staticMembers, { 'default-selected': exit })).toThrow(
    /default-selected/,
  )
  const discovered = group.select('Pool', [], {
    'include-all-proxies': true,
    'default-selected': exit,
  })
  const viaPool = proxy.chain('Via Pool', [discovered, exit])
  expect(() => proxy.chain('More', [exit, viaPool])).toThrow(/More.hops\[1\].hops\[0\].*explicit/)
  const policies = group.select('Policies', [proxy.dns('Resolve', {})])
  expect(() => proxy.chain('Via', [exit, policies])).toThrow(/dns cannot use a dialer/)
  const options = { server: '192.0.2.2', port: 8080, 'dialer-proxy': 'Pool' }
  expect(() => proxy.http('Exit', options)).toThrow(/use proxy.chain/)
})
