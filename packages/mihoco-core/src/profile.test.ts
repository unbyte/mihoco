import { expect, it } from 'vitest'
import { DIRECT, group, nameserver, proxy } from './egress'
import { defineProfile } from './profile'

const transit = proxy.socks5('Transit', { server: '192.0.2.8', port: 1080 })
const home = proxy.http('Home', { server: '198.51.100.7', port: 8080 })

it('uses isolated group members after a transit hop, remapping selected and fallback names', () => {
  const exits = group.select('Exits', [home], {
    'default-selected': home,
    'empty-fallback': home,
  })
  const collision = proxy.http('Office [2] [1]', { server: 'example.org', port: 80 })
  const chain = proxy.chain('Office', [transit, exits, home])
  const config = defineProfile({ outbounds: [chain, collision, exits] })
  expect(config['proxy-groups']).toEqual([
    {
      type: 'select',
      name: 'Office [2]',
      proxies: ['Office [2] [1] (2)'],
      'default-selected': 'Office [2] [1] (2)',
      'empty-fallback': 'Office [2] [1] (2)',
    },
    {
      type: 'select',
      name: 'Exits',
      proxies: ['Home'],
      'default-selected': 'Home',
      'empty-fallback': 'Home',
    },
  ])
  expect(
    config.proxies?.filter((p) => p['dialer-proxy']).map((p) => [p.name, p['dialer-proxy']]),
  ).toEqual([
    ['Office [2] [1] (2)', 'Transit'],
    ['Office', 'Office [2]'],
  ])
})

it('detects a selectable loop created by unfiltered inclusion and leaves filters to Mihomo', () => {
  const pool = group.select('Pool', [], { 'include-all-proxies': true })
  expect(() => defineProfile({ outbounds: [proxy.chain('Via Pool', [pool, home])] })).toThrow(
    /Pool.*Via Pool|Via Pool.*Pool/,
  )
  const filtered = group.select('Pool', [], { 'include-all-proxies': true, filter: '^Transit$' })
  expect(
    defineProfile({ outbounds: [transit, proxy.chain('Via Pool', [filtered, home])] })[
      'proxy-groups'
    ]?.[0].filter,
  ).toBe('^Transit$')
})

it('rejects conflicting outbound definitions', () => {
  expect(() => defineProfile({ outbounds: [home, group.select('Home', [DIRECT])] })).toThrow(
    /duplicate outbound/,
  )
})

it('copies native values, omits undefined fields and keeps empty arrays, false and zero', () => {
  const addresses = ['example.org']
  const config = defineProfile({
    ipv6: undefined,
    dns: { enable: false, 'ipv6-timeout': 0, nameserver: [], 'fake-ip-filter': addresses },
  })
  addresses.push('another.example')
  expect(config).toEqual({
    dns: { enable: false, 'ipv6-timeout': 0, nameserver: [], 'fake-ip-filter': ['example.org'] },
  })
  expect(defineProfile({ rules: [] })).toEqual({ rules: [] })
  expect(() => defineProfile({ dns: { nameserver: Array(1) } })).toThrow(/dns.nameserver\[0\]/)
})

it('uses remote DNS references in VPN outbounds', () => {
  const vpn = proxy.openvpn('VPN', {
    server: '192.0.2.15',
    port: 1194,
    ca: 'ca.pem',
    'remote-dns-resolve': true,
    dns: [nameserver('1.1.1.1', { via: transit })],
  })
  const config = defineProfile({ outbounds: [vpn] })
  expect(config.proxies?.[0]).toMatchObject({ name: 'VPN', dns: ['1.1.1.1#Transit'] })
  expect(config.proxies?.[1].name).toBe('Transit')
})

it('resolves provider references for arbitrary native names and detects a claimed group name', () => {
  const provider = { type: 'http', url: 'https://example.org/nodes.yaml', proxy: transit } as const
  const config = defineProfile({ 'proxy-providers': { constructor: provider } })
  expect(config['proxy-providers']?.constructor).toMatchObject({ proxy: 'Transit' })
  const groupWithMembers = group.select('office', [], { 'include-all-proxies': true })
  expect(() =>
    defineProfile({ outbounds: [home, groupWithMembers], 'proxy-providers': { office: provider } }),
  ).toThrow(/proxy-providers.office/)
  const providerOnly = group.select('office', [], { use: ['office'] })
  expect(
    defineProfile({ outbounds: [providerOnly], 'proxy-providers': { office: provider } })[
      'proxy-groups'
    ]?.[0].use,
  ).toEqual(['office'])
})
