import { describe, expect, it } from 'vitest'
import {
  branch,
  DIRECT,
  defineProfile,
  group,
  nameserver,
  proxy,
  REJECT,
  route,
  routes,
  rule,
  rules,
  ruleTable,
} from '../src'

const transit = proxy.socks5('Transit', { server: '192.0.2.8', port: 1080 })
const home = proxy.http('Home', { server: '198.51.100.7', port: 8080 })

describe('defineProfile', () => {
  it('resolves the same objects across ordered routes, groups, dialers and DNS', () => {
    const pool = group.select('Pool', [transit, DIRECT])
    const chained = proxy.chain('Home via Pool', [pool, home])
    const matches = rules([
      rule.domain.suffix('example.org'),
      [rule.geoip('CN', { noResolve: true })],
    ])
    const block = route(matches, chained)
    const bound = routes([block, [route(rule.match(), pool)], block])
    const config = defineProfile({
      outbounds: [home],
      rules: bound,
      ipv6: false,
      dns: { nameserver: [nameserver('https://1.1.1.1/dns-query#h3=true', { via: pool })] },
    })
    expect(config).toEqual({
      ipv6: false,
      dns: { nameserver: ['https://1.1.1.1/dns-query#Pool&h3=true'] },
      proxies: [
        { name: 'Home', type: 'http', server: home.server, port: 8080 },
        {
          name: 'Home via Pool',
          type: 'http',
          server: home.server,
          port: 8080,
          'dialer-proxy': 'Pool',
        },
        { name: 'Transit', type: 'socks5', server: transit.server, port: 1080 },
      ],
      'proxy-groups': [{ name: 'Pool', type: 'select', proxies: ['Transit', 'DIRECT'] }],
      rules: [
        'DOMAIN-SUFFIX,example.org,Home via Pool',
        'GEOIP,CN,Home via Pool,no-resolve',
        'MATCH,Pool',
        'DOMAIN-SUFFIX,example.org,Home via Pool',
        'GEOIP,CN,Home via Pool,no-resolve',
      ],
    })
    expect(defineProfile({ rules: [] })).toEqual({ rules: [] })
  })

  it('discovers a table from a listener and preserves the regex even inside a branch guard', () => {
    const services = ruleTable('Services', routes([route(rule.match(), transit)]))
    const office = ruleTable(
      'Office',
      routes([branch(rule.not(rule.processName.regex('[)]$')), services)]),
    )
    const config = defineProfile({
      listeners: [{ name: 'in', type: 'mixed', port: 8081, rule: office }],
    })
    expect(config.listeners?.[0].rule).toBe('Office')
    expect(config['sub-rules']).toEqual({
      Office: ['SUB-RULE,(NOT,((PROCESS-NAME-REGEX,[)]$))),Services'],
      Services: ['MATCH,Transit'],
    })
    expect(config.proxies?.map((p) => p.name)).toEqual(['Transit'])
    expect(config.rules).toBeUndefined()
  })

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

  it('allocates private chain names independently for profiles sharing a route and resolver', () => {
    const exit = proxy.http('Exit', { server: '203.0.113.7', port: 8080 })
    const via = proxy.chain('Via', [transit, home, exit])
    const rules = [route(rule.match(), via)]
    const dns = { nameserver: [nameserver('1.1.1.1', { via })] }
    const settings = { rules, dns }
    const first = defineProfile(settings)
    const taken = proxy.http('Via [2]', { server: '203.0.113.8', port: 80 })
    const second = defineProfile({ ...settings, outbounds: [taken] })

    expect(first.proxies).toContainEqual(
      expect.objectContaining({ name: 'Via', 'dialer-proxy': 'Via [2]' }),
    )
    expect(second.proxies).toContainEqual(
      expect.objectContaining({ name: 'Via', 'dialer-proxy': 'Via [2] (2)' }),
    )
    for (const config of [first, second]) {
      expect(config.rules).toEqual(['MATCH,Via'])
      expect(config.dns?.nameserver).toEqual(['1.1.1.1#Via'])
    }
    expect(defineProfile(settings)).toEqual(first)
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
    expect(() => defineProfile({ dns: { nameserver: Array(1) } })).toThrow(/dns.nameserver\[0\]/)
  })

  it('keeps native reference slots distinct and inline provider members local', () => {
    const table = ruleTable('Local', routes([route(rule.match(), REJECT)]))
    const relay = proxy.rematch('Retry', { 'target-sub-rule': table })
    const config = defineProfile({
      ntp: { 'dialer-proxy': relay },
      dns: { 'nameserver-policy': { 'example.org': nameserver('1.1.1.1', { via: transit }) } },
      'proxy-providers': {
        office: {
          type: 'inline',
          payload: [
            {
              type: 'http',
              name: 'Internal',
              server: '192.0.2.7',
              port: 80,
              'dialer-proxy': transit,
            },
          ],
        },
      },
    })
    expect(config['sub-rules']).toEqual({ Local: ['MATCH,REJECT'] })
    expect(config.proxies?.map((p) => p.name)).toEqual(['Retry', 'Transit'])
    expect(config['proxy-providers']?.office.payload?.[0]['dialer-proxy']).toBe('Transit')
    expect(config.dns?.['nameserver-policy']).toEqual({ 'example.org': '1.1.1.1#Transit' })
  })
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
