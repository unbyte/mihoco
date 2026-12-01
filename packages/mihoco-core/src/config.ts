import type {
  Egress,
  GroupType,
  LoadBalanceOptions,
  Resolver,
  SelectOptions,
  UrlTestOptions,
} from './egress'
import type { NativeProxy } from './protocols'
import type { Routes, RuleTable } from './rules'

type Strings = readonly string[]
type Policy<U> = Readonly<Record<string, U | readonly U[]>>
export interface DnsOptions<Upstream = string> {
  /** Run Mihomo's DNS resolver. */
  enable?: boolean
  /** Address and port for incoming DNS requests. */
  listen?: string
  /** Return IPv6 answers to DNS clients. */
  ipv6?: boolean
  /** Milliseconds to wait for AAAA after an A result. Defaults to 100. */
  'ipv6-timeout'?: number
  /** Resolve names through the configured hosts mapping. */
  'use-hosts'?: boolean
  /** Consult the operating system hosts file. */
  'use-system-hosts'?: boolean
  /** Prefer HTTP/3 for DNS over HTTPS. */
  'prefer-h3'?: boolean
  /** Route DNS connections using routing rules. Requires proxy-server-nameserver. */
  'respect-rules'?: boolean
  /** Select how DNS answers are presented to clients. */
  'enhanced-mode'?: 'fake-ip' | 'redir-host' | 'normal'
  /** IPv4 prefix for allocated fake addresses. */
  'fake-ip-range'?: string
  /** IPv6 prefix for allocated fake addresses. */
  'fake-ip-range6'?: string
  /** Domain patterns controlling fake address allocation. */
  'fake-ip-filter'?: Strings
  /** Interpret fake IP filter entries in this mode. */
  'fake-ip-filter-mode'?: 'blacklist' | 'whitelist' | 'rule'
  /** Lifetime in seconds of fake IP answers. */
  'fake-ip-ttl'?: number
  /** Upstream resolvers used for ordinary queries. */
  nameserver?: readonly Upstream[]
  /** Additional upstreams used by the fallback policy. */
  fallback?: readonly Upstream[]
  /** Conditions for choosing a fallback result. */
  'fallback-filter'?: DnsFallbackFilter
  /** Defer fallback queries until needed. */
  'fallback-lazy-query'?: boolean
  /** Bootstrap resolvers used to resolve DNS server names. */
  'default-nameserver'?: readonly Upstream[]
  /** Resolvers used to look up proxy server hostnames. */
  'proxy-server-nameserver'?: readonly Upstream[]
  /** Resolvers used for direct connections. */
  'direct-nameserver'?: readonly Upstream[]
  /** Select upstreams by domain or native policy selector. */
  'nameserver-policy'?: Policy<Upstream>
  /** Select resolvers for particular proxy server hostnames. */
  'proxy-server-nameserver-policy'?: Policy<Upstream>
  /** Apply nameserver policies to direct lookups. */
  'direct-nameserver-follow-policy'?: boolean
  /** Eviction algorithm for the DNS cache. */
  'cache-algorithm'?: 'lru' | 'arc'
  /** Maximum entries in the DNS cache. */
  'cache-max-size'?: number
  /** Routing mark for the DNS listener. */
  'listen-routing-mark'?: number
}

export interface DnsFallbackFilter {
  /** Select fallback answers using the GeoIP database. */
  geoip?: boolean
  /** Region accepted for primary DNS answers. */
  'geoip-code'?: string
  /** Address ranges that trigger fallback. */
  ipcidr?: Strings
  /** Domain patterns that trigger fallback. */
  domain?: Strings
  /** GeoSite categories that trigger fallback. */
  geosite?: Strings
}

export interface SniffProtocol {
  /** Ports and port ranges on which to inspect this protocol. */
  ports?: readonly (number | string)[]
  /** Use the sniffed host as the connection destination. */
  'override-destination'?: boolean
}

export interface SnifferOptions {
  /** Inspect connections for a destination hostname. */
  enable?: boolean
  /** Sniff connections that specify only a destination IP. */
  'parse-pure-ip'?: boolean
  /** Sniff connections for which a DNS mapping exists. */
  'force-dns-mapping'?: boolean
  /** Replace the destination with the sniffed hostname. */
  'override-destination'?: boolean
  /** Configure sniffing per protocol. */
  sniff?: Partial<Record<'HTTP' | 'TLS' | 'QUIC', SniffProtocol>>
  /** Hostnames that should always be sniffed. */
  'force-domain'?: Strings
  /** Hostnames excluded from sniffing. */
  'skip-domain'?: Strings
  /** Source address ranges excluded from sniffing. */
  'skip-src-address'?: Strings
  /** Destination address ranges excluded from sniffing. */
  'skip-dst-address'?: Strings
}

export interface TunOptions {
  /** Capture traffic with a TUN interface. */
  enable?: boolean
  /** Name of the TUN interface. */
  device?: string
  /** Network stack for the virtual interface. */
  stack?: 'system' | 'gvisor' | 'mixed'
  /** Maximum packet size in bytes. */
  mtu?: number
  /** Install routes through the TUN interface. */
  'auto-route'?: boolean
  /** Install automatic traffic redirection rules. */
  'auto-redirect'?: boolean
  /** Enforce routing through the TUN interface. */
  'strict-route'?: boolean
  /** Detect the underlying outbound interface. */
  'auto-detect-interface'?: boolean
  /** DNS destinations intercepted by the TUN interface. */
  'dns-hijack'?: Strings
  /** IPv4 prefixes assigned to the TUN interface. */
  'inet4-address'?: Strings
  /** IPv6 prefixes assigned to the TUN interface. */
  'inet6-address'?: Strings
  /** Destination prefixes routed through TUN. */
  'route-address'?: Strings
  /** Destination prefixes that bypass TUN. */
  'route-exclude-address'?: Strings
  /** Network interfaces included in automatic routing. */
  'include-interface'?: Strings
  /** Network interfaces excluded from automatic routing. */
  'exclude-interface'?: Strings
}

export interface ListenerOptions<Via = string, Table = string> {
  /** Listener name available to inbound-name rules. */
  name: string
  /** Protocol accepted by this listener. */
  type: 'mixed' | 'socks' | 'http' | 'redir' | 'tproxy'
  /** Local address to bind. */
  listen?: string
  /** Local port or native port range. */
  port?: number | string
  /** Egress used for connections accepted by this listener. */
  proxy?: Via
  /** Rule table evaluated for connections from this listener. */
  rule?: Table
  /** Routing mark applied to this listener's traffic. */
  'routing-mark'?: number
}

export interface TunnelOptions<Via = string> {
  /** Transport protocols forwarded by this tunnel. */
  network: readonly ('tcp' | 'udp')[]
  /** Local listening endpoint. */
  address: string
  /** Destination endpoint to which traffic is forwarded. */
  target: string
  /** Egress used to reach the tunnel destination. */
  proxy?: Via
}

export interface ProviderOptions<Via> {
  /** Where Mihomo obtains this provider's data. */
  type: 'http' | 'file' | 'inline'
  /** HTTP address from which the provider is downloaded. */
  url?: string
  /** Local path for the provider data. */
  path?: string
  /** Outbound used to fetch the provider. */
  proxy?: Via
  /** Seconds between provider refreshes. */
  interval?: number
  /** Maximum accepted download size in bytes. */
  'size-limit'?: number
  /** HTTP headers added to the provider request. */
  header?: Readonly<Record<string, Strings>>
}

export interface ProxyProvider<Via = string, Upstream = string, Table = string>
  extends ProviderOptions<Via> {
  /** Proxy definitions supplied directly by the profile. */
  payload?: readonly NativeProxy<Upstream, Table, Via>[]
  /** Dialer applied to proxies from this provider. */
  'dialer-proxy'?: Via
  /** Overrides applied to provider members. */
  override?: ProviderOverride<Via>
  /** Native inclusion pattern for member names. */
  filter?: string
  /** Native exclusion pattern for member names. */
  'exclude-filter'?: string
  /** Adapter types excluded from the provider. */
  'exclude-type'?: string
  /** Periodic checks for the supplied proxies. */
  'health-check'?: HealthCheck
}

export interface ProviderOverride<Via> {
  /** Outbound used to connect to each supplied proxy. */
  'dialer-proxy'?: Via
  /** Override UDP support of provider members. */
  udp?: boolean
  /** Prefix prepended to member names. */
  'additional-prefix'?: string
  /** Suffix appended to member names. */
  'additional-suffix'?: string
}

export interface HealthCheck {
  /** Enable periodic health checks. */
  enable?: boolean
  /** URL requested to measure availability. */
  url?: string
  /** Seconds between probes. */
  interval?: number
  /** Probe timeout in milliseconds. */
  timeout?: number
  /** Defer probes for unused members. */
  lazy?: boolean
  /** HTTP status codes accepted by the probe. */
  'expected-status'?: string | number
}

export interface RuleProvider<Via = string> extends ProviderOptions<Via> {
  /** Rule syntax contained in the provider. */
  behavior: 'domain' | 'ipcidr' | 'classical'
  /** Encoding of the provider data. */
  format?: 'yaml' | 'text' | 'mrs'
  /** Rule records supplied directly in the profile. */
  payload?: Strings
}

export interface NtpOptions<Via = string> {
  /** Synchronize time using NTP. */
  enable?: boolean
  /** NTP server address. */
  server?: string
  /** NTP server port. */
  port?: number
  /** Seconds between NTP updates. */
  interval?: number
  /** Egress used to reach the time server. */
  'dialer-proxy'?: Via
  /** Write synchronized time to the system clock. */
  'write-to-system'?: boolean
}

export interface Settings<Via, Table, Upstream> {
  /** Routing mode used by Mihomo. */
  mode?: 'rule' | 'global' | 'direct'
  /** Allow IPv6 connections. */
  ipv6?: boolean
  /** Local HTTP proxy port. */
  port?: number
  /** Local SOCKS proxy port. */
  'socks-port'?: number
  /** Shared port for HTTP and SOCKS clients. */
  'mixed-port'?: number
  /** Transparent redirect listener port. */
  'redir-port'?: number
  /** Transparent proxy listener port. */
  'tproxy-port'?: number
  /** Permit connections from the local network. */
  'allow-lan'?: boolean
  /** Address to bind when accepting LAN connections. */
  'bind-address'?: string
  /** Username and password pairs accepted by proxy listeners. */
  authentication?: Strings
  /** Minimum severity emitted to the log. */
  'log-level'?: 'debug' | 'info' | 'warning' | 'error' | 'silent'
  /** Address of the controller API. */
  'external-controller'?: string
  /** Unix socket used by the controller API. */
  'external-controller-unix'?: string
  /** Directory containing the controller's web interface. */
  'external-ui'?: string
  /** Bearer secret for the controller API. */
  secret?: string
  /** Default outbound network interface. */
  'interface-name'?: string
  /** Default firewall mark on outbound traffic. */
  'routing-mark'?: number
  /** Use unified delay measurement across proxies. */
  'unified-delay'?: boolean
  /** Attempt concurrent TCP connections to resolved addresses. */
  'tcp-concurrent'?: boolean
  /** When to identify the process behind a connection. */
  'find-process-mode'?: 'always' | 'strict' | 'off'
  /** Use GeoIP DAT for geographic lookups. */
  'geodata-mode'?: boolean
  /** Periodically refresh geographic databases. */
  'geo-auto-update'?: boolean
  /** Hours between geographic database updates. */
  'geo-update-interval'?: number
  /** Download locations for geographic databases. */
  'geox-url'?: Partial<Record<'geoip' | 'geosite' | 'mmdb' | 'asn', string>>
  /** Static hostname-to-address mappings. */
  hosts?: Readonly<Record<string, string | Strings>>
  /** DNS resolution and fake IP settings. */
  dns?: DnsOptions<Upstream>
  /** Virtual network interface settings. */
  tun?: TunOptions
  /** Destination hostname inspection. */
  sniffer?: SnifferOptions
  /** Time synchronization settings. */
  ntp?: NtpOptions<Via>
  /** Named inbound listeners. */
  listeners?: readonly ListenerOptions<Via, Table>[]
  /** Local port forwarding tunnels. */
  tunnels?: readonly (string | TunnelOptions<Via>)[]
  /** Named sources of proxy definitions managed by Mihomo. */
  'proxy-providers'?: Readonly<Record<string, ProxyProvider<Via, Upstream, Table>>>
  /** Named sources of rule data managed by Mihomo. */
  'rule-providers'?: Readonly<Record<string, RuleProvider<Via>>>
  /** State persisted between Mihomo sessions. */
  profile?: ProfileSettings
}

export interface ProfileSettings {
  /** Remember proxy group selections across restarts. */
  'store-selected'?: boolean
  /** Persist the fake IP address mappings. */
  'store-fake-ip'?: boolean
}

export interface ProfileInput
  extends Settings<string | Egress, string | RuleTable, string | Resolver> {
  /** Outbounds to expose even when no other field refers to them. */
  outbounds?: readonly Egress[]
  /** Ordered bound routes and branches produced by the DSL. */
  rules?: Routes
}

export interface NativeGroup extends SelectOptions, UrlTestOptions, LoadBalanceOptions {
  /** Name by which other fields reference this group. */
  name: string
  /** Strategy used to select a member. */
  type: GroupType
  /** Explicit group members in selection order. */
  proxies?: Strings
}

export interface MihomoConfig extends Settings<string, string, string> {
  /** Concrete proxy definitions, including dialer copies for chains. */
  proxies?: readonly NativeProxy[]
  /** Named groups and their member names. */
  'proxy-groups'?: readonly NativeGroup[]
  /** Native routing rules in evaluation order. */
  rules?: Strings
  /** Named rule tables reachable from the profile. */
  'sub-rules'?: Readonly<Record<string, Strings>>
}
