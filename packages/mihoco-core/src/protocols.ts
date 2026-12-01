/** Options shared by outbound connections. */
export interface DialOptions {
  /** Bind outbound sockets to this interface. */
  'interface-name'?: string
  /** Set the firewall mark on outbound sockets. */
  'routing-mark'?: number
  /** Select the address family when resolving the endpoint. */
  'ip-version'?: 'dual' | 'ipv4' | 'ipv6' | 'ipv4-prefer' | 'ipv6-prefer'
  /** Enable TCP Fast Open for the outbound socket. */
  tfo?: boolean
  /** Enable multipath TCP for the outbound socket. */
  mptcp?: boolean
}

interface Endpoint extends DialOptions {
  /** Hostname or IP address of the proxy server. */
  server: string
  /** Port on which the proxy server accepts connections. */
  port: number
}

interface CertificateOptions {
  /** Accept an unverified server certificate. */
  'skip-cert-verify'?: boolean
  /** Name used to verify the peer certificate. */
  'name-cert-verify'?: string
  /** SHA-256 fingerprint of the peer certificate. */
  fingerprint?: string
  /** Client certificate for mutual TLS. */
  certificate?: string
  /** Private key for the client certificate. */
  'private-key'?: string
}

interface AuthenticatedEndpoint extends Endpoint, CertificateOptions {
  /** Username for proxy authentication. */
  username?: string
  /** Password for proxy authentication. */
  password?: string
  /** Connect to the proxy over TLS. */
  tls?: boolean
}

export interface Socks5Options extends AuthenticatedEndpoint {
  /** Permit UDP associations through this SOCKS5 server. */
  udp?: boolean
}

export interface HttpOptions extends AuthenticatedEndpoint {
  /** Server name used in the TLS handshake. */
  sni?: string
  /** Additional headers sent when opening a proxy connection. */
  headers?: Readonly<Record<string, string>>
}

interface StreamOptions extends Endpoint, CertificateOptions {
  /** Permit UDP forwarding. */
  udp?: boolean
  /** Transport used to reach the server. */
  network?: string
  /** TLS application protocols advertised to the server. */
  alpn?: readonly string[]
  /** TLS client fingerprint presented to the server. */
  'client-fingerprint'?: string
  /** Parameters for the WebSocket transport. */
  'ws-opts'?: {
    /** Request path used in the WebSocket upgrade. */
    path?: string
    /** Headers included with the upgrade request. */
    headers?: Readonly<Record<string, string>>
    /** Maximum bytes of early data. */
    'max-early-data'?: number
    /** Header used to carry early data. */
    'early-data-header-name'?: string
  }
  /** Parameters for the gRPC transport. */
  'grpc-opts'?: {
    /** Name of the remote gRPC service. */
    'grpc-service-name'?: string
    /** User agent sent with gRPC requests. */
    'grpc-user-agent'?: string
  }
  /** Peer credentials for REALITY. */
  'reality-opts'?: {
    /** Public key advertised by the server. */
    'public-key': string
    /** Short ID accepted by the server. */
    'short-id'?: string
  }
}

interface V2RayOptions extends StreamOptions {
  /** User identifier accepted by the server. */
  uuid: string
  /** Enable TLS on the selected transport. */
  tls?: boolean
  /** Server name used in the TLS handshake. */
  servername?: string
  /** Enable XUDP packet encoding. */
  xudp?: boolean
  /** Packet encoding used for UDP traffic. */
  'packet-encoding'?: string
}

export interface VlessOptions extends V2RayOptions {
  /** VLESS flow negotiated with the server. */
  flow?: string
  /** VLESS encryption settings supplied by the server. */
  encryption?: string
}

export interface VmessOptions extends V2RayOptions {
  /** VMess data encryption method. */
  cipher: string
  /** Number of alternate IDs configured on the server. */
  alterId: number
}

export interface TrojanOptions extends StreamOptions {
  /** Password accepted by the Trojan server. */
  password: string
  /** Server name used in the TLS handshake. */
  sni?: string
}

export interface ShadowsocksOptions extends Endpoint {
  /** Cipher negotiated with the Shadowsocks server. */
  cipher: string
  /** Password or encoded key accepted by the server. */
  password: string
  /** Permit UDP forwarding. */
  udp?: boolean
  /** Transport plugin used by the server. */
  plugin?: string
  /** Options specific to the selected transport plugin. */
  'plugin-opts'?: Readonly<Record<string, NativeValue>>
}

export type NativeValue =
  | string
  | number
  | boolean
  | null
  | readonly NativeValue[]
  | { readonly [key: string]: NativeValue }

interface WireGuardPeer {
  /** Hostname or IP address of the peer. */
  server?: string
  /** UDP port of the peer. */
  port?: number
  /** Public key identifying the peer. */
  'public-key'?: string
  /** Additional shared key for this peer. */
  'pre-shared-key'?: string
  /** Reserved bytes in outgoing WireGuard packets. */
  reserved?: readonly number[]
  /** Prefixes routed through this peer. */
  'allowed-ips'?: readonly string[]
}

export interface WireGuardOptions<Upstream = string> extends DialOptions, WireGuardPeer {
  /** Local WireGuard private key. */
  'private-key': string
  /** Local IPv4 tunnel address. */
  ip?: string
  /** Local IPv6 tunnel address. */
  ipv6?: string
  /** Peers for a multi-peer tunnel. */
  peers?: readonly WireGuardPeer[]
  /** Maximum tunnel packet size in bytes. */
  mtu?: number
  /** Permit UDP forwarding. */
  udp?: boolean
  /** Seconds between persistent keepalive packets. */
  'persistent-keepalive'?: number
  /** Resolve destination names using the tunnel's DNS servers. */
  'remote-dns-resolve'?: boolean
  /** Upstream resolvers for remote DNS resolution. */
  dns?: readonly Upstream[]
}

export interface RematchOptions<Table = string> {
  /** Label exposed to REMATCH-NAME on the next rule lookup. */
  'target-rematch-name'?: string
  /** Rule table used for the next lookup. */
  'target-sub-rule'?: Table
}

export interface ProtocolOptions<Upstream = string, Table = string> {
  socks5: Socks5Options
  http: HttpOptions
  vless: VlessOptions
  vmess: VmessOptions
  trojan: TrojanOptions
  ss: ShadowsocksOptions
  wireguard: WireGuardOptions<Upstream>
  rematch: RematchOptions<Table>
}

export type Protocol = keyof ProtocolOptions
export type NativeProxy<Upstream = string, Table = string, Via = string> = {
  [P in Protocol]: ProtocolOptions<Upstream, Table>[P] & {
    /** Name by which routes and groups reference this proxy. */
    name: string
    /** Outbound protocol used by this proxy. */
    type: P
    /** Outbound used to connect to the proxy server. */
    'dialer-proxy'?: Via
  }
}[Protocol]
