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

export interface ShadowsocksROptions extends Endpoint {
  /** Password accepted by the server. */
  password: string
  /** Cipher configured by the server. */
  cipher: string
  /** SSR authentication protocol. */
  protocol: string
  /** Additional authentication protocol parameters. */
  'protocol-param'?: string
  /** SSR obfuscation method. */
  obfs: string
  /** Parameters for the obfuscation method. */
  'obfs-param'?: string
  /** Permit UDP forwarding. */
  udp?: boolean
}

export interface SnellOptions extends Endpoint {
  /** Pre-shared key accepted by the server. */
  psk: string
  /** Snell protocol version. */
  version?: number
  /** Permit UDP forwarding. */
  udp?: boolean
  /** Reuse connections to the server. */
  reuse?: boolean
  /** Options for the selected obfuscation mode. */
  'obfs-opts'?: Readonly<Record<string, NativeValue>>
}

export interface SshOptions extends Endpoint {
  /** SSH account on the remote host. */
  username: string
  /** Password used for SSH authentication. */
  password?: string
  /** Private key used for SSH authentication. */
  'private-key'?: string
  /** Passphrase protecting the private key. */
  'private-key-passphrase'?: string
  /** Accepted server host keys. */
  'host-key'?: readonly string[]
  /** Server host key algorithms to negotiate. */
  'host-key-algorithms'?: readonly string[]
}

export interface MieruOptions extends DialOptions {
  /** Hostname or IP address of the Mieru server. */
  server: string
  /** Port accepting tunnel connections. */
  port?: number
  /** Range of tunnel ports advertised by the server. */
  'port-range'?: string
  /** Tunnel transport protocol. */
  transport: string
  /** Username accepted by the server. */
  username: string
  /** Password accepted by the server. */
  password: string
  /** Permit UDP forwarding. */
  udp?: boolean
  /** Connection multiplexing level. */
  multiplexing?: string
}

export interface GostRelayOptions extends AuthenticatedEndpoint {
  /** Server name used in the TLS handshake. */
  sni?: string
  /** Permit UDP forwarding. */
  udp?: boolean
  /** Multiplex streams over a shared connection. */
  mux?: boolean
  /** Use the relay in forwarding mode. */
  forward?: boolean
}

export interface AnyTlsOptions extends Endpoint, CertificateOptions {
  /** Password accepted by the AnyTLS server. */
  password: string
  /** Server name used in the TLS handshake. */
  sni?: string
  /** Application protocols advertised during TLS negotiation. */
  alpn?: readonly string[]
  /** TLS client fingerprint advertised to the server. */
  'client-fingerprint'?: string
  /** Permit UDP forwarding. */
  udp?: boolean
  /** Seconds before an idle session expires. */
  'idle-session-timeout'?: number
  /** Minimum number of idle sessions to retain. */
  'min-idle-session'?: number
}

export interface HysteriaEndpoint extends DialOptions, CertificateOptions {
  /** Hostname or IP address of the Hysteria server. */
  server: string
  /** Server port for a fixed-port connection. */
  port?: number
  /** Server port ranges used for port hopping. */
  ports?: string
  /** Server name used in the TLS handshake. */
  sni?: string
  /** Application protocols advertised during TLS negotiation. */
  alpn?: readonly string[]
}

export interface HysteriaOptions extends HysteriaEndpoint {
  /** Upload bandwidth limit. */
  up: string | number
  /** Download bandwidth limit. */
  down: string | number
  /** Base64-encoded authentication data. */
  auth?: string
  /** Plaintext authentication string. */
  'auth-str'?: string
  /** Packet transport protocol. */
  protocol?: string
  /** Obfuscation password. */
  obfs?: string
  /** Seconds between port changes. */
  'hop-interval'?: number
}

export interface Hysteria2Options extends HysteriaEndpoint {
  /** Password accepted by the Hysteria 2 server. */
  password?: string
  /** Upload bandwidth limit. */
  up?: string | number
  /** Download bandwidth limit. */
  down?: string | number
  /** Packet obfuscation mode. */
  obfs?: string
  /** Password for the selected obfuscation mode. */
  'obfs-password'?: string
  /** Interval between port changes. */
  'hop-interval'?: string | number
  /** Congestion window size in packets. */
  cwnd?: number
  /** BBR congestion control profile. */
  'bbr-profile'?: string
}

export interface TuicOptions extends Endpoint, CertificateOptions {
  /** Authentication token for TUIC v4. */
  token?: string
  /** User identifier for TUIC v5. */
  uuid?: string
  /** Password for TUIC v5. */
  password?: string
  /** Server name used in the TLS handshake. */
  sni?: string
  /** Application protocols advertised during TLS negotiation. */
  alpn?: readonly string[]
  /** QUIC congestion control algorithm. */
  'congestion-controller'?: string
  /** Method used to relay UDP packets. */
  'udp-relay-mode'?: string
  /** Enable reduced round-trip connection establishment. */
  'reduce-rtt'?: boolean
}

export interface ShadowQuicOptions extends Endpoint {
  /** Account accepted by the server. */
  username?: string
  /** Password accepted by the server. */
  password?: string
  /** Server name used in the QUIC TLS handshake. */
  sni?: string
  /** Application protocols advertised during TLS negotiation. */
  alpn?: readonly string[]
  /** Enable QUIC early data. */
  'zero-rtt'?: boolean
  /** QUIC versions offered by the client. */
  'quic-versions'?: readonly string[]
  /** Send UDP packets over QUIC streams. */
  'udp-over-stream'?: boolean
}

export interface SudokuOptions extends Endpoint {
  /** Shared key for the Sudoku connection. */
  key: string
  /** Authenticated encryption method. */
  'aead-method'?: string
  /** Minimum packet padding setting. */
  'padding-min'?: number
  /** Maximum packet padding setting. */
  'padding-max'?: number
  /** Encoding table selected by the server. */
  'table-type'?: string
  /** Explicit encoding table. */
  'custom-table'?: string
  /** Additional encoding tables accepted by the peer. */
  'custom-tables'?: readonly string[]
}

export interface TrustTunnelOptions extends Endpoint, CertificateOptions {
  /** Account accepted by the server. */
  username?: string
  /** Password accepted by the server. */
  password?: string
  /** Server name used in the TLS handshake. */
  sni?: string
  /** Application protocols advertised during TLS negotiation. */
  alpn?: readonly string[]
  /** TLS client fingerprint advertised to the server. */
  'client-fingerprint'?: string
  /** Use QUIC as the tunnel transport. */
  quic?: boolean
  /** Permit UDP forwarding. */
  udp?: boolean
  /** Enable transport health checks. */
  'health-check'?: boolean
}

export interface TunnelDns<Upstream> {
  /** Resolve destination names through the tunnel. */
  'remote-dns-resolve'?: boolean
  /** Upstream resolvers used for remote DNS. */
  dns?: readonly Upstream[]
  /** Maximum tunnel packet size in bytes. */
  mtu?: number
  /** Permit UDP forwarding. */
  udp?: boolean
}

export interface MasqueOptions<Upstream = string> extends Endpoint, TunnelDns<Upstream> {
  /** Client private key. */
  'private-key': string
  /** Public key of the MASQUE peer. */
  'public-key': string
  /** URI used for the tunnel request. */
  uri?: string
  /** Server name used in the TLS handshake. */
  sni?: string
  /** Local IPv4 tunnel address. */
  ip?: string
  /** Local IPv6 tunnel address. */
  ipv6?: string
  /** Transport used to reach the tunnel endpoint. */
  network?: string
  /** Accept an unverified peer certificate. */
  'skip-cert-verify'?: boolean
}

export interface OpenVpnOptions<Upstream = string> extends Endpoint, TunnelDns<Upstream> {
  /** Certificate authority used to verify the VPN server. */
  ca: string
  /** Transport protocol used for the VPN connection. */
  proto?: string
  /** VPN device mode. */
  dev?: string
  /** Cipher used for the data channel. */
  cipher?: string
  /** Data ciphers offered to the peer. */
  'data-ciphers'?: readonly string[]
  /** Authentication digest. */
  auth?: string
  /** Client certificate. */
  cert?: string
  /** Client private key. */
  key?: string
  /** Account used to authenticate. */
  username?: string
  /** Password used to authenticate. */
  password?: string
  /** Shared key authenticating TLS control packets. */
  'tls-auth'?: string
  /** Key encrypting TLS control packets. */
  'tls-crypt'?: string
}

export interface TailscaleOptions extends DialOptions {
  /** Machine name registered with the control server. */
  hostname?: string
  /** Key used to join the tailnet. */
  'auth-key'?: string
  /** URL of the control server. */
  'control-url'?: string
  /** Directory storing the node identity and state. */
  'state-dir'?: string
  /** Register as an ephemeral node. */
  ephemeral?: boolean
  /** Accept subnet routes advertised by peers. */
  'accept-routes'?: boolean
  /** Exit node through which traffic should flow. */
  'exit-node'?: string
  /** Preserve LAN access when using an exit node. */
  'exit-node-allow-lan-access'?: boolean
  /** Permit UDP forwarding. */
  udp?: boolean
}

export interface ZeroTierOptions<Upstream = string> extends DialOptions, TunnelDns<Upstream> {
  /** ZeroTier network identifier to join. */
  network: string
  /** Directory storing the node identity and state. */
  'state-dir'?: string
  /** Secret node identity. */
  'identity-secret'?: string
  /** Custom root server definition. */
  planet?: string
  /** Primary UDP port for peer connections. */
  'primary-port'?: number
  /** Secondary UDP port for peer connections. */
  'secondary-port'?: number
}

export interface EasyTierOptions extends DialOptions {
  /** Name of the virtual network to join. */
  'network-name'?: string
  /** Shared secret for the virtual network. */
  'network-secret'?: string
  /** Hostname advertised to peers. */
  hostname?: string
  /** Local address on the virtual network. */
  ipv4?: string
  /** Request a virtual address automatically. */
  dhcp?: boolean
  /** Peer endpoints to contact. */
  peers?: readonly string[]
  /** Endpoints accepting peer connections. */
  listeners?: readonly string[]
  /** Nodes that can carry outbound traffic. */
  'exit-nodes'?: readonly string[]
  /** Directory storing overlay state. */
  'state-dir'?: string
  /** Permit UDP forwarding. */
  udp?: boolean
}

export interface ProtocolOptions<Upstream = string, Table = string> {
  ssr: ShadowsocksROptions
  snell: SnellOptions
  ssh: SshOptions
  mieru: MieruOptions
  'gost-relay': GostRelayOptions
  anytls: AnyTlsOptions
  hysteria: HysteriaOptions
  hysteria2: Hysteria2Options
  tuic: TuicOptions
  shadowquic: ShadowQuicOptions
  sudoku: SudokuOptions
  trusttunnel: TrustTunnelOptions
  masque: MasqueOptions<Upstream>
  openvpn: OpenVpnOptions<Upstream>
  tailscale: TailscaleOptions
  zerotier: ZeroTierOptions<Upstream>
  easytier: EasyTierOptions
  direct: DialOptions
  reject: DialOptions
  dns: DialOptions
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
