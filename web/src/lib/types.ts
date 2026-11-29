export interface VersionInfo {
  version: string;
  commit: string;
  build_date: string;
  go_version: string;
  os: string;
  arch: string;
}

export interface HealthResponse {
  status: string;
  db?: string;
  uptime_sec?: number;
  started_at?: string;
  version?: VersionInfo;
}

export interface AuthStatusResponse {
  configured: boolean;
  authenticated: boolean;
  setup_token_required?: boolean;
  lockout_sec?: number;
}

export interface TrafficSample {
  uplink_bps: number;
  downlink_bps: number;
  total_uplink: number;
  total_downlink: number;
  active_profile_id: number;
}

export interface CoreStatus {
  installed: boolean;
  running: boolean;
  version: string;
  pid: number;
  active_profile_id: number;
  active_remark: string;
  uptime_sec: number;
  last_error?: string;
  traffic: TrafficSample;
}

export interface AetherStatus {
  installed: boolean;
  running: boolean;
  version: string;
  pid: number;
  listen_port: number;
  active_profile_id: number;
  active_remark: string;
  protocol?: string;
  stage?: string;
  endpoint?: string;
  inner_endpoint?: string;
  exit_country?: string;
  uptime_sec: number;
  last_error?: string;
}

export interface AetherKeyStatus {
  file: string;
  label: string;
  protocol: string;
  exists: boolean;
  device_id?: string;
  ipv4?: string;
  ipv6?: string;
  updated_at?: string;
}

export interface AetherScanResult {
  endpoint: string;
  inner_endpoint?: string;
  exit_country?: string;
  protocol: string;
  duration_ms: number;
}

export interface AetherScanEvent {
  running: boolean;
  done: boolean;
  cancelled: boolean;
  line?: string;
  result?: AetherScanResult;
  error?: string;
}

export interface AetherRegisterRequest {
  kind: string;
  api_address?: string;
  api_sni?: string;
  api_host?: string;
  fragment?: boolean;
  fragment_size?: string;
  fragment_delay?: string;
  ech?: boolean;
  ech_dns?: string;
  ech_domain?: string;
  fingerprint?: string;
  use_proxy?: boolean;
}

export interface AetherProfileConfig {
  protocol?: string;
  transport?: string;
  no_quic_v2?: boolean;
  scan_mode?: string;
  noize?: string;
  ip_version?: string;
  quick_reconnect?: boolean;
  outer_endpoint?: string;
  inner_endpoint?: string;
  h2_peer?: string;
  masque_sni?: string;
  tls_verify?: boolean;
  fingerprint?: string;
  fragment?: boolean;
  fragment_size?: string;
  fragment_delay?: string;
  ech?: boolean;
  ech_config?: string;
  ech_dns?: string;
  ech_domain?: string;
  dns?: string;
  exit_loc?: string;
  exit_loc_secs?: number;
  keepalive?: number;
  no_profile_retry?: boolean;
  no_data_check?: boolean;
  validate_secs?: number;
  startup_secs?: number;
  reconnect_secs?: number;
  perf?: string;
  team?: string;
  access_client_id?: string;
  access_client_secret?: string;
  access_token?: string;
  gateway?: boolean;
  api_address?: string;
  api_sni?: string;
  api_host?: string;
  custom_args?: string;
}

export interface GeoFileStatus {
  exists: boolean;
  size: number;
  updated_at?: string;
}

export interface GeoStatus {
  geoip: GeoFileStatus;
  geosite: GeoFileStatus;
}

export interface ReleaseInfo {
  tag_name: string;
  name: string;
  prerelease: boolean;
  published_at: string;
  asset_name: string;
  asset_url: string;
  digest_url?: string;
  asset_size: number;
}

export interface LogEntry {
  timestamp: string;
  source: string;
  level: string;
  message: string;
}

export interface DownloadProgress {
  task: "core" | "geo" | "aether" | string;
  stage: "resolving" | "downloading" | "verifying" | "extracting" | "done" | "error" | string;
  filename: string;
  file_index: number;
  file_count: number;
  downloaded_bytes: number;
  total_bytes: number;
  percent: number;
  file_percent: number;
  speed_bps: number;
  message?: string;
}

export interface ProfileSettings {
  uuid?: string;
  password?: string;
  username?: string;
  method?: string;
  encryption?: string;
  flow?: string;
  testpre?: number;
  testseed?: number[];
  alter_id?: number;
  security?: string;
  uot?: boolean;
  uot_version?: number;
  obfs?: string;
  obfs_password?: string;
  up_mbps?: number;
  down_mbps?: number;
  hy_congestion?: string;
  hy_udp_idle_timeout?: number;
  hy_max_idle_timeout?: number;
  hy_keep_alive_period?: number;
  hy_disable_pmtu?: boolean;
  hy_udphop_ports?: string;
  hy_udphop_interval?: string;
  tls?: string;
  sni?: string;
  fingerprint?: string;
  tls_min_version?: string;
  tls_max_version?: string;
  public_key?: string;
  short_id?: string;
  spider_x?: string;
  mldsa65_verify?: string;
  alpn?: string[];
  allow_insecure?: boolean;
  ech_config_list?: string;
  ech_force_query?: string;
  verify_peer_cert_by_name?: string;
  pinned_peer_cert_sha256?: string;
  network?: string;
  host?: string;
  path?: string;
  mode?: string;
  service_name?: string;
  authority?: string;
  grpc_idle_timeout?: number;
  grpc_health_check_timeout?: number;
  grpc_permit_without_stream?: boolean;
  grpc_initial_windows_size?: number;
  grpc_user_agent?: string;
  header_type?: string;
  seed?: string;
  kcp_mtu?: number;
  kcp_tti?: number;
  kcp_uplink?: number;
  kcp_downlink?: number;
  kcp_congestion?: boolean;
  kcp_cwnd_multiplier?: number;
  kcp_max_sending_window?: number;
  ws_heartbeat?: number;
  xhttp_no_grpc_header?: boolean;
  xhttp_no_sse_header?: boolean;
  xhttp_padding_bytes?: string;
  xhttp_sc_max_each_post_bytes?: string;
  xhttp_sc_min_posts_interval_ms?: string;
  extra_json?: string;
  xhttp_raw_json?: string;
  finalmask_json?: string;
  sockopt_json?: string;
  send_through?: string;
  target_strategy?: string;
  dialer_proxy_id?: number | null;
  wg_secret_key?: string;
  wg_public_key?: string;
  wg_preshared_key?: string;
  wg_address?: string[];
  wg_allowed_ips?: string[];
  wg_keep_alive?: number;
  wg_mtu?: number;
  wg_reserved?: number[];
  wg_no_kernel_tun?: boolean;
  wg_remote_dns?: string[];
  wg_domain_strategy?: string;
  aether?: AetherProfileConfig;
  custom_json?: string;
}

export interface TestResult {
  profile_id: number;
  tcping_ms?: number;
  delay_ms?: number;
  speed_mbps?: number;
  exit_ip?: string;
  exit_country?: string;
  error?: string;
  tcping_error?: string;
  delay_error?: string;
  speed_error?: string;
  tested_at: string;
}

export interface Profile {
  id: number;
  subscription_id?: number | null;
  remark: string;
  protocol: string;
  address: string;
  port: number;
  network: string;
  security: string;
  settings: ProfileSettings;
  share_link: string;
  is_custom: boolean;
  is_active: boolean;
  sort_order: number;
  created_at: string;
  updated_at: string;
  test_result?: TestResult;
}

export interface Subscription {
  id: number;
  name: string;
  url: string;
  user_agent: string;
  update_interval_min: number;
  filter_regex: string;
  exclude_regex: string;
  use_proxy: boolean;
  upload_used: number;
  download_used: number;
  total_bytes: number;
  expire_at?: string | null;
  last_updated_at?: string | null;
  sort_order: number;
  created_at: string;
  profile_count: number;
}

export interface InboundSettings {
  socks_port: number;
  socks_udp: boolean;
  socks_auth: boolean;
  socks_username: string;
  socks_password: string;
  socks_udp_address: string;
  http_port: number;
  allow_lan: boolean;
  sniffing_enabled: boolean;
  sniffing_route_only: boolean;
}

export interface GeoSettings {
  source: string;
  geoip_url: string;
  geosite_url: string;
  auto_update_hours: number;
}

export interface TestSettings {
  real_delay_url: string;
  speed_test_url: string;
  timeout_sec: number;
  speed_timeout_sec: number;
  delay_concurrency: number;
  speed_concurrency: number;
}

export interface RoutingSettings {
  mode: string;
  domain_strategy: string;
}

export interface CoreSettings {
  log_level: string;
  auto_restart: boolean;
  access_log_stream?: boolean;
  aether_listen_port?: number;
  hysteria_up_mbps?: number;
  hysteria_down_mbps?: number;
}

export interface FragmentSettings {
  enabled: boolean;
  packets: string;
  length: string;
  interval: string;
}

export interface MuxSettings {
  enabled: boolean;
  concurrency: number;
  xudp_concurrency: number;
  xudp_proxy_udp443: string;
}

export interface DNSSettings {
  remote_servers: string[];
  direct_servers: string[];
  query_strategy: string;
  hosts?: Record<string, string>;
  fakedns?: boolean;
  fakedns_pool?: string;
}

export interface FailoverSettings {
  enabled: boolean;
  interval_sec: number;
  fail_threshold: number;
  cooldown_sec: number;
}

export interface TUNSettings {
  enabled: boolean;
  interface_name: string;
  address: string;
  mtu: number;
  auto_route: boolean;
  strict_route: boolean;
  so_mark: number;
  route_table: number;
  dns_hijack: boolean;
  stack: string;
  wfp_block_leak?: boolean;
  enable_ipv6?: boolean;
}

export interface AppSettings {
  inbounds: InboundSettings;
  geo: GeoSettings;
  test: TestSettings;
  routing: RoutingSettings;
  core: CoreSettings;
  fragment: FragmentSettings;
  mux: MuxSettings;
  dns: DNSSettings;
  failover: FailoverSettings;
  tun: TUNSettings;
}

export interface TUNCapabilities {
  supported: boolean;
  os: string;
  tun_device: boolean;
  net_admin: boolean;
  ip_command: boolean;
  admin_privileges?: boolean;
  driver_ready?: boolean;
  tools_ready?: boolean;
  xray_version_ok?: boolean;
  can_install_driver?: boolean;
  can_elevate?: boolean;
  reason?: string;
}

export interface TUNStatusResponse {
  capabilities: TUNCapabilities;
  active: boolean;
  settings: TUNSettings;
  path?: string;
}

export interface APIToken {
  id: number;
  name: string;
  prefix: string;
  last_used_at?: string | null;
  created_at: string;
}

export interface BootstrapResponse {
  version: VersionInfo;
  data_dir: string;
  settings: AppSettings;
  core: CoreStatus;
  aether?: AetherStatus;
  geo: GeoStatus;
  auth: {
    configured: boolean;
    required: boolean;
  };
  client_is_public?: boolean;
  phase: number;
}

export interface RoutingRule {
  id: number;
  name: string;
  enabled: boolean;
  outbound_tag: "proxy" | "direct" | "block" | string;
  domains: string[];
  ips: string[];
  ports: string;
  network: string;
  protocols: string[];
  sort_order: number;
}

export interface BalancerGroup {
  id: number;
  name: string;
  strategy: "leastPing" | "leastLoad" | "random" | "roundRobin" | string;
  fallback_profile_id?: number | null;
  member_ids: number[];
  created_at: string;
}

export type TestMode = "tcping" | "delay" | "speed";

export interface TestProgressEvent {
  job_id: string;
  mode: TestMode;
  completed: number;
  total: number;
  done: boolean;
  cancelled: boolean;
  live?: boolean;
  cleared_ids?: number[];
  result?: TestResult;
}

export interface TestJobStatus {
  running: boolean;
  job_id?: string;
  mode?: TestMode;
  completed: number;
  total: number;
}

export interface ExitIPResult {
  ip: string;
  country: string;
  country_code: string;
  isp: string;
  latency_ms: number;
}

export interface FailoverEvent {
  from_profile_id: number;
  to_profile_id: number;
  to_remark: string;
  reason: string;
  timestamp: string;
}

export interface DailyTraffic {
  day: string;
  profile_id: number;
  uplink_bytes: number;
  downlink_bytes: number;
}

export interface ExtraInbound {
  id: number;
  tag: string;
  remark: string;
  enabled: boolean;
  protocol: "socks" | "http" | "dokodemo-door" | string;
  listen: string;
  port: number;
  udp: boolean;
  sniffing: boolean;
  tproxy?: "" | "tproxy" | "redirect" | string;
  username?: string;
  password?: string;
  target_profile_id?: number | null;
  created_at: string;
}

export interface RoutingSet {
  id: number;
  name: string;
  mode: string;
  domain_strategy: string;
  rules: RoutingRule[];
  created_at: string;
}

export interface RouteTestResult {
  target: string;
  outbound_tag: string;
  matched_rule: string;
  reason: string;
  mode: string;
  geo_loaded: boolean;
}

export interface ConnectionEntry {
  id: number;
  timestamp: string;
  source: string;
  network: string;
  destination: string;
  inbound: string;
  outbound: string;
}

export type NavSection =
  | "servers"
  | "subscriptions"
  | "routing"
  | "core"
  | "connections"
  | "logs"
  | "settings";
