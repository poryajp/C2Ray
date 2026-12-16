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
  loopback_bypass?: boolean;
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
  source?: "xtls" | "patterniha" | "custom" | string;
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
  handshake_via?: string;
  nat64?: string;
  psiphon_mode?: string;
  available_regions?: string[];
  uptime_sec: number;
  last_error?: string;
}

export interface PsiphonStatus {
  installed: boolean;
  running: boolean;
  version: string;
  pid: number;
  mode?: "bridge" | "standalone" | string;
  listen_port: number;
  http_port?: number;
  active_profile_id: number;
  active_remark: string;
  stage?: string;
  egress_region?: string;
  connected_server?: string;
  tunnel_protocol?: string;
  tunnel_count?: number;
  available_regions?: string[];
  uptime_sec: number;
  last_error?: string;
}

export interface FirefoxVPNExitMismatch {
  chosen_country_code: string;
  chosen_country_name?: string;
  exit_country_code: string;
  exit_country_name?: string;
}

export interface FirefoxVPNDaemonNotice {
  kind: string;
  detail: string;
  hosts?: string[];
  count: number;
  last: string;
}

export interface FirefoxVPNConnectionTestResult {
  at: string;
  ok: boolean;
  error?: string;
  error_code?: string;
  target: string;
  http_status?: number;
  tunnel_ms: number;
  tls_ms: number;
  response_ms: number;
  first_byte_ms: number;
  total_ms: number;
  exit_ipv4?: string;
  exit_ipv6?: string;
  exit_country?: string;
  exit_city?: string;
  exit_network?: string;
  exit_error?: string;
}

export interface FirefoxVPNStatus {
  installed: boolean;
  running: boolean;
  daemon_only?: boolean;
  version: string;
  pid: number;
  listen_port: number;
  api_port: number;
  active_profile_id: number;
  active_remark: string;
  phase?: string;
  state_code?: string;
  state_message?: string;
  sleeping?: boolean;
  country_code?: string;
  country_name?: string;
  city_name?: string;
  selection?: string;
  selection_name?: string;
  selection_source?: string;
  upstream?: string;
  transport?: string;
  wake_error?: string;
  wake_error_code?: string;
  exit_ipv4?: string;
  exit_ipv6?: string;
  exit_country_code?: string;
  exit_country_name?: string;
  exit_city?: string;
  exit_network?: string;
  exit_mismatch?: FirefoxVPNExitMismatch;
  active_account_email?: string;
  active_account_status?: string;
  active_account_used_pct?: number;
  active_account_remaining_bytes?: number;
  active_account_limit_bytes?: number;
  active_account_unlimited?: boolean;
  accounts_total: number;
  accounts_ready: number;
  warp_available: boolean;
  warp_active: boolean;
  warp_ready: boolean;
  warp_only: boolean;
  notices?: FirefoxVPNDaemonNotice[];
  last_test?: FirefoxVPNConnectionTestResult;
  uptime_sec: number;
  last_error?: string;
}

export interface FirefoxVPNAccountUsage {
  unlimited: boolean;
  limit_bytes: number;
  remaining_bytes: number;
  reset_at?: string;
  checked_at?: string;
}

export interface FirefoxVPNAccount {
  id: string;
  name: string;
  email: string;
  position: number;
  enabled: boolean;
  active: boolean;
  status: string;
  reason?: string;
  reason_code?: string;
  reason_detail?: string;
  retry_at?: string;
  added_at: string;
  usage?: FirefoxVPNAccountUsage;
  used_percent: number;
  has_password: boolean;
  device_registered: boolean;
}

export interface FirefoxVPNSignInView {
  id: string;
  email: string;
  step: string;
  message: string;
  error?: string;
  error_code?: string;
  password_accepted?: boolean;
  captcha?: string;
  account_id?: string;
  updated: string;
}

export interface FirefoxVPNBackupAccountPreview {
  email: string;
  has_password: boolean;
  exists: boolean;
}

export interface FirefoxVPNBackupInspectResult {
  info: Record<string, unknown>;
  accounts: FirefoxVPNBackupAccountPreview[];
}

export interface FirefoxVPNBackupImportResult {
  added: number;
  updated: number;
}

export interface FirefoxVPNLocation {
  code: string;
  name: string;
  city?: string;
  server?: string;
  recommended: boolean;
  ping_ms?: number;
  ping_error?: string;
  cached?: boolean;
}

export interface FirefoxVPNLocationsResponse {
  locations: FirefoxVPNLocation[];
  pinged_at?: string;
  firefox_version?: string;
}

export interface FirefoxVPNLocationPingResult {
  locations: FirefoxVPNLocation[];
  pinged_at?: string;
  target?: string;
}

export interface FirefoxVPNPingStreamEvent {
  type: "start" | "ping" | "result" | "error" | string;
  codes?: string[];
  location?: FirefoxVPNLocation;
  result?: FirefoxVPNLocationPingResult;
  error?: string;
}

export interface FirefoxVPNRelayTestStep {
  stage: string;
  status: string;
  code?: string;
  detail: string;
  elapsed_ms: number;
}

export interface FirefoxVPNRelayTestResult {
  ok: boolean;
  host: string;
  total_ms: number;
  steps: FirefoxVPNRelayTestStep[];
}

export interface FirefoxVPNRelayStreamEvent {
  type: "step" | "result" | string;
  step?: FirefoxVPNRelayTestStep;
  result?: FirefoxVPNRelayTestResult;
}

export interface FirefoxVPNDNSTestHost {
  host: string;
  role: string;
  addrs?: string[];
  source?: string;
  ms: number;
  error?: string;
  system_addrs?: string[];
  system_ms: number;
  system_error?: string;
  differs: boolean;
  filtered: boolean;
}

export interface FirefoxVPNDNSTestResponse {
  servers: string[];
  results: FirefoxVPNDNSTestHost[];
}

export interface FirefoxVPNWarpDetails {
  available: boolean;
  only: boolean;
  on: boolean;
  active: boolean;
  ready: boolean;
  starting?: boolean;
  gateway?: string;
  exit?: string;
  colo?: string;
  colo_city?: string;
  latency?: string;
  network?: string;
  network_country?: string;
  lines?: string[];
}

export interface FirefoxVPNWarpTestResult {
  ok: boolean;
  ms?: number;
  ip?: string;
  colo?: string;
  colo_city?: string;
  country?: string;
  error?: string;
}

export interface FirefoxVPNEdgeResult {
  ip: string;
  ms: number;
}

export interface FirefoxVPNEdgesResponse {
  scanned_at?: string;
  edges: FirefoxVPNEdgeResult[];
}

export interface FirefoxVPNProfileConfig {
  account_id?: string;
  selection_mode?: "fastest" | "recommended" | "country" | "server" | string;
  country?: string;
  server?: string;
  transport?: "h2" | "h3" | "h1" | string;
  ip_version?: "auto" | "dual" | "ipv4" | "ipv6" | "ipv6_first" | string;
  upstream_connections?: number;
  max_connections?: number;
  idle_sleep?: string;
  hello_split?: string;
  shared_relay_enabled?: boolean;
  api_relay_enabled?: boolean;
  api_relay?: string;
  api_relay_ech?: "off" | "on" | "require" | string;
  api_relay_ech_config?: string;
  guardian_endpoint?: string;
  edge?: string;
  warp_enabled?: boolean;
  warp_always?: boolean;
  warp_only?: boolean;
  dns_servers?: string[];
  dns_fallback_to_system?: boolean;
}

export interface PsiphonProfileConfig {
  run_mode?: "bridge" | "standalone" | string;
  region?: string;
  mode?: "auto" | "cdn" | "direct" | string;
  limit_protocols?: string[];
  cdn_sets?: string[];
  cdn_ips?: string;
  cdn_sni?: string;
  use_builtin_cdn_spec?: boolean;
  disable_tactics?: boolean;
  ready_timeout_secs?: number;
  server_entries?: string;
  server_list_url?: string;
  propagation_channel_id?: string;
  sponsor_id?: string;
  custom_config_json?: string;
}

export interface HysteriaStatus {
  installed: boolean;
  running: boolean;
  version: string;
  pid: number;
  mode?: "bridge" | "standalone" | string;
  listen_port: number;
  http_port?: number;
  active_profile_id: number;
  active_remark: string;
  server?: string;
  stage?: string;
  udp_enabled?: boolean;
  uptime_sec: number;
  last_error?: string;
}

export type DNSTunnelEngineId = "cottendns" | "masterdns" | "stormdns" | "soar";

export interface DNSTunnelEngineInfo {
  engine: DNSTunnelEngineId | string;
  installed: boolean;
  native: boolean;
  version: string;
  bin_path?: string;
}

export interface DNSTunnelPathStat {
  resolver: string;
  transport: string;
  verified: boolean;
  suspended: boolean;
  rtt_ms: number;
  loss_rate: number;
  qname_budget?: number;
  cwnd?: number;
}

export interface DNSTunnelStatus {
  running: boolean;
  active_engine?: string;
  active_mode?: string;
  pid?: number;
  listen_port: number;
  active_profile_id: number;
  active_remark?: string;
  stage: string;
  readiness_pct: number;
  healthy_paths: number;
  total_paths: number;
  paths?: DNSTunnelPathStat[];
  uptime_sec: number;
  last_error?: string;
  engines: Record<string, DNSTunnelEngineInfo>;
}

export interface MasterStormConfig {
  balancing_strategy?: number;
  upload_dup_count?: number;
  download_dup_count?: number;
  upload_setup_dup_count?: number;
  download_setup_dup_count?: number;
  arq_window_size?: number;
  ping_watchdog_sec?: number;
  local_dns_enabled?: boolean;
  recheck_inactive?: boolean;
  auto_disable_timeout?: boolean;
}

export interface CottenDNSConfig {
  tunnel_mode?: "legacy" | "cottenmax" | string;
  config_preset?: "default" | "speed" | "survival" | "tcp-survival" | "master-storm" | string;
  transport_mode?: "preset" | "auto" | "udp" | "tcp" | "dot" | "doh" | string;
  delivery_mode?: string;
  qname_mode?: string;
  ip_mode?: "preset" | "auto" | "dual" | "ipv4" | "ipv6" | string;
  query_rate_limit?: string;
  query_rate_scope?: "total" | "resolver" | "domain" | string;
  query_rate_burst?: number;
  query_timing_jitter?: number;
  tls_server_name?: string;
  tls_pin?: string;
  tls_insecure_skip_verify?: boolean;
  dot_port?: number;
  doh_port?: number;
  doh_path?: string;
}

export interface CottenMaxConfig {
  traffic_profile?: "full" | "low" | string;
  low_reduction_pct?: number;
  fec_download_enabled?: boolean;
  fec_data_shards?: number;
  fec_parity_shards?: number;
  dns_padding_block_size?: number;
  qname_label_jitter?: boolean;
  qname_loss_guard?: boolean;
  hold_ms?: number;
  max_inflight?: number;
  discovery_enabled?: boolean;
  discovery_country?: string;
  discovery_want?: number;
  discovery_concurrency?: number;
  discovery_pace_ms?: number;
  discovery_sample_ranges?: number;
}

export interface SoarConfig {
  preset?: "default" | "conservative" | "fast" | string;
  transport?: "auto" | "on" | "only" | "off" | string;
  discovery?: boolean;
  country?: string;
  discovery_want?: number;
  discovery_concurrency?: number;
  discovery_pace_ms?: number;
  sample_ranges?: number;
  safe_qname?: number;
  max_qname?: number;
  max_answer?: number;
  hold_ms?: number;
  max_inflight?: number;
  max_path_window?: number;
  max_streams?: number;
  stream_window_kib?: number;
  send_buffer_kib?: number;
  session_idle_seconds?: number;
  dial_timeout_seconds?: number;
}

export interface DNSTunnelProfileConfig {
  engine: DNSTunnelEngineId | string;
  domains?: string[];
  standby_domains?: string[];
  encryption_key?: string;
  encryption_method?: number;
  resolver_profile_id?: number | null;
  resolvers?: string[];
  startup_mode?: "resolvers" | "logs" | string;
  log_based_verify?: boolean;
  traffic_warmup?: boolean;
  master_storm?: MasterStormConfig;
  cotten?: CottenDNSConfig;
  cotten_max?: CottenMaxConfig;
  soar?: SoarConfig;
  raw_toml_overrides?: string;
}

export interface DNSTunnelPreviewResponse {
  config: string;
  resolvers: string;
  format: "toml" | "json" | string;
  warnings: string[];
}

export interface DNSResolverProfile {
  id: number;
  name: string;
  description: string;
  source: string;
  resolvers: string[];
  resolver_count: number;
  created_at: string;
  updated_at: string;
}

export interface KevinNetStatus {
  exists: boolean;
  count: number;
  updated_at?: string;
  path: string;
  sources: string[];
}

export interface DNSTunnelScanRequest {
  mode: "quick" | "verify";
  engine?: string;
  profile_id?: number;
  profile?: Partial<Profile>;
  resolver_profile_id?: number | null;
  resolvers?: string[];
  raw_text?: string;
  use_kevinnet?: boolean;
  transport?: "udp" | "tcp" | "auto";
  concurrency?: number;
  timeout_ms?: number;
  max_results?: number;
  pre_filter?: boolean;
}

export interface DNSTunnelScanResultItem {
  resolver: string;
  transport: string;
  rtt_ms: number;
  verified: boolean;
  stage: string;
  mtu?: number;
  error?: string;
}

export interface DNSTunnelAutoTune {
  summary: string;
  suggested_preset: string;
  suggested_transport: string;
  suggested_max_inflight: number;
  suggested_max_qname: number;
  suggested_fec: boolean;
  avg_rtt_ms: number;
  success_rate_pct: number;
}

export interface DNSTunnelScanEvent {
  running: boolean;
  done: boolean;
  cancelled: boolean;
  mode: string;
  engine?: string;
  stage: string;
  tested: number;
  total: number;
  valid: number;
  rejected: number;
  current?: string;
  item?: DNSTunnelScanResultItem;
  results?: DNSTunnelScanResultItem[];
  auto_tune?: DNSTunnelAutoTune;
  error?: string;
}

export interface HysteriaRealmConfig {
  stun_servers?: string[];
  stun_timeout?: string;
  punch_timeout?: string;
  insecure?: boolean;
  ip_mode?: string;
  port_mapping_enabled?: boolean;
  port_mapping_timeout?: string;
  port_mapping_lifetime?: string;
}

export interface HysteriaMimicConfig {
  enabled?: boolean;
  interface?: string;
  xdp_mode?: string;
  path?: string;
  extra_args?: string[];
}

export interface HysteriaForwardEntry {
  listen: string;
  remote: string;
  timeout?: string;
}

export interface HysteriaTUNConfig {
  enabled?: boolean;
  name?: string;
  mtu?: number;
  timeout?: string;
  ipv4?: string;
  ipv6?: string;
  route_ipv4?: string[];
  route_ipv6?: string[];
  route_ipv4_exclude?: string[];
  route_ipv6_exclude?: string[];
}

export interface HysteriaProfileConfig {
  run_mode?: "bridge" | "standalone" | string;
  server_override?: string;
  fast_open?: boolean;
  lazy?: boolean;
  min_hop_interval?: string;
  max_hop_interval?: string;
  gecko_min_packet_size?: number;
  gecko_max_packet_size?: number;
  ca_path?: string;
  ca_pem?: string;
  client_cert_path?: string;
  client_cert_pem?: string;
  client_key_path?: string;
  client_key_pem?: string;
  init_stream_receive_window?: number;
  max_stream_receive_window?: number;
  init_conn_receive_window?: number;
  max_conn_receive_window?: number;
  max_idle_timeout_str?: string;
  keep_alive_period_str?: string;
  disable_chrome_parrot?: boolean;
  bind_interface?: string;
  firewall_mark?: number;
  fd_control_unix_socket?: string;
  bbr_profile?: string;
  bandwidth_up?: string;
  bandwidth_down?: string;
  disable_loss_compensation?: boolean;
  realm?: HysteriaRealmConfig;
  mimic?: HysteriaMimicConfig;
  socks5_disable_udp?: boolean;
  http_realm?: string;
  tcp_forwarding?: HysteriaForwardEntry[];
  udp_forwarding?: HysteriaForwardEntry[];
  tcp_tproxy_listen?: string;
  udp_tproxy_listen?: string;
  udp_tproxy_timeout?: string;
  tcp_redirect_listen?: string;
  tun?: HysteriaTUNConfig;
  use_custom_yaml?: boolean;
  custom_yaml?: string;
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

export interface SNISpoofPortResult {
  port: number;
  open: boolean;
  latency_ms?: number;
}

export interface SNISpoofIPCheckResult {
  matched: boolean;
  detected_ip?: string;
}

export interface SNISpoofTargetResult {
  target: string;
  ip: string;
  status: "ok" | "fail" | "filtered" | "error" | string;
  latency_ms?: number;
  tcp_ms?: number;
  tls_ms?: number;
  port_results?: SNISpoofPortResult[];
  ip_check?: SNISpoofIPCheckResult;
  error?: string;
}

export interface SNISpoofScanRequest {
  targets?: string[];
  raw_targets?: string;
  ports?: number[];
  timeout_sec?: number;
  retries?: number;
  concurrency?: number;
  enable_ip_check?: boolean;
  manual_ip?: string;
}

export interface SNISpoofScanEvent {
  running: boolean;
  done: boolean;
  cancelled: boolean;
  stage: string;
  user_public_ip?: string;
  completed_targets: number;
  total_targets: number;
  spoof_likely_open: boolean;
  latest?: SNISpoofTargetResult;
  results?: SNISpoofTargetResult[];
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
  insecure?: boolean;
  use_proxy?: boolean;
}

export interface AetherProfileConfig {
  protocol?: string;
  transport?: string;
  handshake_via?: string;
  nat64?: string;
  opener?: string;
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
  insecure?: boolean;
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
  route_block?: string;
  route_direct?: string;
  psiphon_mode?: "off" | "chain" | "reverse" | "only" | string;
  psiphon?: PsiphonProfileConfig;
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
  task: "core" | "geo" | "aether" | "psiphon" | "hysteria" | "firefoxvpn" | string;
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
  hy_core?: "xray" | "hysteria" | string;
  hysteria?: HysteriaProfileConfig;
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
  dial_mode?: string;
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
  dnstunnel?: DNSTunnelProfileConfig;
  psiphon?: PsiphonProfileConfig;
  firefoxvpn?: FirefoxVPNProfileConfig;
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
  psiphon_listen_port?: number;
  hysteria_listen_port?: number;
  dnstunnel_listen_port?: number;
  firefoxvpn_listen_port?: number;
  hysteria_default_core?: "xray" | "hysteria" | string;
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
  psiphon?: PsiphonStatus;
  hysteria?: HysteriaStatus;
  dnstunnel?: DNSTunnelStatus;
  firefoxvpn?: FirefoxVPNStatus;
  snispoof_proxy?: SNISpoofProxyStatus;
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
  single?: boolean;
  profile_id?: number;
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
  | "snispoof"
  | "connections"
  | "logs"
  | "settings";

export interface SNISpoofProxyCapabilities {
  supported: boolean;
  os: string;
  arch: string;
  backend: string;
  admin_privileges: boolean;
  net_raw: boolean;
  driver_ready: boolean;
  firewall_ready: boolean;
  can_install_driver: boolean;
  can_elevate: boolean;
  driver_dir?: string;
  driver_version?: string;
  reason?: string;
  hints?: string[];
}

export interface SNISpoofProxyStats {
  active_conns: number;
  total_conns: number;
  success_conns: number;
  error_conns: number;
  bytes_up: number;
  bytes_down: number;
}

export interface SNISpoofProxyRotatorEntry {
  Name: string;
  Weight: number;
  Successes: number;
  Failures: number;
  ConsecutiveFails: number;
  OnCooldown: boolean;
}

export interface SNISpoofProxyStatus {
  running: boolean;
  starting: boolean;
  listen: string;
  target: string;
  drop_mode: string;
  active_spec: string;
  uptime_sec: number;
  last_error?: string;
  stats: SNISpoofProxyStats;
  rotator?: SNISpoofProxyRotatorEntry[];
  probe_running: boolean;
  scan_running: boolean;
  config_path: string;
  capabilities: SNISpoofProxyCapabilities;
}

export interface SNISpoofProxyConfig {
  listen: string;
  target?: string;
  fallback?: string;
  destinations?: Record<string, string>;
  dns: {
    enabled: boolean;
    timeout_ms: number;
  };
  spoof: {
    drop_mode: string;
    rotate_pool?: string[];
    settle_min_ms: number;
    settle_max_ms: number;
    d222_split_mode?: string;
    ttl: number;
    ttl_min: number;
    ttl_max: number;
    payload_mode: string;
    payload_pool?: string[];
    hex_payload: string;
    sni_pool: string[];
    inject_delay_min_ms: number;
    inject_delay_max_ms: number;
    randomize_padding: boolean;
    max_extra_pad: number;
    ip_id_delta_range: number;
    probe_target_sni: string;
    queue_num?: number;
  };
  timeout_ms: number;
  log: {
    level: string;
    json: boolean;
  };
}

export interface SNISpoofProxyMeta {
  default_rotate_pool: string[];
  default_rotate_ttl_pool: string[];
  default_scan_candidates: string[];
  verified_speedtest_snis: string[];
  payload_modes: string[];
  d222_split_modes: string[];
  probe_suites: string[];
}

export interface SNISpoofProxyLogEntry {
  seq: number;
  time: string;
  level: string;
  msg: string;
  attrs?: Record<string, unknown>;
}

export interface SNISpoofProxyProbeResult {
  Strategy: string;
  HandshakeOK: boolean;
  HostnameOK: boolean;
  PeerCN?: string;
  OutPackets: number;
  DataACKSeen: boolean;
  ServerHelloSeen: boolean;
  ServerHelloTTL: number;
  SIDMatch: string;
  SNIPos?: string;
  TLSAlertSeen: boolean;
  DPIReset: boolean;
  RSTTTL: number;
  SYNACKTTL: number;
  ICMPInfo?: string;
  LatencyMs: number;
  Err?: string;
}

export interface SNISpoofProxyProbeDoneEvent {
  results: SNISpoofProxyProbeResult[];
  winners: string[];
  error?: string;
}

export interface SNISpoofProxyScanResult {
  SNI: string;
  TargetIP: string;
  Verdict: string;
  HTTPCode: number;
  BytesRead: number;
  WantBytes: number;
  TTFBMs: number;
  TotalMs: number;
  EffMbps: number;
  StreamMbps: number;
  UpOK: boolean;
  UpBytes: number;
  UpMbps: number;
  UpMs: number;
  Err?: string;
}

export interface SNISpoofProxyScanRowEvent {
  index: number;
  total: number;
  result: SNISpoofProxyScanResult;
}

export interface SNISpoofProxyScanDoneEvent {
  passed: string[];
  passed_pairs: Array<{ sni: string; target_ip: string }>;
  error?: string;
}
