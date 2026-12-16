import type {
  APIToken,
  AetherKeyStatus,
  AetherRegisterRequest,
  AetherScanResult,
  AetherStatus,
  AppSettings,
  AuthStatusResponse,
  BalancerGroup,
  BootstrapResponse,
  ConnectionEntry,
  CoreStatus,
  DNSResolverProfile,
  DNSTunnelPreviewResponse,
  DNSTunnelScanEvent,
  DNSTunnelScanRequest,
  DNSTunnelStatus,
  DailyTraffic,
  KevinNetStatus,
  ExitIPResult,
  ExtraInbound,
  FirefoxVPNAccount,
  FirefoxVPNBackupImportResult,
  FirefoxVPNBackupInspectResult,
  FirefoxVPNConnectionTestResult,
  FirefoxVPNDNSTestResponse,
  FirefoxVPNEdgesResponse,
  FirefoxVPNLocationPingResult,
  FirefoxVPNLocationsResponse,
  FirefoxVPNRelayTestResult,
  FirefoxVPNSignInView,
  FirefoxVPNStatus,
  FirefoxVPNWarpDetails,
  FirefoxVPNWarpTestResult,
  GeoStatus,
  SNISpoofProxyCapabilities,
  SNISpoofProxyConfig,
  SNISpoofProxyLogEntry,
  SNISpoofProxyMeta,
  SNISpoofProxyStatus,
  HealthResponse,
  HysteriaStatus,
  LogEntry,
  Profile,
  PsiphonStatus,
  ReleaseInfo,
  RouteTestResult,
  RoutingRule,
  RoutingSet,
  SNISpoofScanEvent,
  SNISpoofScanRequest,
  Subscription,
  TUNStatusResponse,
  TestJobStatus,
  TestMode,
} from "./types";

export class UnauthorizedError extends Error {
  constructor(message = "unauthorized") {
    super(message);
    this.name = "UnauthorizedError";
  }
}

export class RateLimitError extends Error {
  retryAfterSec: number;

  constructor(message: string, retryAfterSec: number) {
    super(message);
    this.name = "RateLimitError";
    this.retryAfterSec = retryAfterSec;
  }
}

let onUnauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(fn: (() => void) | null) {
  onUnauthorizedHandler = fn;
}

function parseRetryAfterSec(data: Record<string, unknown>, res: Response): number {
  if (typeof data.retry_after_sec === "number" && Number.isFinite(data.retry_after_sec) && data.retry_after_sec > 0) {
    return Math.ceil(data.retry_after_sec);
  }
  const hdr = res.headers.get("Retry-After");
  if (hdr) {
    const parsed = Number.parseInt(hdr, 10);
    if (Number.isFinite(parsed) && parsed > 0) {
      return parsed;
    }
  }
  return 0;
}

async function request<T>(
  url: string,
  init: RequestInit = {},
): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(url, { ...init, headers, credentials: "same-origin" });
  const text = await res.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      // Non-JSON error response
    }
  }

  const retryAfterSec = parseRetryAfterSec(data, res);

  if (res.status === 429) {
    throw new RateLimitError(
      (data.error as string) || "Too many failed attempts",
      retryAfterSec > 0 ? retryAfterSec : 60,
    );
  }
  if (res.status === 401) {
    if (onUnauthorizedHandler && !url.includes("/auth/")) {
      onUnauthorizedHandler();
    }
    if (url.includes("/auth/") && retryAfterSec > 0) {
      throw new RateLimitError((data.error as string) || "unauthorized", retryAfterSec);
    }
    throw new UnauthorizedError((data.error as string) || "unauthorized");
  }
  if (!res.ok) {
    if (url.includes("/auth/") && retryAfterSec > 0) {
      throw new RateLimitError((data.error as string) || `HTTP ${res.status}`, retryAfterSec);
    }
    throw new Error((data.error as string) || `HTTP ${res.status}`);
  }
  return data as T;
}

// Health & Auth
export const getHealth = (signal?: AbortSignal) =>
  request<HealthResponse>("/api/v1/health", { signal });

export const getAuthStatus = (signal?: AbortSignal) =>
  request<AuthStatusResponse>("/api/v1/auth/status", { signal });

export const setupPassword = (password: string, setupToken?: string) =>
  request<{ ok: boolean }>("/api/v1/auth/setup", {
    method: "POST",
    body: JSON.stringify(setupToken ? { password, setup_token: setupToken } : { password }),
  });

export const login = (password: string) =>
  request<{ ok: boolean }>("/api/v1/auth/login", {
    method: "POST",
    body: JSON.stringify({ password }),
  });

export const logout = () =>
  request<{ ok: boolean }>("/api/v1/auth/logout", { method: "POST" });

export const changePassword = (current_password: string, new_password: string) =>
  request<{ ok: boolean }>("/api/v1/auth/password", {
    method: "POST",
    body: JSON.stringify({ current_password, new_password }),
  });

// Bootstrap
export const getBootstrap = (signal?: AbortSignal) =>
  request<BootstrapResponse>("/api/v1/bootstrap", { signal });

// Core & Geo & Logs
export const getCoreStatus = () =>
  request<{
    core: CoreStatus;
    aether?: AetherStatus;
    psiphon?: PsiphonStatus;
    hysteria?: HysteriaStatus;
    dnstunnel?: DNSTunnelStatus;
    firefoxvpn?: FirefoxVPNStatus;
    geo: GeoStatus;
  }>("/api/v1/core/status");

export const getCoreReleases = (useProxy = false, source?: string) => {
  const params = new URLSearchParams({
    use_proxy: useProxy ? "true" : "false",
  });
  if (source) params.set("source", source);
  return request<{ releases: ReleaseInfo[] }>(
    `/api/v1/core/releases?${params.toString()}`,
  );
};

export const installCore = (payload: {
  version: string;
  source?: string;
  use_proxy: boolean;
  mirror_url: string;
}) =>
  request<{
    core: { installed: boolean; version: string; source?: string; path: string };
  }>("/api/v1/core/install", { method: "POST", body: JSON.stringify(payload) });

export const uploadCore = (file: File) => {
  const form = new FormData();
  form.append("file", file);
  return request<{ core: { installed: boolean; version: string; path: string } }>(
    "/api/v1/core/upload",
    { method: "POST", body: form },
  );
};

export const startCore = () =>
  request<{ core: CoreStatus }>("/api/v1/core/start", { method: "POST" });

export const stopCore = () =>
  request<{
    core: CoreStatus;
    aether?: AetherStatus;
    psiphon?: PsiphonStatus;
    hysteria?: HysteriaStatus;
    dnstunnel?: DNSTunnelStatus;
    firefoxvpn?: FirefoxVPNStatus;
  }>("/api/v1/core/stop", { method: "POST" });

export const restartCore = () =>
  request<{ core: CoreStatus }>("/api/v1/core/restart", { method: "POST" });

// Aether Core (WARP / MASQUE)
export const getAetherStatus = () =>
  request<{ aether: AetherStatus; keys: AetherKeyStatus[]; scanning: boolean }>(
    "/api/v1/aether/status",
  );

export const getAetherReleases = (useProxy = false) =>
  request<{ releases: ReleaseInfo[] }>(
    `/api/v1/aether/releases?use_proxy=${useProxy ? "true" : "false"}`,
  );

export const installAether = (payload: {
  version: string;
  use_proxy: boolean;
  mirror_url: string;
}) =>
  request<{
    core: { installed: boolean; version: string; path: string };
    aether: AetherStatus;
    psiphon?: PsiphonStatus;
  }>("/api/v1/aether/install", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const uploadAether = (file: File) => {
  const form = new FormData();
  form.append("file", file);
  return request<{
    core: { installed: boolean; version: string; path: string };
    aether: AetherStatus;
    psiphon?: PsiphonStatus;
  }>("/api/v1/aether/upload", {
    method: "POST",
    body: form,
  });
};

export const stopAether = () =>
  request<{ aether: AetherStatus }>("/api/v1/aether/stop", { method: "POST" });

export const listAetherKeys = () =>
  request<{ keys: AetherKeyStatus[] }>("/api/v1/aether/keys");

export const registerAetherKeys = (payload: AetherRegisterRequest) =>
  request<{ keys: AetherKeyStatus[] }>("/api/v1/aether/keys/register", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const deleteAetherKey = (file: string) =>
  request<{ keys: AetherKeyStatus[] }>(
    `/api/v1/aether/keys/${encodeURIComponent(file)}`,
    { method: "DELETE" },
  );

export const scanAetherEndpoint = (payload: {
  profile_id?: number;
  profile?: Partial<Profile>;
  use_proxy?: boolean;
}) =>
  request<{ result: AetherScanResult }>("/api/v1/aether/scan", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const cancelAetherScan = () =>
  request<{ cancelled: boolean }>("/api/v1/aether/scan/cancel", {
    method: "POST",
  });

export const scanSNISpoof = (payload: SNISpoofScanRequest) =>
  request<{ result: SNISpoofScanEvent }>("/api/v1/snispoof/scan", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const cancelSNISpoofScan = () =>
  request<{ cancelled: boolean }>("/api/v1/snispoof/scan/cancel", {
    method: "POST",
  });

export const previewAetherCommand = (profile: Partial<Profile>) =>
  request<{ command: string; args: string[] }>("/api/v1/aether/preview-command", {
    method: "POST",
    body: JSON.stringify(profile),
  });

// Psiphon Core (psiphon-tunnel-core)
export const getPsiphonStatus = () =>
  request<{ psiphon: PsiphonStatus }>("/api/v1/psiphon/status");

export const getPsiphonReleases = (useProxy = false) =>
  request<{ releases: ReleaseInfo[] }>(
    `/api/v1/psiphon/releases?use_proxy=${useProxy ? "true" : "false"}`,
  );

export const installPsiphon = (payload: {
  version: string;
  use_proxy: boolean;
  mirror_url: string;
}) =>
  request<{
    core: { installed: boolean; version: string; path: string };
    psiphon: PsiphonStatus;
  }>("/api/v1/psiphon/install", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const uploadPsiphon = (file: File) => {
  const form = new FormData();
  form.append("file", file);
  return request<{
    core: { installed: boolean; version: string; path: string };
    psiphon: PsiphonStatus;
  }>("/api/v1/psiphon/upload", {
    method: "POST",
    body: form,
  });
};

export const stopPsiphon = () =>
  request<{ psiphon: PsiphonStatus }>("/api/v1/psiphon/stop", { method: "POST" });

export const previewPsiphonConfig = (profile: Partial<Profile>) =>
  request<{ json: string; warnings: string[]; mode: string }>(
    "/api/v1/psiphon/preview-config",
    {
      method: "POST",
      body: JSON.stringify(profile),
    },
  );

// Firefox VPN Core (arman-vpn-core)
export const getFirefoxVPNStatus = () =>
  request<{ firefoxvpn: FirefoxVPNStatus }>("/api/v1/firefoxvpn/status");

export const getFirefoxVPNReleases = (useProxy = false) =>
  request<{ releases: ReleaseInfo[] }>(
    `/api/v1/firefoxvpn/releases?use_proxy=${useProxy ? "true" : "false"}`,
  );

export const installFirefoxVPN = (payload: {
  version: string;
  use_proxy: boolean;
  mirror_url: string;
}) =>
  request<{
    core: { installed: boolean; version: string; path: string };
    firefoxvpn: FirefoxVPNStatus;
  }>("/api/v1/firefoxvpn/install", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const uploadFirefoxVPN = (file: File) => {
  const form = new FormData();
  form.append("file", file);
  return request<{
    core: { installed: boolean; version: string; path: string };
    firefoxvpn: FirefoxVPNStatus;
  }>("/api/v1/firefoxvpn/upload", {
    method: "POST",
    body: form,
  });
};

export const stopFirefoxVPN = () =>
  request<{ firefoxvpn: FirefoxVPNStatus }>("/api/v1/firefoxvpn/stop", {
    method: "POST",
  });

export const previewFirefoxVPNConfig = (profile: Partial<Profile>) =>
  request<{ json: string; warnings?: string[] }>(
    "/api/v1/firefoxvpn/preview-config",
    {
      method: "POST",
      body: JSON.stringify(profile),
    },
  );

export const listFirefoxVPNAccounts = () =>
  request<{ accounts: FirefoxVPNAccount[]; switch_threshold_percent: number }>(
    "/api/v1/firefoxvpn/accounts",
  );

export const setFirefoxVPNAccountThreshold = (switch_threshold_percent: number) =>
  request<{ switch_threshold_percent: number }>(
    "/api/v1/firefoxvpn/accounts/threshold",
    {
      method: "PUT",
      body: JSON.stringify({ switch_threshold_percent }),
    },
  );

export const reorderFirefoxVPNAccounts = (ids: string[]) =>
  request<{ ok: boolean }>("/api/v1/firefoxvpn/accounts/order", {
    method: "POST",
    body: JSON.stringify({ ids }),
  });

export const activateFirefoxVPNAccount = (id: string) =>
  request<{ ok: boolean }>(
    `/api/v1/firefoxvpn/accounts/${encodeURIComponent(id)}/activate`,
    { method: "POST" },
  );

export const setFirefoxVPNAccountEnabled = (id: string, enabled: boolean) =>
  request<{ ok: boolean }>(
    `/api/v1/firefoxvpn/accounts/${encodeURIComponent(id)}/enabled`,
    {
      method: "POST",
      body: JSON.stringify({ enabled }),
    },
  );

export const refreshFirefoxVPNAccount = (id: string) =>
  request<{ ok: boolean }>(
    `/api/v1/firefoxvpn/accounts/${encodeURIComponent(id)}/refresh`,
    { method: "POST" },
  );

export const deleteFirefoxVPNAccount = (id: string) =>
  request<{ ok: boolean }>(
    `/api/v1/firefoxvpn/accounts/${encodeURIComponent(id)}`,
    { method: "DELETE" },
  );

export const startFirefoxVPNSignIn = (payload: {
  email?: string;
  password?: string;
  account_id?: string;
}) =>
  request<FirefoxVPNSignInView>("/api/v1/firefoxvpn/signin", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const startFirefoxVPNBrowserSignIn = (payload: {
  email: string;
  session_token: string;
}) =>
  request<FirefoxVPNSignInView>("/api/v1/firefoxvpn/signin/browser", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const getFirefoxVPNSignIn = (id: string) =>
  request<FirefoxVPNSignInView>(
    `/api/v1/firefoxvpn/signin/${encodeURIComponent(id)}`,
  );

export const answerFirefoxVPNSignIn = (id: string, value: string) =>
  request<FirefoxVPNSignInView>(
    `/api/v1/firefoxvpn/signin/${encodeURIComponent(id)}`,
    {
      method: "POST",
      body: JSON.stringify({ value }),
    },
  );

export const cancelFirefoxVPNSignIn = (id: string) =>
  request<{ cancelled: boolean }>(
    `/api/v1/firefoxvpn/signin/${encodeURIComponent(id)}`,
    { method: "DELETE" },
  );

export const exportFirefoxVPNBackup = async () => {
  const res = await fetch("/api/v1/firefoxvpn/backup", {
    credentials: "same-origin",
  });
  if (res.status === 401) {
    onUnauthorizedHandler?.();
    throw new UnauthorizedError("session expired");
  }
  if (!res.ok) {
    const text = await res.text();
    let msg = `HTTP ${res.status}`;
    try {
      const parsed = JSON.parse(text) as { error?: string };
      if (parsed.error) msg = parsed.error;
    } catch {
      if (text.trim()) msg = text.trim();
    }
    throw new Error(msg);
  }
  const cd = res.headers.get("Content-Disposition") || "";
  const match = /filename="?([^"]+)"?/i.exec(cd);
  const filename = match?.[1] || "firefox-vpn-backup.zip";
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
};

export const inspectFirefoxVPNBackup = (dataBase64: string) =>
  request<FirefoxVPNBackupInspectResult>("/api/v1/firefoxvpn/backup/inspect", {
    method: "POST",
    body: JSON.stringify({ data: dataBase64 }),
  });

export const importFirefoxVPNBackup = (dataBase64: string) =>
  request<FirefoxVPNBackupImportResult>("/api/v1/firefoxvpn/backup/import", {
    method: "POST",
    body: JSON.stringify({ data: dataBase64 }),
  });

export const listFirefoxVPNLocations = () =>
  request<FirefoxVPNLocationsResponse>("/api/v1/firefoxvpn/locations");

export const pingFirefoxVPNLocations = (payload?: {
  codes?: string[];
  fresh?: boolean;
}) =>
  request<FirefoxVPNLocationPingResult>("/api/v1/firefoxvpn/locations/ping", {
    method: "POST",
    body: JSON.stringify(payload ?? { fresh: true }),
  });

export const cancelFirefoxVPNLocationsPing = () =>
  request<{ cancelled: boolean }>("/api/v1/firefoxvpn/locations/ping/cancel", {
    method: "POST",
  });

export const testFirefoxVPNConnection = () =>
  request<FirefoxVPNConnectionTestResult>("/api/v1/firefoxvpn/test", {
    method: "POST",
  });

export const testFirefoxVPNRelay = (url?: string) =>
  request<FirefoxVPNRelayTestResult>("/api/v1/firefoxvpn/relay/test", {
    method: "POST",
    body: JSON.stringify(url ? { url } : {}),
  });

export const testFirefoxVPNDNS = (servers?: string[]) =>
  request<FirefoxVPNDNSTestResponse>("/api/v1/firefoxvpn/dns/test", {
    method: "POST",
    body: JSON.stringify(servers ? { servers } : {}),
  });

export const getFirefoxVPNWarp = () =>
  request<FirefoxVPNWarpDetails>("/api/v1/firefoxvpn/warp");

export const testFirefoxVPNWarp = () =>
  request<FirefoxVPNWarpTestResult>("/api/v1/firefoxvpn/warp/test", {
    method: "POST",
  });

export const clearFirefoxVPNWarp = () =>
  request<{ ok: boolean }>("/api/v1/firefoxvpn/warp/clear", {
    method: "POST",
  });

export const getFirefoxVPNEdges = () =>
  request<FirefoxVPNEdgesResponse>("/api/v1/firefoxvpn/edges");

// Hysteria 2 Core
export const getHysteriaStatus = () =>
  request<{ hysteria: HysteriaStatus }>("/api/v1/hysteria/status");

export const getHysteriaReleases = (useProxy = false) =>
  request<{ releases: ReleaseInfo[] }>(
    `/api/v1/hysteria/releases?use_proxy=${useProxy ? "true" : "false"}`,
  );

export const installHysteria = (payload: {
  version: string;
  use_proxy: boolean;
  mirror_url: string;
}) =>
  request<{
    core: { installed: boolean; version: string; path: string };
    hysteria: HysteriaStatus;
  }>("/api/v1/hysteria/install", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const uploadHysteria = (file: File) => {
  const form = new FormData();
  form.append("file", file);
  return request<{
    core: { installed: boolean; version: string; path: string };
    hysteria: HysteriaStatus;
  }>("/api/v1/hysteria/upload", {
    method: "POST",
    body: form,
  });
};

export const stopHysteria = () =>
  request<{ hysteria: HysteriaStatus }>("/api/v1/hysteria/stop", { method: "POST" });

export const previewHysteriaConfig = (profile: Partial<Profile>) =>
  request<{ yaml: string; warnings?: string[]; mode?: string }>(
    "/api/v1/hysteria/preview-config",
    {
      method: "POST",
      body: JSON.stringify(profile),
    },
  );

// DNS Tunnel Engines (CottenDNS / CottenMax / MasterDNS / StormDNS / Soar)
export const getDNSTunnelStatus = () =>
  request<{ dnstunnel: DNSTunnelStatus }>("/api/v1/dnstunnel/status");

export const getDNSTunnelReleases = (engine: string, useProxy = false) =>
  request<{ releases: ReleaseInfo[] }>(
    `/api/v1/dnstunnel/releases?engine=${encodeURIComponent(engine)}&use_proxy=${useProxy ? "true" : "false"}`,
  );

export const installDNSTunnel = (payload: {
  engine: string;
  version: string;
  use_proxy: boolean;
  mirror_url: string;
}) =>
  request<{
    core: { installed: boolean; version: string; path: string };
    dnstunnel: DNSTunnelStatus;
  }>("/api/v1/dnstunnel/install", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const uploadDNSTunnel = (engine: string, file: File) => {
  const form = new FormData();
  form.append("engine", engine);
  form.append("file", file);
  return request<{
    core: { installed: boolean; version: string; path: string };
    dnstunnel: DNSTunnelStatus;
  }>("/api/v1/dnstunnel/upload", {
    method: "POST",
    body: form,
  });
};

export const stopDNSTunnel = () =>
  request<{ dnstunnel: DNSTunnelStatus }>("/api/v1/dnstunnel/stop", {
    method: "POST",
  });

export const previewDNSTunnelConfig = (profile: Partial<Profile>) =>
  request<DNSTunnelPreviewResponse>("/api/v1/dnstunnel/preview-config", {
    method: "POST",
    body: JSON.stringify(profile),
  });

export const listDNSResolverProfiles = () =>
  request<{ profiles: DNSResolverProfile[]; kevinnet: KevinNetStatus }>(
    "/api/v1/dnstunnel/resolvers",
  );

export const createDNSResolverProfile = (payload: {
  name: string;
  description?: string;
  source?: string;
  resolvers?: string[];
  raw_text?: string;
}) =>
  request<{ profile: DNSResolverProfile; truncated?: boolean; invalid?: number }>(
    "/api/v1/dnstunnel/resolvers",
    {
      method: "POST",
      body: JSON.stringify(payload),
    },
  );

export const updateDNSResolverProfile = (
  id: number,
  payload: {
    name: string;
    description?: string;
    source?: string;
    resolvers?: string[];
    raw_text?: string;
  },
) =>
  request<{ profile: DNSResolverProfile; truncated?: boolean; invalid?: number }>(
    `/api/v1/dnstunnel/resolvers/${id}`,
    {
      method: "PUT",
      body: JSON.stringify(payload),
    },
  );

export const deleteDNSResolverProfile = (id: number) =>
  request<{ ok: boolean }>(`/api/v1/dnstunnel/resolvers/${id}`, {
    method: "DELETE",
  });

export const updateKevinNetDataset = (payload: {
  use_proxy?: boolean;
  mirror_url?: string;
}) =>
  request<{ kevinnet: KevinNetStatus; profile: DNSResolverProfile }>(
    "/api/v1/dnstunnel/resolvers/kevinnet/update",
    {
      method: "POST",
      body: JSON.stringify(payload),
    },
  );

export const scanDNSTunnelResolvers = (payload: DNSTunnelScanRequest) =>
  request<DNSTunnelScanEvent>("/api/v1/dnstunnel/scan", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const cancelDNSTunnelScan = () =>
  request<{ cancelled: boolean }>("/api/v1/dnstunnel/scan/cancel", {
    method: "POST",
  });

export const updateGeo = (payload: { use_proxy: boolean; mirror_url: string }) =>
  request<{ geo: GeoStatus }>("/api/v1/core/geo/update", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const getLogs = () =>
  request<{ logs: LogEntry[] }>("/api/v1/logs");

export const clearLogs = () =>
  request<{ ok: boolean }>("/api/v1/logs", { method: "DELETE" });

// Subscriptions
export const listSubscriptions = () =>
  request<{ subscriptions: Subscription[] }>("/api/v1/subscriptions");

export const createSubscription = (sub: Partial<Subscription>) =>
  request<{ subscription: Subscription }>("/api/v1/subscriptions", {
    method: "POST",
    body: JSON.stringify(sub),
  });

export const updateSubscription = (id: number, sub: Partial<Subscription>) =>
  request<{ subscription: Subscription }>(`/api/v1/subscriptions/${id}`, {
    method: "PUT",
    body: JSON.stringify(sub),
  });

export const deleteSubscription = (id: number) =>
  request<{ ok: boolean }>(`/api/v1/subscriptions/${id}`, { method: "DELETE" });

export const refreshSubscription = (id: number) =>
  request<{
    subscription: Subscription;
    added: number;
    updated: number;
    removed: number;
    parse_errors?: string[];
  }>(`/api/v1/subscriptions/${id}/refresh`, { method: "POST" });

// Profiles
export const listProfiles = (group = "all", q = "") => {
  const params = new URLSearchParams({ group });
  if (q.trim()) params.set("q", q.trim());
  return request<{ profiles: Profile[] }>(`/api/v1/profiles?${params.toString()}`);
};

export const importProfiles = (
  text: string,
  subscription_id: number | null,
  hysteria_core?: string,
) =>
  request<{ imported: number; profiles: Profile[]; parse_errors?: string[] }>(
    "/api/v1/profiles/import",
    {
      method: "POST",
      body: JSON.stringify({
        text,
        subscription_id,
        ...(hysteria_core ? { hysteria_core } : {}),
      }),
    },
  );

export const createProfile = (profile: Partial<Profile>) =>
  request<{ profile: Profile }>("/api/v1/profiles", {
    method: "POST",
    body: JSON.stringify(profile),
  });

export const updateProfile = (id: number, profile: Partial<Profile>) =>
  request<{ profile: Profile }>(`/api/v1/profiles/${id}`, {
    method: "PUT",
    body: JSON.stringify(profile),
  });

export const deleteProfile = (id: number) =>
  request<{ ok: boolean }>(`/api/v1/profiles/${id}`, { method: "DELETE" });

export const bulkDeleteProfiles = (ids: number[]) =>
  request<{ deleted: number }>("/api/v1/profiles/bulk-delete", {
    method: "POST",
    body: JSON.stringify({ ids }),
  });

export const activateProfile = (id: number) =>
  request<{
    profile: Profile;
    core: CoreStatus;
    psiphon?: PsiphonStatus;
    firefoxvpn?: FirefoxVPNStatus;
    warning?: string;
  }>(
    `/api/v1/profiles/${id}/activate`,
    { method: "POST" },
  );

export const getProfileShare = (id: number) =>
  request<{ share_link: string; remark: string }>(`/api/v1/profiles/${id}/share`);

export const previewProfileOutbound = (profile: Partial<Profile>) =>
  request<{ json: string }>("/api/v1/profiles/preview-outbound", {
    method: "POST",
    body: JSON.stringify(profile),
  });

// Tests
export const runTests = (mode: TestMode, profile_ids: number[], single = false) =>
  request<{ job_id: string; mode: TestMode; total: number; single?: boolean }>("/api/v1/tests/run", {
    method: "POST",
    body: JSON.stringify(single ? { mode, profile_ids, single: true } : { mode, profile_ids }),
  });

export const cancelTests = () =>
  request<{ cancelled: boolean }>("/api/v1/tests/cancel", { method: "POST" });

export const getTestsStatus = () =>
  request<TestJobStatus>("/api/v1/tests/status");

export const checkExitIP = () =>
  request<ExitIPResult>("/api/v1/tests/exit-ip", { method: "POST" });

export const pruneTimeoutProfiles = (group: string) =>
  request<{ deleted: number }>("/api/v1/profiles/prune-timeouts", {
    method: "POST",
    body: JSON.stringify({ group }),
  });

export const deduplicateProfiles = (group: string) =>
  request<{ removed: number }>("/api/v1/profiles/deduplicate", {
    method: "POST",
    body: JSON.stringify({ group }),
  });

export const selectFastestProfile = (group: string) =>
  request<{ profile: Profile; core: CoreStatus; warning?: string }>(
    "/api/v1/profiles/select-fastest",
    {
      method: "POST",
      body: JSON.stringify({ group }),
    },
  );

// Settings & Config Preview & Traffic
export const getSettings = () =>
  request<{ settings: AppSettings }>("/api/v1/settings");

export const updateSettings = (settings: AppSettings) =>
  request<{ settings: AppSettings; warning?: string }>("/api/v1/settings", {
    method: "PUT",
    body: JSON.stringify(settings),
  });

export const getConfigPreview = () =>
  request<{ json: string; warnings: string[] }>("/api/v1/config/preview");

export const getDailyTraffic = (days = 14) =>
  request<{ days: DailyTraffic[] }>(`/api/v1/traffic/daily?days=${days}`);

// Routing Rules
export const listRoutingRules = () =>
  request<{ rules: RoutingRule[] }>("/api/v1/routing/rules");

export const createRoutingRule = (rule: Partial<RoutingRule>) =>
  request<{ rule: RoutingRule }>("/api/v1/routing/rules", {
    method: "POST",
    body: JSON.stringify(rule),
  });

export const updateRoutingRule = (id: number, rule: Partial<RoutingRule>) =>
  request<{ rule: RoutingRule }>(`/api/v1/routing/rules/${id}`, {
    method: "PUT",
    body: JSON.stringify(rule),
  });

export const deleteRoutingRule = (id: number) =>
  request<{ ok: boolean }>(`/api/v1/routing/rules/${id}`, { method: "DELETE" });

export const reorderRoutingRules = (ids: number[]) =>
  request<{ rules: RoutingRule[] }>("/api/v1/routing/rules/reorder", {
    method: "POST",
    body: JSON.stringify({ ids }),
  });

export const applyRoutingPreset = (name: "bypass-iran" | "bypass-lan" | "clear") =>
  request<{ rules: RoutingRule[] }>(`/api/v1/routing/presets/${name}`, {
    method: "POST",
  });

// Balancers
export const listBalancers = () =>
  request<{ balancers: BalancerGroup[]; active_balancer_id: number }>("/api/v1/balancers");

export const createBalancer = (bg: Partial<BalancerGroup>) =>
  request<{ balancer: BalancerGroup }>("/api/v1/balancers", {
    method: "POST",
    body: JSON.stringify(bg),
  });

export const updateBalancer = (id: number, bg: Partial<BalancerGroup>) =>
  request<{ balancer: BalancerGroup }>(`/api/v1/balancers/${id}`, {
    method: "PUT",
    body: JSON.stringify(bg),
  });

export const deleteBalancer = (id: number) =>
  request<{ ok: boolean }>(`/api/v1/balancers/${id}`, { method: "DELETE" });

export const activateBalancer = (id: number) =>
  request<{ active_balancer_id: number; core: CoreStatus; warning?: string }>(
    `/api/v1/balancers/${id}/activate`,
    { method: "POST" },
  );

export const cloneProfile = (id: number) =>
  request<{ profile: Profile }>(`/api/v1/profiles/${id}/clone`, { method: "POST" });

export const moveProfiles = (ids: number[], subscription_id: number | null) =>
  request<{ moved: number }>("/api/v1/profiles/move", {
    method: "POST",
    body: JSON.stringify({ ids, subscription_id }),
  });

export const reorderProfiles = (ids: number[]) =>
  request<{ ok: boolean }>("/api/v1/profiles/reorder", {
    method: "POST",
    body: JSON.stringify({ ids }),
  });

// TUN
export const getTUNStatus = () =>
  request<TUNStatusResponse>("/api/v1/tun/status");

export const toggleTUN = (enabled: boolean) =>
  request<TUNStatusResponse>("/api/v1/tun/toggle", {
    method: "POST",
    body: JSON.stringify({ enabled }),
  });

export const installWintun = (payload: { use_proxy?: boolean; mirror_url?: string } = {}) =>
  request<TUNStatusResponse>("/api/v1/tun/wintun/install", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const elevateTUN = () =>
  request<{ restarting?: boolean; already_elevated?: boolean }>("/api/v1/tun/elevate", {
    method: "POST",
  });

// Backup & Restore
export const restoreBackup = (bundle: unknown) =>
  request<{
    restored: {
      subscriptions: number;
      profiles: number;
      routing_rules: number;
      balancers: number;
    };
  }>("/api/v1/backup/import", {
    method: "POST",
    body: JSON.stringify(bundle),
  });

// API Tokens
export const listTokens = () =>
  request<{ tokens: APIToken[] }>("/api/v1/tokens");

export const createToken = (name: string) =>
  request<{ token: string; meta: APIToken }>("/api/v1/tokens", {
    method: "POST",
    body: JSON.stringify({ name }),
  });

export const deleteToken = (id: number) =>
  request<{ ok: boolean }>(`/api/v1/tokens/${id}`, { method: "DELETE" });

// Extra Inbounds & Port-to-Node Mapping
export const listExtraInbounds = () =>
  request<{ inbounds: ExtraInbound[] }>("/api/v1/inbounds");

export const createExtraInbound = (inb: Partial<ExtraInbound>) =>
  request<{ inbound: ExtraInbound; warning?: string }>("/api/v1/inbounds", {
    method: "POST",
    body: JSON.stringify(inb),
  });

export const updateExtraInbound = (id: number, inb: Partial<ExtraInbound>) =>
  request<{ inbound: ExtraInbound; warning?: string }>(`/api/v1/inbounds/${id}`, {
    method: "PUT",
    body: JSON.stringify(inb),
  });

export const deleteExtraInbound = (id: number) =>
  request<{ ok: boolean }>(`/api/v1/inbounds/${id}`, { method: "DELETE" });

// Live Connections Inspector (RAM-only)
export const listConnections = () =>
  request<{ connections: ConnectionEntry[]; capturing: boolean }>("/api/v1/connections");

export const clearConnections = () =>
  request<{ ok: boolean }>("/api/v1/connections", { method: "DELETE" });

export const toggleConnections = (enabled: boolean) =>
  request<{ capturing: boolean; warning?: string }>("/api/v1/connections/toggle", {
    method: "POST",
    body: JSON.stringify({ enabled }),
  });

// Route Tester & Saved Routing Rule Sets
export const testRoute = (payload: {
  target: string;
  port?: string;
  network?: string;
}) =>
  request<RouteTestResult>("/api/v1/routing/test", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const listRoutingSets = () =>
  request<{ sets: RoutingSet[] }>("/api/v1/routing/sets");

export const saveRoutingSet = (name: string) =>
  request<{ set: RoutingSet }>("/api/v1/routing/sets", {
    method: "POST",
    body: JSON.stringify({ name }),
  });

export const deleteRoutingSet = (id: number) =>
  request<{ ok: boolean }>(`/api/v1/routing/sets/${id}`, { method: "DELETE" });

export const activateRoutingSet = (id: number) =>
  request<{ set: RoutingSet; rules: RoutingRule[]; settings: AppSettings }>(
    `/api/v1/routing/sets/${id}/activate`,
    { method: "POST" },
  );

// SNI-spoof Proxy
export const getSNISpoofProxyStatus = () =>
  request<SNISpoofProxyStatus>("/api/v1/snispoof-proxy/status");

export const getSNISpoofProxyMeta = () =>
  request<SNISpoofProxyMeta>("/api/v1/snispoof-proxy/meta");

export const installSNISpoofProxyDriver = () =>
  request<{ capabilities: SNISpoofProxyCapabilities; status: SNISpoofProxyStatus }>(
    "/api/v1/snispoof-proxy/driver/install",
    { method: "POST" },
  );

export const startSNISpoofProxy = () =>
  request<SNISpoofProxyStatus>("/api/v1/snispoof-proxy/service/start", {
    method: "POST",
  });

export const stopSNISpoofProxy = () =>
  request<SNISpoofProxyStatus>("/api/v1/snispoof-proxy/service/stop", {
    method: "POST",
  });

export const restartSNISpoofProxy = () =>
  request<SNISpoofProxyStatus>("/api/v1/snispoof-proxy/service/restart", {
    method: "POST",
  });

export const resetSNISpoofProxyRotator = () =>
  request<SNISpoofProxyStatus>("/api/v1/snispoof-proxy/rotator/reset", {
    method: "POST",
  });

export const getSNISpoofProxyConfig = () =>
  request<SNISpoofProxyConfig>("/api/v1/snispoof-proxy/config");

export const updateSNISpoofProxyConfig = (
  cfg: SNISpoofProxyConfig,
  restart = true,
) =>
  request<{ config: SNISpoofProxyConfig; status: SNISpoofProxyStatus }>(
    `/api/v1/snispoof-proxy/config?restart=${restart}`,
    {
      method: "PUT",
      body: JSON.stringify(cfg),
    },
  );

export const getSNISpoofProxyLogs = () =>
  request<{ logs: SNISpoofProxyLogEntry[] }>("/api/v1/snispoof-proxy/logs");

export const clearSNISpoofProxyLogs = () =>
  request<{ ok: boolean }>("/api/v1/snispoof-proxy/logs", {
    method: "DELETE",
  });

export const listSNISpoofProxyProfiles = () =>
  request<{ profiles: string[] }>("/api/v1/snispoof-proxy/profiles");

export const saveSNISpoofProxyProfile = (
  name: string,
  config?: SNISpoofProxyConfig,
) =>
  request<{ profiles: string[] }>("/api/v1/snispoof-proxy/profiles/save", {
    method: "POST",
    body: JSON.stringify({ name, ...(config ? { config } : {}) }),
  });

export const loadSNISpoofProxyProfile = (name: string, restart = true) =>
  request<{ config: SNISpoofProxyConfig; status: SNISpoofProxyStatus }>(
    "/api/v1/snispoof-proxy/profiles/load",
    {
      method: "POST",
      body: JSON.stringify({ name, restart }),
    },
  );

export const deleteSNISpoofProxyProfile = (name: string) =>
  request<{ profiles: string[] }>("/api/v1/snispoof-proxy/profiles/delete", {
    method: "POST",
    body: JSON.stringify({ name }),
  });

export const runSNISpoofProxyProbe = (payload: {
  target_ip: string;
  target_port: number;
  sni_target: string;
  sni_decoy: string;
  suite: string;
  repeat: number;
  payload_mode: string;
}) =>
  request<{ started: boolean }>("/api/v1/snispoof-proxy/probe/run", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const cancelSNISpoofProxyProbe = () =>
  request<{ cancelled: boolean }>("/api/v1/snispoof-proxy/probe/cancel", {
    method: "POST",
  });

export const runSNISpoofProxyScan = (payload: {
  target_ip: string;
  target_port: number;
  resolve_each: boolean;
  socks5: string;
  drop_mode: string;
  payload_mode: string;
  down_bytes: number;
  up_bytes: number;
  timeout_ms: number;
  candidates: string[];
}) =>
  request<{ started: boolean }>("/api/v1/snispoof-proxy/scan-sni/run", {
    method: "POST",
    body: JSON.stringify(payload),
  });

export const cancelSNISpoofProxyScan = () =>
  request<{ cancelled: boolean }>("/api/v1/snispoof-proxy/scan-sni/cancel", {
    method: "POST",
  });

export const applySNISpoofProxyToProfile = (payload: {
  profile_id: number;
  start_service: boolean;
  activate_profile: boolean;
  disable_fragment?: boolean;
}) =>
  request<{ profile: Profile; status: SNISpoofProxyStatus }>(
    "/api/v1/snispoof-proxy/apply-profile",
    {
      method: "POST",
      body: JSON.stringify(payload),
    },
  );
