import {
  AlertCircle,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Code2,
  Copy,
  Dices,
  Layers,
  Link2,
  Network,
  RefreshCw,
  RotateCcw,
  Shield,
  SlidersHorizontal,
  Sparkles,
  Wand2,
} from "lucide-react";
import { motion, useReducedMotion } from "motion/react";
import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type FormEvent,
  type KeyboardEvent,
} from "react";
import * as api from "../lib/api";
import { CORE_THEME, getProfileCoreId } from "../lib/coreTheme";
import { useI18n } from "../lib/i18n";
import type {
  AetherProfileConfig,
  AetherScanEvent,
  CoreStatus,
  DNSTunnelProfileConfig,
  DNSTunnelStatus,
  FirefoxVPNPingStreamEvent,
  FirefoxVPNProfileConfig,
  FirefoxVPNRelayStreamEvent,
  FirefoxVPNStatus,
  HysteriaProfileConfig,
  Profile,
  ProfileSettings,
  PsiphonProfileConfig,
  PsiphonStatus,
  SNISpoofScanEvent,
} from "../lib/types";
import { AetherExtraTabPanels, AetherGeneralSection } from "./AetherEditorTabs";
import {
  DNSTunnelExtraTabPanels,
  DNSTunnelGeneralSection,
} from "./DNSTunnelEditorTabs";
import {
  DEFAULT_FIREFOXVPN_CFG,
  FirefoxVPNExtraTabPanels,
  FirefoxVPNGeneralSection,
} from "./FirefoxVPNEditorTabs";
import {
  PsiphonCDNAndAdvancedFields,
  PsiphonChainAndPreview,
  PsiphonRegionAndModeFields,
} from "./PsiphonEditorTabs";
import {
  HysteriaEngineSelector,
  HysteriaExtraTabPanels,
  HysteriaGeneralSection,
} from "./HysteriaEditorTabs";
import { CoreIcon } from "./CoreIcons";
import {
  DIAL_MODE_PROTOCOLS,
  DialModeEditor,
  buildDecoy222,
  isDecoy222DialMode,
  parseDecoy222,
  validateDialMode,
} from "./DialModeEditor";
import { FlagText } from "./FlagText";
import { Modal } from "./Modal";
import { ProtocolSelect } from "./ProtocolSelect";
import { useToast } from "./Toast";

interface ProfileEditorModalProps {
  open: boolean;
  onClose: () => void;
  editingProfile: Profile | null;
  allProfiles: Profile[];
  defaultSubscriptionID: number | null;
  coreStatus?: CoreStatus | null;
  hostOS?: string;
  aetherInstalled?: boolean;
  psiphonStatus?: PsiphonStatus | null;
  hysteriaInstalled?: boolean;
  dnstunnelStatus?: DNSTunnelStatus | null;
  dnsPoolsVersion?: number;
  onOpenDNSScanner?: (opts?: { tab?: "pools" | "scanner"; targetProfileId?: number }) => void;
  aetherScanEvent?: AetherScanEvent | null;
  sniSpoofScanEvent?: SNISpoofScanEvent | null;
  firefoxvpnStatus?: FirefoxVPNStatus | null;
  firefoxvpnPingEvent?: FirefoxVPNPingStreamEvent | null;
  firefoxvpnRelayEvent?: FirefoxVPNRelayStreamEvent | null;
  onRefreshCore?: () => void;
  onSaved: () => Promise<void>;
}

const DEFAULT_AETHER_CFG: AetherProfileConfig = {
  protocol: "masque",
  transport: "h3",
  scan_mode: "balanced",
  noize: "auto",
  ip_version: "v4",
  fingerprint: "chrome",
  quick_reconnect: true,
};

const DEFAULT_DNSTUNNEL_CFG: DNSTunnelProfileConfig = {
  engine: "cottendns",
  domains: [],
  encryption_key: "",
  encryption_method: 1,
  resolvers: [],
  startup_mode: "resolvers",
};

const DEFAULT_VISION_SEED: [number, number, number, number] = [900, 500, 900, 256];

function sanitizeNonNegativeIntInput(raw: string): string {
  if (raw === "") return "";
  const digits = raw.replace(/\D+/g, "");
  if (digits === "") return "";
  return digits.replace(/^0+(?=\d)/, "");
}

type EditorTab =
  | "general"
  | "transport"
  | "security"
  | "finalmask"
  | "preview"
  | "ff_transport"
  | "ff_anticensor"
  | "ff_dns";

function renderTabIcon(id: EditorTab) {
  switch (id) {
    case "general":
      return <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" />;
    case "transport":
    case "ff_transport":
      return <Network className="h-3.5 w-3.5 shrink-0" />;
    case "security":
    case "ff_anticensor":
      return <Shield className="h-3.5 w-3.5 shrink-0" />;
    case "finalmask":
      return <Layers className="h-3.5 w-3.5 shrink-0" />;
    case "preview":
    case "ff_dns":
      return <Code2 className="h-3.5 w-3.5 shrink-0" />;
  }
}

function isMozillaAllowedPort(port: number, udp: boolean): boolean {
  if (!udp) {
    return port === 80 || port === 443 || port === 8080 || port === 8443;
  }
  return (
    port === 80 ||
    port === 443 ||
    port === 3478 ||
    port === 8080 ||
    port === 8443 ||
    (port >= 49152 && port <= 65534)
  );
}

const FINGERPRINT_PRESETS_TLS = [
  "chrome",
  "firefox",
  "safari",
  "ios",
  "android",
  "edge",
  "360",
  "qq",
  "random",
  "randomized",
  "randomizednoalpn",
  "unsafe",
];

const FINGERPRINT_PRESETS_REALITY = [
  "chrome",
  "firefox",
  "safari",
  "ios",
  "android",
  "edge",
  "360",
  "qq",
  "random",
  "randomized",
  "randomizednoalpn",
];

const SS_CIPHER_PRESETS = [
  "2022-blake3-aes-128-gcm",
  "2022-blake3-aes-256-gcm",
  "2022-blake3-chacha20-poly1305",
  "aes-256-gcm",
  "aes-128-gcm",
  "chacha20-ietf-poly1305",
  "chacha20-poly1305",
  "xchacha20-ietf-poly1305",
  "xchacha20-poly1305",
];

const OUTBOUND_DOMAIN_STRATEGIES = [
  "AsIs",
  "UseIP",
  "UseIPv4",
  "UseIPv6",
  "UseIPv4v6",
  "UseIPv6v4",
  "ForceIP",
  "ForceIPv4",
  "ForceIPv6",
  "ForceIPv4v6",
  "ForceIPv6v4",
];

const STREAM_PROTOCOLS = new Set(["vless", "vmess", "trojan", "shadowsocks"]);
const REALITY_PROTOCOLS = new Set(["vless", "trojan"]);
const REALITY_NETWORKS = new Set(["tcp", "raw", "grpc", "xhttp"]);

function supportsTransportTab(protocol: string): boolean {
  return STREAM_PROTOCOLS.has(protocol) || protocol === "hysteria2";
}

function supportsSecurityTab(protocol: string, network: string): boolean {
  if (protocol === "hysteria2" || protocol === "http") return true;
  if (!STREAM_PROTOCOLS.has(protocol)) return false;
  return network !== "kcp";
}

function supportsReality(protocol: string, network: string): boolean {
  return REALITY_PROTOCOLS.has(protocol) && REALITY_NETWORKS.has(network);
}

function supportsTlsFlow(protocol: string, network: string, security: string): boolean {
  return (
    protocol === "vless" &&
    (network === "tcp" || network === "raw") &&
    (security === "tls" || security === "reality")
  );
}

function supportsVisionSeed(
  protocol: string,
  network: string,
  security: string,
  flow: string,
): boolean {
  return (
    supportsTlsFlow(protocol, network, security) &&
    (flow === "xtls-rprx-vision" || flow === "xtls-rprx-vision-udp443")
  );
}

function getFinalMaskFamily(protocol: string, network: string): "tcp" | "udp" | "none" {
  if (protocol === "wireguard" || protocol === "hysteria2") return "udp";
  if (protocol === "socks" || protocol === "http") return "none";
  if (network === "kcp") return "udp";
  return "tcp";
}

interface FinalMaskTemplate {
  label: string;
  family: "tcp" | "udp" | "quic";
  json: string;
}

const FINALMASK_TEMPLATES: FinalMaskTemplate[] = [
  {
    label: "fragment (TCP)",
    family: "tcp",
    json: JSON.stringify(
      {
        tcp: [
          {
            type: "fragment",
            settings: {
              packets: "tlshello",
              length: "100-200",
              delay: "10-20",
              maxSplit: "3-6",
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    label: "header-custom (TCP)",
    family: "tcp",
    json: JSON.stringify(
      {
        tcp: [
          {
            type: "header-custom",
            settings: {
              clients: [[{ rand: 16, randRange: "0-255" }]],
              servers: [[{ rand: 16, randRange: "0-255" }]],
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    label: "sudoku (TCP)",
    family: "tcp",
    json: JSON.stringify(
      {
        tcp: [
          {
            type: "sudoku",
            settings: {
              password: "change-me",
              paddingMin: 16,
              paddingMax: 64,
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    label: "salamander (UDP)",
    family: "udp",
    json: JSON.stringify(
      {
        udp: [
          {
            type: "salamander",
            settings: {
              password: "change-me",
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    label: "udphop (UDP)",
    family: "udp",
    json: JSON.stringify(
      {
        udp: [
          {
            type: "udphop",
            settings: {
              mode: "intervalremote",
              interval: "30",
              remotePorts: "20000-50000",
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    label: "noise (UDP)",
    family: "udp",
    json: JSON.stringify(
      {
        udp: [
          {
            type: "noise",
            settings: {
              reset: 0,
              noise: [
                {
                  rand: "10-64",
                  randRange: "0-255",
                  delay: "10-20",
                },
              ],
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    label: "mkcp-legacy (UDP)",
    family: "udp",
    json: JSON.stringify(
      {
        udp: [
          {
            type: "mkcp-legacy",
            settings: {
              header: "dtls",
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    label: "xdns (UDP)",
    family: "udp",
    json: JSON.stringify(
      {
        udp: [
          {
            type: "xdns",
            settings: {
              domains: [{ names: ["t.example.com"] }],
              resolvers: [{ addrs: ["udp://8.8.8.8:53"] }],
            },
          },
        ],
      },
      null,
      2,
    ),
  },
  {
    label: "quicParams (BBR / Brutal)",
    family: "quic",
    json: JSON.stringify(
      {
        quicParams: {
          congestion: "bbr",
          bbrProfile: "standard",
          maxIdleTimeout: 30,
          keepAlivePeriod: 10,
        },
      },
      null,
      2,
    ),
  },
];

const XHTTP_EXTRA_TEMPLATE = JSON.stringify(
  {
    scMaxEachPostBytes: 1000000,
    scMinPostsIntervalMs: 30,
    xPaddingBytes: "100-1000",
    noGRPCHeader: false,
    xmux: {
      maxConcurrency: "16-32",
      hMaxRequestTimes: "600-900",
      hMaxReusableSecs: "1800-3000",
    },
  },
  null,
  2,
);

const SOCKOPT_TEMPLATE = JSON.stringify(
  {
    tcpFastOpen: true,
    tcpMptcp: true,
    tcpKeepAliveInterval: 30,
  },
  null,
  2,
);

const TECH_INPUT_PROPS = {
  autoCorrect: "off" as const,
  autoCapitalize: "none" as const,
  spellCheck: false,
};

function checkJSONStatus(raw: string): { valid: boolean; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: true };
  try {
    JSON.parse(trimmed);
    return { valid: true };
  } catch (err) {
    return { valid: false, error: (err as Error).message };
  }
}

function prettyFormatJSON(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return null;
  }
}

function JSONValidationPill({ raw }: { raw: string }) {
  const status = useMemo(() => checkJSONStatus(raw), [raw]);
  if (!raw.trim()) {
    return (
      <span className="rounded-full bg-[var(--bg-muted)] px-2 py-0.5 text-[10px] font-medium text-[var(--text-muted)]">
        Optional JSON
      </span>
    );
  }
  if (status.valid) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-[var(--status-success)]">
        <CheckCircle2 className="h-3 w-3" />
        Valid JSON
      </span>
    );
  }
  return (
    <span
      title={status.error}
      className="inline-flex items-center gap-1 rounded-full bg-red-500/15 px-2 py-0.5 text-[10px] font-semibold text-[var(--status-danger)]"
    >
      <AlertCircle className="h-3 w-3" />
      Invalid JSON
    </span>
  );
}

export function ProfileEditorModal({
  open,
  onClose,
  editingProfile,
  allProfiles,
  defaultSubscriptionID,
  coreStatus = null,
  hostOS,
  aetherInstalled = false,
  psiphonStatus = null,
  hysteriaInstalled = false,
  dnstunnelStatus = null,
  dnsPoolsVersion = 0,
  onOpenDNSScanner,
  aetherScanEvent = null,
  sniSpoofScanEvent = null,
  firefoxvpnStatus = null,
  firefoxvpnPingEvent = null,
  firefoxvpnRelayEvent = null,
  onRefreshCore,
  onSaved,
}: ProfileEditorModalProps) {
  const { pushToast } = useToast();
  const { t } = useI18n();
  const idPrefix = useId();
  const fpTlsListId = `${idPrefix}-fp-tls`;
  const fpRealityListId = `${idPrefix}-fp-reality`;
  const ssCipherListId = `${idPrefix}-ss-ciphers`;
  const tabRefs = useRef<Record<EditorTab, HTMLButtonElement | null>>({
    general: null,
    transport: null,
    security: null,
    finalmask: null,
    preview: null,
    ff_transport: null,
    ff_anticensor: null,
    ff_dns: null,
  });

  const [tab, setTab] = useState<EditorTab>("general");
  const [saving, setSaving] = useState(false);
  const prefersReducedMotion = useReducedMotion();
  const bodyScrollRef = useRef<HTMLDivElement>(null);
  const panelAnimRef = useRef<HTMLDivElement>(null);
  const prevTabRef = useRef<EditorTab>("general");
  const tabDirectionRef = useRef<number>(1);

  // General
  const [remark, setRemark] = useState("");
  const [protocol, setProtocol] = useState("vless");
  const [address, setAddress] = useState("");
  const [port, setPort] = useState(443);
  const [uuid, setUuid] = useState("");
  const [password, setPassword] = useState("");
  const [username, setUsername] = useState("");
  const [encryption, setEncryption] = useState("none");
  const [flow, setFlow] = useState("");
  const [testPre, setTestPre] = useState(0);
  const [testSeed, setTestSeed] = useState<[number, number, number, number]>([
    ...DEFAULT_VISION_SEED,
  ]);
  const [useCustomTestSeed, setUseCustomTestSeed] = useState(false);
  const [alterID, setAlterID] = useState(0);
  const [vmessSecurity, setVmessSecurity] = useState("auto");
  const [method, setMethod] = useState("2022-blake3-aes-128-gcm");
  const [uot, setUot] = useState(false);
  const [uotVersion, setUotVersion] = useState(2);

  // Hysteria2
  const [obfs, setObfs] = useState("");
  const [obfsPassword, setObfsPassword] = useState("");
  const [upMbps, setUpMbps] = useState("");
  const [downMbps, setDownMbps] = useState("");
  const [hyCongestion, setHyCongestion] = useState("");
  const [hyUDPIdleTimeout, setHyUDPIdleTimeout] = useState(0);
  const [hyMaxIdleTimeout, setHyMaxIdleTimeout] = useState(0);
  const [hyKeepAlivePeriod, setHyKeepAlivePeriod] = useState(0);
  const [hyDisablePMTU, setHyDisablePMTU] = useState(false);
  const [hyUDPHopPorts, setHyUDPHopPorts] = useState("");
  const [hyUDPHopInterval, setHyUDPHopInterval] = useState("");
  const [hyCore, setHyCore] = useState<"xray" | "hysteria">("xray");
  const [hyCfg, setHyCfg] = useState<HysteriaProfileConfig>({ run_mode: "bridge" });
  const [hyPreviewWarnings, setHyPreviewWarnings] = useState<string[]>([]);

  // WireGuard
  const [wgSecretKey, setWgSecretKey] = useState("");
  const [wgPublicKey, setWgPublicKey] = useState("");
  const [wgPresharedKey, setWgPresharedKey] = useState("");
  const [wgAddress, setWgAddress] = useState("10.0.0.2/32");
  const [wgAllowedIPs, setWgAllowedIPs] = useState("0.0.0.0/0, ::/0");
  const [wgKeepAlive, setWgKeepAlive] = useState(0);
  const [wgMTU, setWgMTU] = useState(1420);
  const [wgReserved, setWgReserved] = useState("");
  const [wgNoKernelTun, setWgNoKernelTun] = useState(false);
  const [wgRemoteDNS, setWgRemoteDNS] = useState("");
  const [customJSON, setCustomJSON] = useState("");

  // Transport & XHTTP
  const [network, setNetwork] = useState("tcp");
  const [host, setHost] = useState("");
  const [path, setPath] = useState("");
  const [mode, setMode] = useState("");
  const [serviceName, setServiceName] = useState("");
  const [authority, setAuthority] = useState("");
  const [grpcIdleTimeout, setGrpcIdleTimeout] = useState(0);
  const [grpcHealthCheckTimeout, setGrpcHealthCheckTimeout] = useState(0);
  const [grpcPermitWithoutStream, setGrpcPermitWithoutStream] = useState(false);
  const [grpcInitialWindowsSize, setGrpcInitialWindowsSize] = useState(0);
  const [grpcUserAgent, setGrpcUserAgent] = useState("");
  const [headerType, setHeaderType] = useState("");
  const [seed, setSeed] = useState("");
  const [kcpMTU, setKcpMTU] = useState(0);
  const [kcpTTI, setKcpTTI] = useState(0);
  const [kcpUplink, setKcpUplink] = useState(0);
  const [kcpDownlink, setKcpDownlink] = useState(0);
  const [kcpCwndMultiplier, setKcpCwndMultiplier] = useState(0);
  const [kcpMaxSendingWindow, setKcpMaxSendingWindow] = useState(0);
  const [wsHeartbeat, setWsHeartbeat] = useState(0);
  const [xhttpNoGRPCHeader, setXhttpNoGRPCHeader] = useState(false);
  const [xhttpNoSSEHeader, setXhttpNoSSEHeader] = useState(false);
  const [xhttpPaddingBytes, setXhttpPaddingBytes] = useState("");
  const [xhttpScMaxEachPostBytes, setXhttpScMaxEachPostBytes] = useState("");
  const [xhttpScMinPostsIntervalMs, setXhttpScMinPostsIntervalMs] = useState("");
  const [extraJSON, setExtraJSON] = useState("");
  const [xhttpRawJSON, setXhttpRawJSON] = useState("");

  // TLS & REALITY
  const [security, setSecurity] = useState("none");
  const [sni, setSni] = useState("");
  const [fingerprint, setFingerprint] = useState("chrome");
  const [tlsMinVersion, setTlsMinVersion] = useState("");
  const [tlsMaxVersion, setTlsMaxVersion] = useState("");
  const [alpn, setAlpn] = useState("");
  const [allowInsecure, setAllowInsecure] = useState(false);
  const [echConfigList, setEchConfigList] = useState("");
  const [echForceQuery, setEchForceQuery] = useState("");
  const [verifyPeerCertByName, setVerifyPeerCertByName] = useState("");
  const [pinnedPeerCertSha256, setPinnedPeerCertSha256] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [shortID, setShortID] = useState("");
  const [spiderX, setSpiderX] = useState("");
  const [mldsa65Verify, setMldsa65Verify] = useState("");

  // FinalMask, Chain Proxy, Outbound Routing & Sockopt
  const [finalMaskJSON, setFinalMaskJSON] = useState("");
  const [sockoptJSON, setSockoptJSON] = useState("");
  const [dialMode, setDialMode] = useState("");
  const [sendThrough, setSendThrough] = useState("");
  const [targetStrategy, setTargetStrategy] = useState("");
  const [dialerProxyID, setDialerProxyID] = useState<string>("");
  const [aetherCfg, setAetherCfg] = useState<AetherProfileConfig>({
    ...DEFAULT_AETHER_CFG,
  });
  const [dnsTunnelCfg, setDnsTunnelCfg] = useState<DNSTunnelProfileConfig>({
    ...DEFAULT_DNSTUNNEL_CFG,
  });
  const [psiphonCfg, setPsiphonCfg] = useState<PsiphonProfileConfig>({
    mode: "auto",
    run_mode: "bridge",
  });
  const [ffCfg, setFFCfg] = useState<FirefoxVPNProfileConfig>({
    ...DEFAULT_FIREFOXVPN_CFG,
  });
  const [psiPreviewMode, setPsiPreviewMode] = useState("");

  // Preview
  const [previewJSON, setPreviewJSON] = useState("");
  const [previewErr, setPreviewErr] = useState("");
  const [loadingPreview, setLoadingPreview] = useState(false);

  // Hydrate form whenever modal opens or target profile changes
  useEffect(() => {
    if (!open) return;
    setTab("general");
    setPreviewJSON("");
    setPreviewErr("");

    if (!editingProfile) {
      setRemark("");
      setProtocol("vless");
      setAddress("");
      setPort(443);
      setUuid("");
      setPassword("");
      setUsername("");
      setEncryption("none");
      setFlow("");
      setTestPre(0);
      setTestSeed([...DEFAULT_VISION_SEED]);
      setUseCustomTestSeed(false);
      setAlterID(0);
      setVmessSecurity("auto");
      setMethod("2022-blake3-aes-128-gcm");
      setUot(false);
      setUotVersion(2);

      setObfs("");
      setObfsPassword("");
      setUpMbps("");
      setDownMbps("");
      setHyCongestion("");
      setHyUDPIdleTimeout(0);
      setHyMaxIdleTimeout(0);
      setHyKeepAlivePeriod(0);
      setHyDisablePMTU(false);
      setHyUDPHopPorts("");
      setHyUDPHopInterval("");
      setHyCore("xray");
      setHyCfg({ run_mode: "bridge" });
      setHyPreviewWarnings([]);
      setFFCfg({ ...DEFAULT_FIREFOXVPN_CFG });

      setWgSecretKey("");
      setWgPublicKey("");
      setWgPresharedKey("");
      setWgAddress("10.0.0.2/32");
      setWgAllowedIPs("0.0.0.0/0, ::/0");
      setWgKeepAlive(0);
      setWgMTU(1420);
      setWgReserved("");
      setWgNoKernelTun(false);
      setWgRemoteDNS("");
      setCustomJSON("");

      setNetwork("tcp");
      setHost("");
      setPath("");
      setMode("");
      setServiceName("");
      setAuthority("");
      setGrpcIdleTimeout(0);
      setGrpcHealthCheckTimeout(0);
      setGrpcPermitWithoutStream(false);
      setGrpcInitialWindowsSize(0);
      setGrpcUserAgent("");
      setHeaderType("");
      setSeed("");
      setKcpMTU(0);
      setKcpTTI(0);
      setKcpUplink(0);
      setKcpDownlink(0);
      setKcpCwndMultiplier(0);
      setKcpMaxSendingWindow(0);
      setWsHeartbeat(0);
      setXhttpNoGRPCHeader(false);
      setXhttpNoSSEHeader(false);
      setXhttpPaddingBytes("");
      setXhttpScMaxEachPostBytes("");
      setXhttpScMinPostsIntervalMs("");
      setExtraJSON("");
      setXhttpRawJSON("");

      setSecurity("reality");
      setSni("");
      setFingerprint("chrome");
      setTlsMinVersion("");
      setTlsMaxVersion("");
      setAlpn("");
      setAllowInsecure(false);
      setEchConfigList("");
      setEchForceQuery("");
      setVerifyPeerCertByName("");
      setPinnedPeerCertSha256("");
      setPublicKey("");
      setShortID("");
      setSpiderX("");
      setMldsa65Verify("");

      setFinalMaskJSON("");
      setSockoptJSON("");
      setDialMode("");
      setSendThrough("");
      setTargetStrategy("");
      setDialerProxyID("");
      setAetherCfg({ ...DEFAULT_AETHER_CFG });
      setDnsTunnelCfg({ ...DEFAULT_DNSTUNNEL_CFG });
      setPsiphonCfg({ mode: "auto", run_mode: "bridge" });
      return;
    }

    const p = editingProfile;
    const s = p.settings || {};
    const proto = p.is_custom ? "custom" : p.protocol || "vless";
    setRemark(p.remark || "");
    setProtocol(proto);
    setAddress(p.address || "");
    setPort(proto === "aether" ? p.port || 0 : proto === "dnstunnel" ? p.port || 53 : p.port || 443);
    setDnsTunnelCfg(
      s.dnstunnel
        ? { ...DEFAULT_DNSTUNNEL_CFG, ...s.dnstunnel }
        : { ...DEFAULT_DNSTUNNEL_CFG },
    );
    setUuid(s.uuid || "");
    setPassword(s.password || "");
    setUsername(s.username || "");
    setEncryption(s.encryption || "none");
    setFlow(s.flow || "");
    setTestPre(s.testpre || 0);
    if (Array.isArray(s.testseed) && s.testseed.length >= 4) {
      setTestSeed([s.testseed[0], s.testseed[1], s.testseed[2], s.testseed[3]]);
      setUseCustomTestSeed(true);
    } else {
      setTestSeed([...DEFAULT_VISION_SEED]);
      setUseCustomTestSeed(false);
    }
    setAlterID(s.alter_id || 0);
    setVmessSecurity(s.security || "auto");
    setMethod(s.method || "aes-256-gcm");
    setUot(Boolean(s.uot));
    setUotVersion(s.uot_version === 1 || s.uot_version === 2 ? s.uot_version : 2);

    setObfs(s.obfs || "");
    setObfsPassword(s.obfs_password || "");
    setUpMbps(s.up_mbps && s.up_mbps > 0 ? String(s.up_mbps) : "");
    setDownMbps(s.down_mbps && s.down_mbps > 0 ? String(s.down_mbps) : "");
    setHyCongestion(s.hy_congestion || "");
    setHyUDPIdleTimeout(s.hy_udp_idle_timeout || 0);
    setHyMaxIdleTimeout(s.hy_max_idle_timeout || 0);
    setHyKeepAlivePeriod(s.hy_keep_alive_period || 0);
    setHyDisablePMTU(Boolean(s.hy_disable_pmtu));
    setHyUDPHopPorts(s.hy_udphop_ports || "");
    setHyUDPHopInterval(s.hy_udphop_interval || "");
    setHyCore(s.hy_core === "hysteria" ? "hysteria" : "xray");
    setHyCfg({ run_mode: "bridge", ...(s.hysteria || {}) });
    setHyPreviewWarnings([]);

    setWgSecretKey(s.wg_secret_key || "");
    setWgPublicKey(s.wg_public_key || "");
    setWgPresharedKey(s.wg_preshared_key || "");
    setWgAddress((s.wg_address || []).join(", "));
    setWgAllowedIPs((s.wg_allowed_ips || []).join(", "));
    setWgKeepAlive(s.wg_keep_alive || 0);
    setWgMTU(s.wg_mtu || 1420);
    setWgReserved((s.wg_reserved || []).join(", "));
    setWgNoKernelTun(Boolean(s.wg_no_kernel_tun));
    setWgRemoteDNS((s.wg_remote_dns || []).join(", "));
    setCustomJSON(s.custom_json || "");

    const rawNet = s.network || p.network || "tcp";
    const normNet =
      proto === "hysteria2"
        ? "hysteria"
        : rawNet === "splithttp"
          ? "xhttp"
          : rawNet;
    setNetwork(normNet);
    setHost(s.host || "");
    setPath(s.path || "");
    setMode(s.mode || "");
    setServiceName(s.service_name || "");
    setAuthority(s.authority || "");
    setGrpcIdleTimeout(s.grpc_idle_timeout || 0);
    setGrpcHealthCheckTimeout(s.grpc_health_check_timeout || 0);
    setGrpcPermitWithoutStream(Boolean(s.grpc_permit_without_stream));
    setGrpcInitialWindowsSize(s.grpc_initial_windows_size || 0);
    setGrpcUserAgent(s.grpc_user_agent || "");
    setHeaderType(s.header_type || "");
    setSeed(s.seed || (normNet === "kcp" ? s.path || "" : ""));
    setKcpMTU(s.kcp_mtu || 0);
    setKcpTTI(s.kcp_tti || 0);
    setKcpUplink(s.kcp_uplink || 0);
    setKcpDownlink(s.kcp_downlink || 0);
    setKcpCwndMultiplier(s.kcp_cwnd_multiplier || 0);
    setKcpMaxSendingWindow(s.kcp_max_sending_window || 0);
    setWsHeartbeat(s.ws_heartbeat || 0);
    setXhttpNoGRPCHeader(Boolean(s.xhttp_no_grpc_header));
    setXhttpNoSSEHeader(Boolean(s.xhttp_no_sse_header));
    setXhttpPaddingBytes(s.xhttp_padding_bytes || "");
    setXhttpScMaxEachPostBytes(s.xhttp_sc_max_each_post_bytes || "");
    setXhttpScMinPostsIntervalMs(s.xhttp_sc_min_posts_interval_ms || "");
    setExtraJSON(prettyFormatJSON(s.extra_json || "") ?? (s.extra_json || ""));
    setXhttpRawJSON(
      prettyFormatJSON(s.xhttp_raw_json || "") ?? (s.xhttp_raw_json || ""),
    );

    const rawSec = s.tls || p.security || "none";
    const effSec =
      proto === "hysteria2"
        ? "tls"
        : proto === "wireguard" || proto === "socks" || normNet === "kcp"
          ? "none"
          : rawSec;
    setSecurity(effSec);
    setSni(s.sni || "");
    setFingerprint(s.fingerprint || "");
    setTlsMinVersion(s.tls_min_version || "");
    setTlsMaxVersion(s.tls_max_version || "");
    setAlpn((s.alpn || []).join(","));
    setAllowInsecure(Boolean(s.allow_insecure));
    setEchConfigList(s.ech_config_list || "");
    setEchForceQuery(s.ech_force_query || "");
    setVerifyPeerCertByName(s.verify_peer_cert_by_name || "");
    setPinnedPeerCertSha256(s.pinned_peer_cert_sha256 || "");
    setPublicKey(s.public_key || "");
    setShortID(s.short_id || "");
    setSpiderX(s.spider_x || "");
    setMldsa65Verify(s.mldsa65_verify || "");

    setFinalMaskJSON(
      prettyFormatJSON(s.finalmask_json || "") ?? (s.finalmask_json || ""),
    );
    setSockoptJSON(
      prettyFormatJSON(s.sockopt_json || "") ?? (s.sockopt_json || ""),
    );
    setDialMode(s.dial_mode || "");
    setSendThrough(s.send_through || "");
    setTargetStrategy(s.target_strategy || s.wg_domain_strategy || "");
    setDialerProxyID(
      s.dialer_proxy_id != null && s.dialer_proxy_id > 0
        ? String(s.dialer_proxy_id)
        : "",
    );
    setAetherCfg({
      ...DEFAULT_AETHER_CFG,
      ...(s.aether || {}),
    });
    setPsiphonCfg({
      mode: "auto",
      run_mode: "bridge",
      ...(s.psiphon || {}),
    });
    setFFCfg({
      ...DEFAULT_FIREFOXVPN_CFG,
      ...(s.firefoxvpn || {}),
      selection_mode:
        s.firefoxvpn?.selection_mode ||
        (s.firefoxvpn?.server
          ? "server"
          : s.firefoxvpn?.country
            ? "country"
            : "fastest"),
    });
  }, [open, editingProfile]);

  const isNativeHysteria = protocol === "hysteria2" && hyCore === "hysteria";
  const activeCoreId = getProfileCoreId({
    protocol,
    settings: { hy_core: hyCore },
  });
  const activeCoreTheme = CORE_THEME[activeCoreId];
  const canTransport = supportsTransportTab(protocol);
  const canSecurity = supportsSecurityTab(protocol, network);
  const canReality = supportsReality(protocol, network);
  const canFlow = supportsTlsFlow(protocol, network, security);
  const canVisionSeed = supportsVisionSeed(protocol, network, security, flow);
  const fmFamily = getFinalMaskFamily(protocol, network);

  const visibleFinalMaskTemplates = useMemo(() => {
    if (fmFamily === "none") return [];
    return FINALMASK_TEMPLATES.filter((t) => {
      if (t.family === "quic") {
        return protocol === "hysteria2" || (STREAM_PROTOCOLS.has(protocol) && network === "xhttp");
      }
      return t.family === fmFamily;
    });
  }, [fmFamily, protocol, network]);

  const tabItems: { id: EditorTab; label: string; badge?: string }[] = useMemo(() => {
    if (protocol === "custom") {
      return [{ id: "general", label: t("editor.tabCustomJson") }];
    }
    if (protocol === "aether") {
      return [
        {
          id: "general",
          label: t("editor.tabAetherCore"),
          badge: aetherCfg.protocol || "masque",
        },
        {
          id: "security",
          label: t("editor.tabAetherSecurity"),
          badge: aetherCfg.ech ? "ECH" : aetherCfg.fragment ? "FRAG" : undefined,
        },
        {
          id: "finalmask",
          label: t("editor.tabAetherExit"),
          badge: dialerProxyID ? "CHAIN" : aetherCfg.team ? "ZT" : undefined,
        },
        { id: "preview", label: t("editor.tabCliPreview") },
      ];
    }

    if (protocol === "psiphon") {
      return [
        {
          id: "general",
          label: t("editor.tabGeneral"),
          badge: psiphonCfg.region || psiphonCfg.mode || "auto",
        },
        {
          id: "transport",
          label: t("psi.tabCdnAdvanced"),
          badge: psiphonCfg.cdn_sets?.length ? `${psiphonCfg.cdn_sets.length} CDN` : undefined,
        },
        {
          id: "finalmask",
          label: t("editor.tabChainAdvanced"),
          badge: dialerProxyID ? "CHAIN" : undefined,
        },
        { id: "preview", label: t("psi.tabPreview") },
      ];
    }

    if (protocol === "dnstunnel") {
      return [
        {
          id: "general",
          label: t("editor.tabGeneral"),
          badge:
            dnsTunnelCfg.engine === "cottendns" &&
            dnsTunnelCfg.cotten?.tunnel_mode === "cottenmax"
              ? "CottenMax"
              : dnsTunnelCfg.engine || "cottendns",
        },
        { id: "transport", label: t("dnstunnel.tabTransport") },
        { id: "finalmask", label: t("dnstunnel.tabResolvers") },
        { id: "preview", label: t("dnstunnel.tabPreview") },
      ];
    }

    if (protocol === "firefoxvpn") {
      return [
        {
          id: "general",
          label: t("editor.tabGeneral"),
          badge:
            ffCfg.selection_mode === "country" && ffCfg.country
              ? ffCfg.country.toUpperCase()
              : ffCfg.selection_mode || "fastest",
        },
        {
          id: "ff_transport",
          label: t("firefoxvpn.tabTransport"),
          badge: (ffCfg.transport || "h2").toUpperCase(),
        },
        {
          id: "ff_anticensor",
          label: t("firefoxvpn.tabAntiCensor"),
          badge: ffCfg.warp_only
            ? "WARP"
            : ffCfg.api_relay_enabled
              ? "RELAY"
              : ffCfg.hello_split && ffCfg.hello_split !== "off"
                ? "SPLIT"
                : undefined,
        },
        {
          id: "ff_dns",
          label: t("firefoxvpn.tabDnsPreview"),
        },
      ];
    }

    if (isNativeHysteria) {
      return [
        {
          id: "general",
          label: t("editor.tabGeneral"),
          badge: hyCfg.run_mode === "standalone" ? "DIRECT" : "BRIDGE",
        },
        {
          id: "transport",
          label: t("editor.tabQuicHop"),
          badge: hyUDPHopPorts.trim() ? "HOP" : "QUIC",
        },
        {
          id: "security",
          label: "TLS",
          badge: hyCfg.client_cert_path || hyCfg.client_cert_pem ? "mTLS" : "TLS",
        },
        {
          id: "finalmask",
          label: t("hy.tabAdvanced"),
          badge: hyCfg.realm?.ip_mode || hyCfg.realm?.stun_servers?.length ? "REALM" : undefined,
        },
        { id: "preview", label: t("hy.tabYamlPreview") },
      ];
    }

    const items: { id: EditorTab; label: string; badge?: string }[] = [
      { id: "general", label: t("editor.tabGeneral") },
    ];

    if (canTransport) {
      if (protocol === "hysteria2") {
        items.push({
          id: "transport",
          label: t("editor.tabQuicHop"),
          badge: hyUDPHopPorts.trim() ? "HOP" : hyCongestion || "QUIC",
        });
      } else {
        items.push({
          id: "transport",
          label:
            network === "xhttp"
              ? t("editor.tabTransportXhttp")
              : t("editor.tabTransport"),
          badge: network === "xhttp" ? mode || "auto" : network,
        });
      }
    }

    if (canSecurity) {
      items.push({
        id: "security",
        label: canReality ? "TLS / REALITY" : "TLS",
        badge:
          protocol === "hysteria2"
            ? "TLS"
            : security !== "none"
              ? security
              : undefined,
      });
    }

    items.push({
      id: "finalmask",
      label:
        fmFamily === "none"
          ? t("editor.tabChainAdvanced")
          : t("editor.tabFinalMaskAdvanced"),
      badge: dialerProxyID
        ? "CHAIN"
        : DIAL_MODE_PROTOCOLS.has(protocol) && isDecoy222DialMode(dialMode)
          ? "SPOOF"
          : DIAL_MODE_PROTOCOLS.has(protocol) && dialMode.trim()
            ? "DIAL"
            : fmFamily !== "none" && finalMaskJSON.trim()
              ? "MASK"
              : undefined,
    });

    items.push({ id: "preview", label: t("editor.tabOutboundJson") });
    return items;
  }, [
    protocol,
    isNativeHysteria,
    hyCfg.run_mode,
    hyCfg.client_cert_path,
    hyCfg.client_cert_pem,
    hyCfg.realm?.ip_mode,
    hyCfg.realm?.stun_servers?.length,
    aetherCfg.protocol,
    aetherCfg.ech,
    aetherCfg.fragment,
    aetherCfg.team,
    psiphonCfg.region,
    psiphonCfg.mode,
    psiphonCfg.cdn_sets?.length,
    dnsTunnelCfg.engine,
    dnsTunnelCfg.cotten?.tunnel_mode,
    ffCfg.selection_mode,
    ffCfg.country,
    ffCfg.transport,
    ffCfg.warp_only,
    ffCfg.api_relay_enabled,
    ffCfg.hello_split,
    canTransport,
    canSecurity,
    canReality,
    fmFamily,
    hyUDPHopPorts,
    hyCongestion,
    network,
    mode,
    security,
    finalMaskJSON,
    dialMode,
    dialerProxyID,
    t,
  ]);

  // If the current tab disappears after changing protocol/network, fall back cleanly to General.
  useEffect(() => {
    if (!tabItems.some((item) => item.id === tab)) {
      setTab("general");
    }
  }, [tabItems, tab]);

  const buildPayload = useCallback((): Partial<Profile> => {
    const isCustom = protocol === "custom";
    const subID =
      editingProfile !== null
        ? (editingProfile.subscription_id ?? null)
        : defaultSubscriptionID;

    if (isCustom) {
      return {
        subscription_id: subID,
        remark: remark.trim() || "Custom Xray JSON",
        protocol: "custom",
        address: "",
        port: 0,
        network: "custom",
        security: "custom",
        is_custom: true,
        settings: { custom_json: customJSON },
      };
    }

    if (protocol === "aether") {
      const ap = (aetherCfg.protocol || "masque").toLowerCase();
      const tr = (aetherCfg.transport || "h3").toLowerCase();
      const overMasque =
        ap === "masque" || ap === "mim" || ap === "wg-over-masque";
      const twoHops = ap === "gool" || ap === "mim" || ap === "wg-over-masque";
      const rawSNI = aetherCfg.masque_sni?.trim();
      const cleanedSNI =
        rawSNI && rawSNI.toLowerCase() !== "auto" ? rawSNI : undefined;
      const rawNAT64 = aetherCfg.nat64?.trim();
      const cleanedNAT64 =
        ap === "wg-over-masque" && rawNAT64 && rawNAT64.toLowerCase() !== "auto"
          ? rawNAT64
          : undefined;
      const openerVal =
        overMasque && tr !== "h2" && aetherCfg.opener && aetherCfg.opener !== "auto"
          ? aetherCfg.opener
          : undefined;
      const cleanedAether: AetherProfileConfig = {
        protocol: ap,
        transport: overMasque ? tr : undefined,
        handshake_via:
          overMasque && tr !== "h2"
            ? aetherCfg.handshake_via?.trim() || undefined
            : undefined,
        nat64: cleanedNAT64,
        opener: openerVal,
        no_quic_v2:
          overMasque && tr !== "h2" && !openerVal && aetherCfg.no_quic_v2
            ? true
            : undefined,
        scan_mode: aetherCfg.scan_mode || "balanced",
        noize: aetherCfg.noize || "auto",
        ip_version: aetherCfg.ip_version || "v4",
        quick_reconnect: aetherCfg.quick_reconnect,
        outer_endpoint: twoHops ? aetherCfg.outer_endpoint?.trim() || undefined : undefined,
        inner_endpoint: twoHops ? aetherCfg.inner_endpoint?.trim() || undefined : undefined,
        h2_peer: overMasque ? aetherCfg.h2_peer?.trim() || undefined : undefined,
        masque_sni: cleanedSNI,
        tls_verify: aetherCfg.tls_verify || undefined,
        insecure: aetherCfg.insecure || undefined,
        fingerprint: aetherCfg.fingerprint?.trim() || undefined,
        fragment: aetherCfg.fragment || undefined,
        fragment_size: aetherCfg.fragment ? aetherCfg.fragment_size?.trim() || undefined : undefined,
        fragment_delay: aetherCfg.fragment ? aetherCfg.fragment_delay?.trim() || undefined : undefined,
        ech: aetherCfg.ech || undefined,
        ech_config: aetherCfg.ech ? aetherCfg.ech_config?.trim() || undefined : undefined,
        ech_dns: aetherCfg.ech ? aetherCfg.ech_dns?.trim() || undefined : undefined,
        ech_domain: aetherCfg.ech ? aetherCfg.ech_domain?.trim() || undefined : undefined,
        dns: aetherCfg.dns?.trim() || undefined,
        exit_loc: aetherCfg.exit_loc?.trim().toUpperCase() || undefined,
        exit_loc_secs: aetherCfg.exit_loc_secs || undefined,
        keepalive: aetherCfg.keepalive || undefined,
        no_profile_retry: aetherCfg.no_profile_retry || undefined,
        no_data_check: aetherCfg.no_data_check || undefined,
        validate_secs: aetherCfg.validate_secs || undefined,
        startup_secs: aetherCfg.startup_secs || undefined,
        reconnect_secs: aetherCfg.reconnect_secs || undefined,
        perf: aetherCfg.perf?.trim() || undefined,
        team: aetherCfg.team?.trim() || undefined,
        access_client_id: aetherCfg.access_client_id?.trim() || undefined,
        access_client_secret: aetherCfg.access_client_secret?.trim() || undefined,
        access_token: aetherCfg.access_token?.trim() || undefined,
        gateway: aetherCfg.gateway || undefined,
        api_address: aetherCfg.api_address?.trim() || undefined,
        api_sni: aetherCfg.api_sni?.trim() || undefined,
        api_host: aetherCfg.api_host?.trim() || undefined,
        route_block: aetherCfg.route_block?.trim() || undefined,
        route_direct: aetherCfg.route_direct?.trim() || undefined,
        custom_args: aetherCfg.custom_args?.trim() || undefined,
        psiphon_mode: aetherCfg.psiphon_mode || undefined,
        psiphon:
          aetherCfg.psiphon_mode && aetherCfg.psiphon_mode !== "off"
            ? aetherCfg.psiphon
            : undefined,
      };
      return {
        subscription_id: subID,
        remark: remark.trim() || `Aether (${ap.toUpperCase()})`,
        protocol: "aether",
        address: twoHops ? "" : address.trim(),
        port: twoHops || !address.trim() ? 0 : Number(port) || 443,
        network: overMasque ? `${ap}-${tr}` : ap,
        security: aetherCfg.ech ? "ech" : "warp",
        is_custom: false,
        settings: {
          aether: cleanedAether,
          dialer_proxy_id: dialerProxyID ? Number(dialerProxyID) : null,
        },
      };
    }

    const splitCSV = (raw: string) =>
      raw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

    if (protocol === "psiphon") {
      const reg = (psiphonCfg.region || "").trim().toUpperCase();
      return {
        subscription_id: subID,
        remark: remark.trim() || (reg ? `Psiphon ${reg}` : "Psiphon"),
        protocol: "psiphon",
        address: "",
        port: 0,
        network: psiphonCfg.mode || "auto",
        security: "psiphon",
        is_custom: false,
        settings: {
          psiphon: {
            ...psiphonCfg,
            region: reg || undefined,
          },
          dialer_proxy_id: dialerProxyID ? Number(dialerProxyID) : null,
        },
      };
    }

    if (protocol === "dnstunnel") {
      const domains = (dnsTunnelCfg.domains || []).filter(Boolean);
      const primaryDomain = domains[0] || address.trim();
      return {
        subscription_id: subID,
        remark: remark.trim() || primaryDomain || "DNS Tunnel",
        protocol: "dnstunnel",
        address: primaryDomain,
        port: 53,
        network: "udp",
        security: "none",
        is_custom: false,
        settings: {
          dnstunnel: {
            ...dnsTunnelCfg,
            domains: domains.length > 0 ? domains : primaryDomain ? [primaryDomain] : [],
          },
          dialer_proxy_id: dialerProxyID ? Number(dialerProxyID) : null,
        },
      };
    }

    if (protocol === "firefoxvpn") {
      const selMode = ffCfg.selection_mode || "fastest";
      const effCountry =
        selMode === "fastest" || selMode === "recommended"
          ? selMode
          : selMode === "server"
            ? ""
            : (ffCfg.country || "").trim().toLowerCase();
      const customSrv = selMode === "server" ? (ffCfg.server || "").trim() : "";
      const effAddr =
        selMode === "server"
          ? customSrv || "custom"
          : effCountry || "fastest";
      const autoRemark =
        selMode === "country" && effCountry
          ? `Firefox VPN (${effCountry.toUpperCase()})`
          : selMode === "server" && customSrv
            ? `Firefox VPN (${customSrv})`
            : selMode === "recommended"
              ? "Firefox VPN (Recommended)"
              : "Firefox VPN (Fastest)";
      const hasChain = Boolean(dialerProxyID);
      return {
        subscription_id: subID,
        remark: remark.trim() || autoRemark,
        protocol: "firefoxvpn",
        address: effAddr,
        port: 443,
        network: ffCfg.transport || "h2",
        security: "tls",
        is_custom: false,
        settings: {
          firefoxvpn: {
            ...ffCfg,
            selection_mode: selMode,
            country: effCountry,
            server: customSrv || undefined,
            warp_enabled: hasChain ? false : ffCfg.warp_enabled,
          },
          dialer_proxy_id: dialerProxyID ? Number(dialerProxyID) : null,
        },
      };
    }

    if (protocol === "wireguard") {
      const wgAddrList = splitCSV(wgAddress);
      const wgAllowList = splitCSV(wgAllowedIPs);
      const wgDNSList = splitCSV(wgRemoteDNS);
      const wgResList = wgReserved
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .map((s) => Number(s))
        .filter((n) => Number.isFinite(n));

      const settings: ProfileSettings = {
        wg_secret_key: wgSecretKey.trim() || undefined,
        wg_public_key: wgPublicKey.trim() || undefined,
        wg_preshared_key: wgPresharedKey.trim() || undefined,
        wg_address: wgAddrList.length > 0 ? wgAddrList : undefined,
        wg_allowed_ips: wgAllowList.length > 0 ? wgAllowList : undefined,
        wg_keep_alive: wgKeepAlive > 0 ? Number(wgKeepAlive) : undefined,
        wg_mtu: wgMTU > 0 ? Number(wgMTU) : undefined,
        wg_reserved: wgResList.length > 0 ? wgResList : undefined,
        wg_no_kernel_tun: wgNoKernelTun || undefined,
        wg_remote_dns: wgDNSList.length > 0 ? wgDNSList : undefined,
        finalmask_json: finalMaskJSON.trim() || undefined,
        sockopt_json: sockoptJSON.trim() || undefined,
        send_through: sendThrough.trim() || undefined,
        target_strategy: targetStrategy.trim() || undefined,
        dialer_proxy_id: dialerProxyID ? Number(dialerProxyID) : null,
      };
      return {
        subscription_id: subID,
        remark: remark.trim() || address.trim(),
        protocol: "wireguard",
        address: address.trim(),
        port: Number(port) || 51820,
        network: "udp",
        security: "none",
        is_custom: false,
        settings,
      };
    }

    const effNetwork =
      protocol === "hysteria2"
        ? "hysteria"
        : protocol === "socks" || protocol === "http"
          ? "tcp"
          : network;

    let effSecurity = security;
    if (protocol === "hysteria2") {
      effSecurity = "tls";
    } else if (protocol === "socks" || effNetwork === "kcp") {
      effSecurity = "none";
    } else if (effSecurity === "reality" && !supportsReality(protocol, effNetwork)) {
      effSecurity = "tls";
    }

    const alpnList = splitCSV(alpn);
    const allowFlow = supportsTlsFlow(protocol, effNetwork, effSecurity);
    const effFlow = allowFlow ? flow.trim() : "";
    const hasVisionFlow =
      effFlow === "xtls-rprx-vision" || effFlow === "xtls-rprx-vision-udp443";

    const settings: ProfileSettings = {
      uuid:
        protocol === "vless" || protocol === "vmess"
          ? uuid.trim() || undefined
          : undefined,
      password:
        protocol !== "vless" && protocol !== "vmess"
          ? password.trim() || undefined
          : undefined,
      username:
        protocol === "socks" || protocol === "http"
          ? username.trim() || undefined
          : undefined,
      method: protocol === "shadowsocks" ? method.trim() || undefined : undefined,
      encryption:
        protocol === "vless" ? encryption.trim() || "none" : undefined,
      flow: effFlow || undefined,
      testpre: hasVisionFlow && testPre > 0 ? Number(testPre) : undefined,
      testseed:
        hasVisionFlow && useCustomTestSeed ? [...testSeed] : undefined,
      alter_id: protocol === "vmess" ? Number(alterID) || 0 : undefined,
      security:
        protocol === "vmess" ? vmessSecurity.trim() || "auto" : undefined,
      uot: protocol === "shadowsocks" && uot ? true : undefined,
      uot_version:
        protocol === "shadowsocks" && uot && (uotVersion === 1 || uotVersion === 2)
          ? uotVersion
          : undefined,
      obfs: protocol === "hysteria2" ? obfs.trim() || undefined : undefined,
      obfs_password:
        protocol === "hysteria2" && obfs ? obfsPassword.trim() || undefined : undefined,
      up_mbps:
        protocol === "hysteria2" && Math.max(0, Math.floor(Number(upMbps) || 0)) > 0
          ? Math.max(0, Math.floor(Number(upMbps) || 0))
          : undefined,
      down_mbps:
        protocol === "hysteria2" && Math.max(0, Math.floor(Number(downMbps) || 0)) > 0
          ? Math.max(0, Math.floor(Number(downMbps) || 0))
          : undefined,
      hy_congestion:
        protocol === "hysteria2" ? hyCongestion.trim() || undefined : undefined,
      hy_udp_idle_timeout:
        protocol === "hysteria2" && hyUDPIdleTimeout >= 2
          ? Number(hyUDPIdleTimeout)
          : undefined,
      hy_max_idle_timeout:
        protocol === "hysteria2" && hyMaxIdleTimeout >= 4
          ? Number(hyMaxIdleTimeout)
          : undefined,
      hy_keep_alive_period:
        protocol === "hysteria2" && hyKeepAlivePeriod >= 2
          ? Number(hyKeepAlivePeriod)
          : undefined,
      hy_disable_pmtu:
        protocol === "hysteria2" && hyDisablePMTU ? true : undefined,
      hy_udphop_ports:
        protocol === "hysteria2" ? hyUDPHopPorts.trim() || undefined : undefined,
      hy_udphop_interval:
        protocol === "hysteria2" && (hyUDPHopPorts.trim() || hyCore === "hysteria")
          ? hyUDPHopInterval.trim() || undefined
          : undefined,
      hy_core: protocol === "hysteria2" ? hyCore : undefined,
      hysteria: protocol === "hysteria2" && hyCore === "hysteria" ? hyCfg : undefined,
      network: effNetwork,
      host:
        effNetwork === "ws" ||
        effNetwork === "httpupgrade" ||
        effNetwork === "xhttp" ||
        ((effNetwork === "tcp" || effNetwork === "raw") && headerType === "http")
          ? host.trim() || undefined
          : undefined,
      path:
        effNetwork === "ws" ||
        effNetwork === "httpupgrade" ||
        effNetwork === "xhttp" ||
        ((effNetwork === "tcp" || effNetwork === "raw") && headerType === "http")
          ? path.trim() || undefined
          : undefined,
      mode:
        effNetwork === "xhttp" || effNetwork === "grpc"
          ? mode.trim() || undefined
          : undefined,
      service_name:
        effNetwork === "grpc" ? serviceName.trim() || undefined : undefined,
      authority:
        effNetwork === "grpc" ? authority.trim() || undefined : undefined,
      grpc_idle_timeout:
        effNetwork === "grpc" && grpcIdleTimeout > 0
          ? Number(grpcIdleTimeout)
          : undefined,
      grpc_health_check_timeout:
        effNetwork === "grpc" && grpcHealthCheckTimeout > 0
          ? Number(grpcHealthCheckTimeout)
          : undefined,
      grpc_permit_without_stream:
        effNetwork === "grpc" && grpcPermitWithoutStream ? true : undefined,
      grpc_initial_windows_size:
        effNetwork === "grpc" && grpcInitialWindowsSize > 0
          ? Number(grpcInitialWindowsSize)
          : undefined,
      grpc_user_agent:
        effNetwork === "grpc" ? grpcUserAgent.trim() || undefined : undefined,
      header_type:
        effNetwork === "tcp" || effNetwork === "raw" || effNetwork === "kcp"
          ? headerType.trim() || undefined
          : undefined,
      seed: effNetwork === "kcp" ? seed.trim() || undefined : undefined,
      kcp_mtu: effNetwork === "kcp" && kcpMTU > 0 ? Number(kcpMTU) : undefined,
      kcp_tti: effNetwork === "kcp" && kcpTTI > 0 ? Number(kcpTTI) : undefined,
      kcp_uplink:
        effNetwork === "kcp" && kcpUplink > 0 ? Number(kcpUplink) : undefined,
      kcp_downlink:
        effNetwork === "kcp" && kcpDownlink > 0 ? Number(kcpDownlink) : undefined,
      kcp_cwnd_multiplier:
        effNetwork === "kcp" && kcpCwndMultiplier > 0
          ? Number(kcpCwndMultiplier)
          : undefined,
      kcp_max_sending_window:
        effNetwork === "kcp" && kcpMaxSendingWindow > 0
          ? Number(kcpMaxSendingWindow)
          : undefined,
      ws_heartbeat:
        effNetwork === "ws" && wsHeartbeat > 0 ? Number(wsHeartbeat) : undefined,
      xhttp_no_grpc_header:
        effNetwork === "xhttp" && xhttpNoGRPCHeader ? true : undefined,
      xhttp_no_sse_header:
        effNetwork === "xhttp" && xhttpNoSSEHeader ? true : undefined,
      xhttp_padding_bytes:
        effNetwork === "xhttp" ? xhttpPaddingBytes.trim() || undefined : undefined,
      xhttp_sc_max_each_post_bytes:
        effNetwork === "xhttp"
          ? xhttpScMaxEachPostBytes.trim() || undefined
          : undefined,
      xhttp_sc_min_posts_interval_ms:
        effNetwork === "xhttp"
          ? xhttpScMinPostsIntervalMs.trim() || undefined
          : undefined,
      extra_json:
        effNetwork === "xhttp" ? extraJSON.trim() || undefined : undefined,
      xhttp_raw_json:
        effNetwork === "xhttp" ? xhttpRawJSON.trim() || undefined : undefined,
      tls: effSecurity,
      sni: effSecurity !== "none" ? sni.trim() || undefined : undefined,
      fingerprint:
        effSecurity !== "none" && fingerprint.trim().toLowerCase() !== "none"
          ? fingerprint.trim() || undefined
          : undefined,
      tls_min_version:
        effSecurity === "tls" ? tlsMinVersion.trim() || undefined : undefined,
      tls_max_version:
        effSecurity === "tls" ? tlsMaxVersion.trim() || undefined : undefined,
      alpn: effSecurity === "tls" && alpnList.length > 0 ? alpnList : undefined,
      allow_insecure:
        effSecurity === "tls" && allowInsecure ? true : undefined,
      ech_config_list:
        effSecurity === "tls" ? echConfigList.trim() || undefined : undefined,
      ech_force_query:
        effSecurity === "tls" ? echForceQuery.trim() || undefined : undefined,
      verify_peer_cert_by_name:
        effSecurity === "tls"
          ? verifyPeerCertByName.trim() || undefined
          : undefined,
      pinned_peer_cert_sha256:
        effSecurity === "tls"
          ? pinnedPeerCertSha256.trim() || undefined
          : undefined,
      public_key:
        effSecurity === "reality" ? publicKey.trim() || undefined : undefined,
      short_id:
        effSecurity === "reality" ? shortID.trim() || undefined : undefined,
      spider_x:
        effSecurity === "reality" ? spiderX.trim() || undefined : undefined,
      mldsa65_verify:
        effSecurity === "reality"
          ? mldsa65Verify.trim() || undefined
          : undefined,
      finalmask_json:
        fmFamily !== "none" ? finalMaskJSON.trim() || undefined : undefined,
      sockopt_json: sockoptJSON.trim() || undefined,
      dial_mode: DIAL_MODE_PROTOCOLS.has(protocol)
        ? dialMode.trim() || undefined
        : undefined,
      send_through: sendThrough.trim() || undefined,
      target_strategy: targetStrategy.trim() || undefined,
      dialer_proxy_id: dialerProxyID ? Number(dialerProxyID) : null,
    };

    return {
      subscription_id: subID,
      remark: remark.trim() || address.trim(),
      protocol,
      address: address.trim(),
      port: Number(port) || 443,
      network: effNetwork,
      security: effSecurity,
      is_custom: false,
      settings,
    };
  }, [
    address,
    aetherCfg,
    alpn,
    allowInsecure,
    alterID,
    authority,
    customJSON,
    defaultSubscriptionID,
    dialMode,
    dialerProxyID,
    dnsTunnelCfg,
    downMbps,
    echConfigList,
    echForceQuery,
    editingProfile,
    encryption,
    extraJSON,
    ffCfg,
    finalMaskJSON,
    fingerprint,
    flow,
    fmFamily,
    grpcHealthCheckTimeout,
    grpcIdleTimeout,
    grpcInitialWindowsSize,
    grpcPermitWithoutStream,
    grpcUserAgent,
    headerType,
    host,
    hyCongestion,
    hyDisablePMTU,
    hyKeepAlivePeriod,
    hyMaxIdleTimeout,
    hyUDPHopInterval,
    hyUDPHopPorts,
    hyUDPIdleTimeout,
    hyCore,
    hyCfg,
    kcpCwndMultiplier,
    kcpDownlink,
    kcpMTU,
    kcpMaxSendingWindow,
    kcpTTI,
    kcpUplink,
    method,
    mldsa65Verify,
    mode,
    network,
    obfs,
    obfsPassword,
    password,
    path,
    pinnedPeerCertSha256,
    port,
    protocol,
    psiphonCfg,
    publicKey,
    remark,
    security,
    seed,
    sendThrough,
    serviceName,
    shortID,
    sni,
    sockoptJSON,
    spiderX,
    targetStrategy,
    testPre,
    testSeed,
    tlsMaxVersion,
    tlsMinVersion,
    uot,
    uotVersion,
    upMbps,
    useCustomTestSeed,
    username,
    uuid,
    verifyPeerCertByName,
    vmessSecurity,
    wgAddress,
    wgAllowedIPs,
    wgKeepAlive,
    wgMTU,
    wgNoKernelTun,
    wgPresharedKey,
    wgPublicKey,
    wgRemoteDNS,
    wgReserved,
    wgSecretKey,
    wsHeartbeat,
    xhttpNoGRPCHeader,
    xhttpNoSSEHeader,
    xhttpPaddingBytes,
    xhttpRawJSON,
    xhttpScMaxEachPostBytes,
    xhttpScMinPostsIntervalMs,
  ]);

  const loadOutboundPreview = useCallback(async () => {
    setLoadingPreview(true);
    setPreviewErr("");
    setHyPreviewWarnings([]);
    try {
      if (protocol === "aether") {
        const res = await api.previewAetherCommand(buildPayload());
        setPreviewJSON(res.command);
      } else if (isNativeHysteria) {
        const res = await api.previewHysteriaConfig(buildPayload());
        setPreviewJSON(res.yaml);
        setHyPreviewWarnings(res.warnings || []);
      } else if (protocol === "psiphon") {
        const res = await api.previewPsiphonConfig(buildPayload());
        setPreviewJSON(res.json);
        setHyPreviewWarnings(res.warnings || []);
        setPsiPreviewMode(res.mode || "");
      } else if (protocol === "dnstunnel") {
        const res = await api.previewDNSTunnelConfig(buildPayload());
        setPreviewJSON(res.config);
        setHyPreviewWarnings(res.warnings || []);
      } else {
        const res = await api.previewProfileOutbound(buildPayload());
        setPreviewJSON(res.json);
      }
    } catch (err) {
      setPreviewErr((err as Error).message);
      setPreviewJSON("");
    } finally {
      setLoadingPreview(false);
    }
  }, [buildPayload, protocol, isNativeHysteria]);

  useEffect(() => {
    if (open && tab === "preview") {
      void loadOutboundPreview();
    }
  }, [open, tab, loadOutboundPreview]);

  function selectTab(next: EditorTab) {
    const prevIdx = tabItems.findIndex((i) => i.id === tab);
    const nextIdx = tabItems.findIndex((i) => i.id === next);
    if (prevIdx >= 0 && nextIdx >= 0 && nextIdx !== prevIdx) {
      tabDirectionRef.current = nextIdx > prevIdx ? 1 : -1;
    }
    setTab(next);
    const btn = tabRefs.current[next];
    btn?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }

  useEffect(() => {
    if (!open) {
      prevTabRef.current = tab;
      return;
    }
    if (prevTabRef.current === tab) return;
    prevTabRef.current = tab;

    if (bodyScrollRef.current) {
      bodyScrollRef.current.scrollTop = 0;
    }

    const el = panelAnimRef.current;
    if (el && typeof el.animate === "function") {
      el.getAnimations().forEach((a) => a.cancel());
      if (prefersReducedMotion) {
        el.animate([{ opacity: 0.72 }, { opacity: 1 }], {
          duration: 90,
          easing: "ease-out",
          fill: "none",
        });
      } else {
        const dx = tabDirectionRef.current * 18;
        el.animate(
          [
            { opacity: 0, transform: `translate3d(${dx}px, 0, 0)` },
            { opacity: 1, transform: "translate3d(0, 0, 0)" },
          ],
          {
            duration: 220,
            easing: "cubic-bezier(0.22, 1, 0.36, 1)",
            fill: "none",
          },
        );
      }
    }
  }, [tab, open, prefersReducedMotion]);

  function handleTabKeyDown(e: KeyboardEvent<HTMLDivElement>) {
    const ids = tabItems.map((t) => t.id);
    const idx = ids.indexOf(tab);
    if (idx < 0) return;

    let targetIdx = -1;
    if (e.key === "ArrowRight") targetIdx = (idx + 1) % ids.length;
    else if (e.key === "ArrowLeft")
      targetIdx = (idx - 1 + ids.length) % ids.length;
    else if (e.key === "Home") targetIdx = 0;
    else if (e.key === "End") targetIdx = ids.length - 1;

    if (targetIdx >= 0) {
      e.preventDefault();
      const nextId = ids[targetIdx];
      selectTab(nextId);
      tabRefs.current[nextId]?.focus();
    }
  }

  function handleProtocolChange(next: string) {
    setProtocol(next);
    if (next === "aether") {
      setPort(0);
    } else if (next === "psiphon") {
      setPort(0);
      setAddress("");
      setNetwork("auto");
      setSecurity("psiphon");
    } else if (next === "dnstunnel") {
      setPort(53);
      setNetwork("udp");
      setSecurity("none");
    } else if (next === "firefoxvpn") {
      setPort(443);
      setAddress("fastest");
      setNetwork(ffCfg.transport || "h2");
      setSecurity("tls");
      setFlow("");
    } else if (next === "wireguard") {
      setNetwork("udp");
      setSecurity("none");
      setFlow("");
      if (!editingProfile && port === 443) setPort(51820);
    } else if (next === "hysteria2") {
      setNetwork("hysteria");
      setSecurity("tls");
      setFlow("");
      if (!alpn.trim()) setAlpn("h3");
      if (port === 0 || port === 51820) setPort(443);
    } else if (next === "socks") {
      setNetwork("tcp");
      setSecurity("none");
      setFlow("");
      if (!editingProfile && (port === 443 || port === 51820 || port === 0)) setPort(1080);
    } else if (next === "http") {
      setNetwork("tcp");
      if (security === "reality") setSecurity("tls");
      setFlow("");
      if (!editingProfile && (port === 51820 || port === 0)) setPort(8080);
    } else {
      const nextNet = network === "hysteria" || network === "udp" ? "tcp" : network;
      setNetwork(nextNet);
      if (next === "trojan" && security === "none") {
        setSecurity("tls");
      } else if (
        (next === "vmess" || next === "shadowsocks") &&
        security === "reality"
      ) {
        setSecurity("tls");
      }
      if (next !== "vless") {
        setFlow("");
      }
      if (port === 0 || port === 51820) setPort(443);
    }
  }

  function handleNetworkChange(nextNet: string) {
    setNetwork(nextNet);
    if (nextNet === "xhttp" && !mode) setMode("auto");
    if (nextNet === "grpc" && !mode) setMode("gun");
    if (nextNet === "kcp") {
      setSecurity("none");
      setFlow("");
    } else {
      if (security === "reality" && !supportsReality(protocol, nextNet)) {
        setSecurity("tls");
      }
      if (!supportsTlsFlow(protocol, nextNet, security)) {
        setFlow("");
      }
    }
  }

  function handleSecurityChange(nextSec: string) {
    setSecurity(nextSec);
    if (!supportsTlsFlow(protocol, network, nextSec)) {
      setFlow("");
    }
  }

  function randomizeVisionSeed() {
    const rand = (min: number, max: number) =>
      Math.floor(Math.random() * (max - min + 1)) + min;
    setTestSeed([rand(500, 1200), rand(200, 800), rand(500, 1200), rand(128, 512)]);
    setUseCustomTestSeed(true);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();

    if (protocol === "custom") {
      if (!customJSON.trim()) {
        pushToast(t("editor.toastEmptyCustomJson"), "error");
        return;
      }
      if (!checkJSONStatus(customJSON).valid) {
        pushToast(t("editor.toastBadCustomJson"), "error");
        return;
      }
    } else if (protocol === "aether" || protocol === "psiphon" || protocol === "firefoxvpn") {
      // Aether, Psiphon and Firefox VPN do not require endpoint address/port.
    } else if (isNativeHysteria && (hyCfg.server_override?.trim() || hyCfg.use_custom_yaml)) {
      // Realm / server_override / custom YAML can omit address.
    } else {
      if (!address.trim()) {
        selectTab("general");
        pushToast(t("editor.toastAddrRequired"), "error");
        return;
      }
      if (
        STREAM_PROTOCOLS.has(protocol) &&
        network === "xhttp" &&
        !checkJSONStatus(extraJSON).valid
      ) {
        selectTab("transport");
        pushToast(t("editor.toastBadXhttpExtra"), "error");
        return;
      }
      if (
        STREAM_PROTOCOLS.has(protocol) &&
        network === "xhttp" &&
        !checkJSONStatus(xhttpRawJSON).valid
      ) {
        selectTab("transport");
        pushToast(t("editor.toastBadXhttpRaw"), "error");
        return;
      }
      if (fmFamily !== "none" && !checkJSONStatus(finalMaskJSON).valid) {
        selectTab("finalmask");
        pushToast(t("editor.toastBadFinalMask"), "error");
        return;
      }
      if (!checkJSONStatus(sockoptJSON).valid) {
        selectTab("finalmask");
        pushToast(t("editor.toastBadSockopt"), "error");
        return;
      }
      if (DIAL_MODE_PROTOCOLS.has(protocol)) {
        const dmCheck = validateDialMode(dialMode);
        if (!dmCheck.valid) {
          selectTab("finalmask");
          pushToast(dmCheck.error || t("editor.toastBadDialMode"), "error");
          return;
        }
      }
    }

    setSaving(true);
    try {
      const payload = buildPayload();
      if (editingProfile) {
        await api.updateProfile(editingProfile.id, payload);
        pushToast(t("editor.toastServerUpdated"), "success");
      } else {
        await api.createProfile(payload);
        pushToast(t("editor.toastServerAdded"), "success");
      }
      onClose();
      await onSaved();
    } catch (err) {
      pushToast((err as Error).message, "error");
    } finally {
      setSaving(false);
    }
  }

  const relayCandidates = useMemo(
    () =>
      allProfiles.filter(
        (p) => !p.is_custom && p.id !== editingProfile?.id,
      ),
    [allProfiles, editingProfile?.id],
  );

  const selectedRelay = useMemo(
    () =>
      dialerProxyID
        ? relayCandidates.find((p) => String(p.id) === dialerProxyID) ?? null
        : null,
    [dialerProxyID, relayCandidates],
  );

  const activeTabIndex = Math.max(
    0,
    tabItems.findIndex((i) => i.id === tab),
  );

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={
        editingProfile ? (
          <>
            {t("editor.editPrefix")} <FlagText text={editingProfile.remark} />
          </>
        ) : (
          t("editor.addTitle")
        )
      }
      subtitle={t("editor.subtitle")}
      maxWidthClass="max-w-[820px]"
      dialogClassName="c2ray-dialog-fixed"
      bodyClassName="flex min-h-0 flex-1 flex-col overflow-hidden"
      accentBarClass={activeCoreTheme.topBar}
      headerExtra={
        <span
          className={`hidden items-center gap-1.5 rounded-xl px-2.5 py-1 text-[11px] font-bold uppercase tracking-wide transition-colors sm:inline-flex ${activeCoreTheme.badge}`}
        >
          <CoreIcon name={activeCoreId} className="h-3.5 w-3.5 shrink-0" />
          <span>{activeCoreId}</span>
        </span>
      }
    >
      <form onSubmit={handleSubmit} className="flex min-h-0 flex-1 flex-col">
        <datalist id={fpTlsListId}>
          {FINGERPRINT_PRESETS_TLS.map((fp) => (
            <option key={fp} value={fp} />
          ))}
        </datalist>
        <datalist id={fpRealityListId}>
          {FINGERPRINT_PRESETS_REALITY.map((fp) => (
            <option key={fp} value={fp} />
          ))}
        </datalist>
        <datalist id={ssCipherListId}>
          {SS_CIPHER_PRESETS.map((c) => (
            <option key={c} value={c} />
          ))}
        </datalist>

        {/* Pinned single-row scrollable animated tablist */}
        <div className="shrink-0 border-b border-[var(--border-subtle)] bg-[var(--bg-surface)]/55 px-6 pt-1.5">
          <div
            role="tablist"
            aria-label="Server editor sections"
            onKeyDown={handleTabKeyDown}
            style={{ "--tab-accent": activeCoreTheme.tabAccentVar } as CSSProperties}
            className="c2ray-tablist c2ray-tablist-animated border-b-0"
          >
            {tabItems.map((item) => {
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  ref={(el) => {
                    tabRefs.current[item.id] = el;
                  }}
                  id={`${idPrefix}-tab-${item.id}`}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  tabIndex={active ? 0 : -1}
                  onClick={() => selectTab(item.id)}
                  className="c2ray-tab relative inline-flex items-center gap-1.5 rounded-t-xl px-3.5 py-2.5"
                >
                  {active && (
                    <>
                      <motion.span
                        layoutId={`${idPrefix}-tab-bg`}
                        aria-hidden="true"
                        transition={
                          prefersReducedMotion
                            ? { duration: 0.08 }
                            : { type: "spring", stiffness: 460, damping: 36 }
                        }
                        className="absolute inset-x-0.5 inset-y-1 rounded-lg bg-[var(--bg-elevated)]/90 shadow-xs ring-1 ring-[var(--border-subtle)]"
                      />
                      <motion.span
                        layoutId={`${idPrefix}-tab-underline`}
                        aria-hidden="true"
                        transition={
                          prefersReducedMotion
                            ? { duration: 0.08 }
                            : { type: "spring", stiffness: 520, damping: 38 }
                        }
                        style={{ borderColor: activeCoreTheme.tabAccentVar }}
                        className="absolute inset-x-1 bottom-0 border-b-[3px]"
                      />
                    </>
                  )}
                  <span className="relative z-10 inline-flex items-center gap-1.5">
                    {renderTabIcon(item.id)}
                    <span>{item.label}</span>
                    {item.badge && (
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${activeCoreTheme.badge}`}
                      >
                        {item.badge}
                      </span>
                    )}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Fixed-height scrollable tab content region */}
        <div
          ref={bodyScrollRef}
          className="custom-scroll c2ray-editor-scroll min-h-0 flex-1 overflow-y-auto overflow-x-hidden px-6 py-5"
        >
          <div ref={panelAnimRef}>
        {/* TAB 1: GENERAL */}
        <div
          role="tabpanel"
          aria-labelledby={`${idPrefix}-tab-general`}
          hidden={tab !== "general"}
        >
          <div className="space-y-4">
            <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/55 p-3.5">
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("editor.remark")}
                  <input
                    type="text"
                    name="remark"
                    value={remark}
                    onChange={(e) => setRemark(e.target.value)}
                    placeholder="My Xray Server"
                    className="c2ray-input mt-1"
                  />
                </label>
                <div className="block text-xs font-medium text-[var(--text-secondary)]">
                  <span className="flex items-center justify-between gap-2">
                    <span>{t("editor.protocol")}</span>
                    <span
                      className={`inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-bold uppercase ${activeCoreTheme.badge}`}
                    >
                      <CoreIcon name={activeCoreId} className="h-3 w-3" />
                      <span>{activeCoreId}</span>
                    </span>
                  </span>
                  <ProtocolSelect
                    value={protocol}
                    onChange={handleProtocolChange}
                    ariaLabel={t("editor.protocol")}
                  />
                </div>
              </div>
            </div>

            {protocol === "hysteria2" && (
              <HysteriaEngineSelector
                hyCore={hyCore}
                onChangeHyCore={setHyCore}
                hysteriaInstalled={hysteriaInstalled}
              />
            )}

            {isNativeHysteria ? (
              <HysteriaGeneralSection
                address={address}
                port={port}
                password={password}
                obfs={obfs}
                obfsPassword={obfsPassword}
                hyCongestion={hyCongestion}
                upMbps={upMbps}
                downMbps={downMbps}
                onChangeAddress={setAddress}
                onChangePort={setPort}
                onChangePassword={setPassword}
                onChangeObfs={setObfs}
                onChangeObfsPassword={setObfsPassword}
                onChangeHyCongestion={setHyCongestion}
                onChangeUpMbps={setUpMbps}
                onChangeDownMbps={setDownMbps}
                cfg={hyCfg}
                onChangeCfg={setHyCfg}
              />
            ) : protocol === "aether" ? (
              <AetherGeneralSection
                idPrefix={idPrefix}
                address={address}
                port={port}
                onChangeAddress={setAddress}
                onChangePort={setPort}
                cfg={aetherCfg}
                onChangeCfg={setAetherCfg}
                aetherInstalled={aetherInstalled}
                aetherScanEvent={aetherScanEvent}
                psiphonInstalled={Boolean(psiphonStatus?.installed)}
                psiphonAvailableRegions={psiphonStatus?.available_regions || []}
                dialerProxyID={dialerProxyID}
                buildPayload={buildPayload}
              />
            ) : protocol === "psiphon" ? (
              <div className="space-y-3">
                {!psiphonStatus?.installed && (
                  <div className="rounded-xl border border-amber-500/40 bg-amber-500/15 p-2.5 text-xs text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
                    {t("psi.notInstalledHint")}
                  </div>
                )}
                <PsiphonRegionAndModeFields
                  idPrefix={idPrefix}
                  cfg={psiphonCfg}
                  onChangeCfg={setPsiphonCfg}
                  availableRegions={psiphonStatus?.available_regions || []}
                  showRunMode
                  showDisableTactics
                  showReadyTimeout
                />
              </div>
            ) : protocol === "dnstunnel" ? (
              <DNSTunnelGeneralSection
                cfg={dnsTunnelCfg}
                onChangeCfg={setDnsTunnelCfg}
                dnstunnelStatus={dnstunnelStatus}
              />
            ) : protocol === "firefoxvpn" ? (
              <FirefoxVPNGeneralSection
                cfg={ffCfg}
                onChangeCfg={setFFCfg}
                firefoxvpnStatus={firefoxvpnStatus}
                firefoxvpnPingEvent={firefoxvpnPingEvent}
                onRefreshCore={onRefreshCore}
              />
            ) : protocol === "custom" ? (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-[var(--text-secondary)]">
                    {t("editor.fullXrayJson")}
                  </span>
                  <div className="flex items-center gap-2">
                    <JSONValidationPill raw={customJSON} />
                    <button
                      type="button"
                      onClick={() => {
                        const fmt = prettyFormatJSON(customJSON);
                        if (fmt !== null) setCustomJSON(fmt);
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    >
                      <Wand2 className="h-3 w-3" />
                      {t("common.format")}
                    </button>
                  </div>
                </div>
                <textarea
                  name="custom_json"
                  rows={12}
                  value={customJSON}
                  onChange={(e) => setCustomJSON(e.target.value)}
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input c2ray-textarea-auto font-mono text-xs"
                />
              </div>
            ) : (
              <>
                <div className="grid gap-3 sm:grid-cols-3">
                  <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-2">
                    {protocol === "wireguard"
                      ? t("editor.endpointAddress")
                      : t("editor.address")}
                    <input
                      type="text"
                      name="address"
                      value={address}
                      onChange={(e) => setAddress(e.target.value)}
                      placeholder={
                        protocol === "wireguard"
                          ? "wg.example.com or 162.159.192.1"
                          : "edge.example.com"
                      }
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {protocol === "wireguard"
                      ? t("editor.endpointPort")
                      : t("editor.port")}
                    <input
                      type="number"
                      name="port"
                      min={1}
                      max={65535}
                      value={port}
                      onChange={(e) => setPort(Number(e.target.value))}
                      className="c2ray-input mt-1 tabular-nums"
                    />
                  </label>
                </div>
                {hostOS !== "darwin" &&
                  (protocol === "vless" ||
                    protocol === "vmess" ||
                    protocol === "trojan") && (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-cyan-500/25 bg-cyan-500/8 px-3 py-2 text-xs">
                      <span className="text-[var(--text-secondary)]">
                        اتصال از طریق سرویس <span className="font-mono font-semibold text-cyan-400">SNI-spoof</span>
                      </span>
                      <button
                        type="button"
                        onClick={async () => {
                          try {
                            const cfg = await api.getSNISpoofProxyConfig();
                            const parts = (cfg.listen || "127.0.0.1:40443").split(":");
                            const p = Number(parts.pop()) || 40443;
                            const h = parts.join(":") || "127.0.0.1";
                            setAddress(h === "0.0.0.0" || h === "::" ? "127.0.0.1" : h);
                            setPort(p);
                            setDialMode("");
                          } catch {
                            setAddress("127.0.0.1");
                            setPort(40443);
                            setDialMode("");
                          }
                        }}
                        className="inline-flex items-center gap-1 rounded-lg bg-cyan-600/90 px-2.5 py-1 text-[11px] font-semibold text-white transition hover:bg-cyan-500"
                      >
                        <Shield className="h-3 w-3" />
                        هدایت به SNI-spoof (127.0.0.1)
                      </button>
                    </div>
                  )}

                {protocol === "vless" && (
                  <div className="space-y-3">
                    <div className="grid gap-3 sm:grid-cols-2">
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.uuidUserId")}
                        <input
                          type="text"
                          name="uuid"
                          value={uuid}
                          onChange={(e) => setUuid(e.target.value)}
                          placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      {canFlow ? (
                        <label className="block text-xs font-medium text-[var(--text-secondary)]">
                          {t("editor.flowVision")}
                          <select
                            name="flow"
                            value={flow}
                            onChange={(e) => setFlow(e.target.value)}
                            className="c2ray-input mt-1"
                          >
                            <option value="">{t("editor.flowNone")}</option>
                            <option value="xtls-rprx-vision">xtls-rprx-vision</option>
                            <option value="xtls-rprx-vision-udp443">
                              xtls-rprx-vision-udp443
                            </option>
                          </select>
                        </label>
                      ) : (
                        <div className="flex flex-col justify-center rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/50 px-3 py-2 text-[11px] text-[var(--text-muted)]">
                          <span className="font-semibold text-[var(--text-secondary)]">
                            {t("editor.flowUnavailable")}
                          </span>
                          <span>{t("editor.flowUnavailableHint")}</span>
                        </div>
                      )}
                    </div>

                    {canVisionSeed && (
                      <fieldset className="space-y-2.5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/50 p-3.5">
                        <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
                          {t("editor.visionAdvanced")}
                        </legend>
                        <div className="grid gap-3 sm:grid-cols-3">
                          <label className="block text-xs font-medium text-[var(--text-secondary)]">
                            {t("editor.visionPreConnect")}
                            <input
                              type="number"
                              name="testpre"
                              min={0}
                              max={10}
                              value={testPre}
                              onChange={(e) => setTestPre(Number(e.target.value))}
                              className="c2ray-input mt-1 tabular-nums"
                            />
                          </label>
                          <div className="space-y-1.5 sm:col-span-2">
                            <div className="flex items-center justify-between gap-2">
                              <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-[var(--text-secondary)]">
                                <input
                                  type="checkbox"
                                  checked={useCustomTestSeed}
                                  onChange={(e) => setUseCustomTestSeed(e.target.checked)}
                                />
                                <span>{t("editor.visionCustomSeed")}</span>
                              </label>
                              {useCustomTestSeed && (
                                <div className="flex items-center gap-1">
                                  <button
                                    type="button"
                                    onClick={randomizeVisionSeed}
                                    className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--brand-primary)]"
                                  >
                                    <Dices className="h-3 w-3" />
                                    {t("editor.rand")}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setTestSeed([...DEFAULT_VISION_SEED])}
                                    className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)]"
                                  >
                                    <RotateCcw className="h-3 w-3" />
                                    {t("common.reset")}
                                  </button>
                                </div>
                              )}
                            </div>
                            {useCustomTestSeed && (
                              <div className="grid grid-cols-4 gap-2">
                                {([0, 1, 2, 3] as const).map((idx) => (
                                  <input
                                    key={idx}
                                    type="number"
                                    aria-label={`Vision seed ${idx}`}
                                    min={0}
                                    max={9999}
                                    value={testSeed[idx]}
                                    onChange={(e) => {
                                      const next: [number, number, number, number] = [
                                        ...testSeed,
                                      ];
                                      next[idx] = Number(e.target.value);
                                      setTestSeed(next);
                                    }}
                                    className="c2ray-input py-1.5 text-xs tabular-nums"
                                  />
                                ))}
                              </div>
                            )}
                          </div>
                        </div>
                      </fieldset>
                    )}

                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.vlessEncryption")}
                      <input
                        type="text"
                        name="encryption"
                        value={encryption}
                        onChange={(e) => setEncryption(e.target.value)}
                        placeholder="none (or VLESS encryption string, e.g. mlkem768x25519plus...)"
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                      <span className="mt-1 block text-[11px] text-[var(--text-muted)]">
                        {t("editor.vlessEncryptionHint")}
                      </span>
                    </label>
                  </div>
                )}

                {protocol === "vmess" && (
                  <div className="grid gap-3 sm:grid-cols-3">
                    <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-3">
                      UUID
                      <input
                        type="text"
                        name="uuid"
                        value={uuid}
                        onChange={(e) => setUuid(e.target.value)}
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-2">
                      {t("editor.cipherSecurity")}
                      <select
                        name="vmess_security"
                        value={vmessSecurity}
                        onChange={(e) => setVmessSecurity(e.target.value)}
                        className="c2ray-input mt-1"
                      >
                        <option value="auto">auto</option>
                        <option value="aes-128-gcm">aes-128-gcm</option>
                        <option value="chacha20-poly1305">chacha20-poly1305</option>
                        <option value="none">none</option>
                        <option value="zero">zero</option>
                      </select>
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.alterId")}
                      <input
                        type="number"
                        name="alter_id"
                        min={0}
                        value={alterID}
                        onChange={(e) => setAlterID(Number(e.target.value))}
                        className="c2ray-input mt-1 tabular-nums"
                      />
                    </label>
                  </div>
                )}

                {protocol === "trojan" && (
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("editor.password")}
                    <input
                      type="text"
                      name="password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                )}

                {protocol === "shadowsocks" && (
                  <div className="space-y-3">
                    <div className="grid gap-3 sm:grid-cols-2">
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.cipherMethod")}
                        <input
                          type="text"
                          name="method"
                          list={ssCipherListId}
                          value={method}
                          onChange={(e) => setMethod(e.target.value)}
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.passwordKey")}
                        <input
                          type="text"
                          name="password"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                    </div>
                    <div className="flex flex-wrap items-center gap-4">
                      <label className="flex cursor-pointer items-center gap-2.5 text-xs text-[var(--text-secondary)]">
                        <input
                          type="checkbox"
                          checked={uot}
                          onChange={(e) => setUot(e.target.checked)}
                        />
                        <span>{t("editor.enableUot")}</span>
                      </label>
                      {uot && (
                        <label className="inline-flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                          <span>{t("editor.uotVersion")}</span>
                          <select
                            name="uot_version"
                            value={uotVersion}
                            onChange={(e) => setUotVersion(Number(e.target.value))}
                            className="c2ray-input w-20 py-1 text-xs"
                          >
                            <option value={2}>v2</option>
                            <option value={1}>v1</option>
                          </select>
                        </label>
                      )}
                    </div>
                  </div>
                )}

                {protocol === "hysteria2" && (
                  <div className="space-y-3">
                    <div className="grid gap-3 sm:grid-cols-2">
                      <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-2">
                        {t("editor.authPassword")}
                        <input
                          type="text"
                          name="password"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.obfsType")}
                        <select
                          name="obfs"
                          value={obfs}
                          onChange={(e) => setObfs(e.target.value)}
                          className="c2ray-input mt-1"
                        >
                          <option value="">{t("common.none")}</option>
                          <option value="salamander">salamander (UDP FinalMask)</option>
                        </select>
                      </label>
                      {obfs === "salamander" && (
                        <label className="block text-xs font-medium text-[var(--text-secondary)]">
                          {t("editor.salamanderPassword")}
                          <input
                            type="text"
                            name="obfs_password"
                            value={obfsPassword}
                            onChange={(e) => setObfsPassword(e.target.value)}
                            placeholder={t("editor.salamanderPassword")}
                            {...TECH_INPUT_PROPS}
                            className="c2ray-input mt-1 font-mono text-xs"
                          />
                        </label>
                      )}
                    </div>

                    <div className="grid gap-3 sm:grid-cols-3">
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.congestionControl")}
                        <select
                          name="hy_congestion"
                          value={hyCongestion}
                          onChange={(e) => setHyCongestion(e.target.value)}
                          className="c2ray-input mt-1"
                        >
                          <option value="">{t("editor.hyAutoOpt")}</option>
                          <option value="bbr">{t("editor.hyBbrIgnoreGlobal")}</option>
                          <option value="brutal">brutal</option>
                          <option value="force-brutal">force-brutal</option>
                          <option value="reno">reno</option>
                        </select>
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.hyUpload")}
                        <input
                          type="number"
                          name="up_mbps"
                          inputMode="numeric"
                          min={0}
                          placeholder="0"
                          aria-describedby="profile-hy-bw-help"
                          value={upMbps}
                          onChange={(e) => setUpMbps(sanitizeNonNegativeIntInput(e.target.value))}
                          className="c2ray-input mt-1 tabular-nums"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.hyDownload")}
                        <input
                          type="number"
                          name="down_mbps"
                          inputMode="numeric"
                          min={0}
                          placeholder="0"
                          aria-describedby="profile-hy-bw-help"
                          value={downMbps}
                          onChange={(e) => setDownMbps(sanitizeNonNegativeIntInput(e.target.value))}
                          className="c2ray-input mt-1 tabular-nums"
                        />
                      </label>
                    </div>
                    <p
                      id="profile-hy-bw-help"
                      className="text-[11px] leading-relaxed text-[var(--text-muted)]"
                    >
                      {t("editor.hyBwHelp")}
                    </p>
                  </div>
                )}

                {protocol === "wireguard" && (
                  <div className="space-y-3">
                    <fieldset className="grid gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5 sm:grid-cols-2">
                      <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
                        {t("editor.wgLocalInterface")}
                      </legend>
                      <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-2">
                        {t("editor.wgSecretKey")}
                        <input
                          type="text"
                          name="wg_secret_key"
                          value={wgSecretKey}
                          onChange={(e) => setWgSecretKey(e.target.value)}
                          placeholder="Base64 32-byte WireGuard private key"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.wgAddresses")}
                        <input
                          type="text"
                          name="wg_address"
                          value={wgAddress}
                          onChange={(e) => setWgAddress(e.target.value)}
                          placeholder="10.0.0.2/32, fd00::2/128"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        MTU
                        <input
                          type="number"
                          name="wg_mtu"
                          min={576}
                          max={9000}
                          value={wgMTU}
                          onChange={(e) => setWgMTU(Number(e.target.value))}
                          className="c2ray-input mt-1 tabular-nums"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.wgReserved")}
                        <input
                          type="text"
                          name="wg_reserved"
                          value={wgReserved}
                          onChange={(e) => setWgReserved(e.target.value)}
                          placeholder="0, 0, 0 (e.g. WARP client_id)"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.wgRemoteDns")}
                        <input
                          type="text"
                          name="wg_remote_dns"
                          value={wgRemoteDNS}
                          onChange={(e) => setWgRemoteDNS(e.target.value)}
                          placeholder="1.1.1.1, 8.8.8.8"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      <label className="flex cursor-pointer items-center gap-2.5 pt-1 text-xs text-[var(--text-secondary)] sm:col-span-2">
                        <input
                          type="checkbox"
                          checked={wgNoKernelTun}
                          onChange={(e) => setWgNoKernelTun(e.target.checked)}
                        />
                        <span>{t("editor.wgNoKernelTun")}</span>
                      </label>
                    </fieldset>

                    <fieldset className="grid gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5 sm:grid-cols-2">
                      <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
                        {t("editor.wgPeerConfig")}
                      </legend>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.wgPeerPubKey")}
                        <input
                          type="text"
                          name="wg_public_key"
                          value={wgPublicKey}
                          onChange={(e) => setWgPublicKey(e.target.value)}
                          placeholder="Server WireGuard public key"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.wgPsk")}
                        <input
                          type="text"
                          name="wg_preshared_key"
                          value={wgPresharedKey}
                          onChange={(e) => setWgPresharedKey(e.target.value)}
                          placeholder="Optional symmetric pre-shared key"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.wgAllowedIps")}
                        <input
                          type="text"
                          name="wg_allowed_ips"
                          value={wgAllowedIPs}
                          onChange={(e) => setWgAllowedIPs(e.target.value)}
                          placeholder="0.0.0.0/0, ::/0"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.wgKeepalive")}
                        <input
                          type="number"
                          name="wg_keep_alive"
                          min={0}
                          max={65535}
                          value={wgKeepAlive}
                          onChange={(e) => setWgKeepAlive(Number(e.target.value))}
                          className="c2ray-input mt-1 tabular-nums"
                        />
                      </label>
                    </fieldset>
                  </div>
                )}

                {(protocol === "socks" || protocol === "http") && (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.usernameOpt")}
                      <input
                        type="text"
                        name="username"
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.passwordOpt")}
                      <input
                        type="text"
                        name="password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1"
                      />
                    </label>
                  </div>
                )}
              </>
            )}
          </div>
        </div>

        {/* AETHER TABS 2, 3, 4 */}
        {protocol === "aether" && (
          <AetherExtraTabPanels
            idPrefix={idPrefix}
            activeTab={tab}
            cfg={aetherCfg}
            onChangeCfg={setAetherCfg}
            dialerProxyID={dialerProxyID}
            onChangeDialerProxyID={setDialerProxyID}
            relayCandidates={relayCandidates}
            selectedRelay={selectedRelay}
            psiphonInstalled={Boolean(psiphonStatus?.installed)}
            psiphonAvailableRegions={psiphonStatus?.available_regions || []}
            previewCommand={previewJSON}
            previewErr={previewErr}
            loadingPreview={loadingPreview}
            onRefreshPreview={() => void loadOutboundPreview()}
          />
        )}

        {/* PSIPHON TABS 2, 3, 4 */}
        {protocol === "psiphon" && (
          <>
            {tab === "transport" && (
              <PsiphonCDNAndAdvancedFields
                idPrefix={idPrefix}
                cfg={psiphonCfg}
                onChangeCfg={setPsiphonCfg}
                showProtocolsAndOverlay
              />
            )}
            {(tab === "finalmask" || tab === "preview") && (
              <PsiphonChainAndPreview
                idPrefix={idPrefix}
                activeTab={tab}
                cfg={psiphonCfg}
                dialerProxyID={dialerProxyID}
                onChangeDialerProxyID={setDialerProxyID}
                relayCandidates={relayCandidates}
                selectedRelay={selectedRelay}
                previewJSON={previewJSON}
                previewWarnings={hyPreviewWarnings}
                previewMode={psiPreviewMode}
                previewErr={previewErr}
                loadingPreview={loadingPreview}
                onRefreshPreview={() => void loadOutboundPreview()}
              />
            )}
          </>
        )}

        {/* HYSTERIA 2 NATIVE TABS 2, 3, 4, 5 */}
        {isNativeHysteria && (
          <HysteriaExtraTabPanels
            idPrefix={idPrefix}
            activeTab={tab}
            cfg={hyCfg}
            onChangeCfg={setHyCfg}
            hyUDPHopPorts={hyUDPHopPorts}
            hyUDPHopInterval={hyUDPHopInterval}
            hyDisablePMTU={hyDisablePMTU}
            onChangeHyUDPHopPorts={setHyUDPHopPorts}
            onChangeHyUDPHopInterval={setHyUDPHopInterval}
            onChangeHyDisablePMTU={setHyDisablePMTU}
            sni={sni}
            allowInsecure={allowInsecure}
            pinnedPeerCertSha256={pinnedPeerCertSha256}
            echConfigList={echConfigList}
            onChangeSni={setSni}
            onChangeAllowInsecure={setAllowInsecure}
            onChangePinnedPeerCertSha256={setPinnedPeerCertSha256}
            onChangeEchConfigList={setEchConfigList}
            previewYAML={previewJSON}
            previewWarnings={hyPreviewWarnings}
            previewErr={previewErr}
            loadingPreview={loadingPreview}
            onRefreshPreview={() => void loadOutboundPreview()}
          />
        )}

        {/* DNS TUNNEL TABS 2, 3, 4 */}
        {protocol === "dnstunnel" && (
          <DNSTunnelExtraTabPanels
            activeTab={tab}
            cfg={dnsTunnelCfg}
            onChangeCfg={setDnsTunnelCfg}
            editingProfileId={editingProfile?.id}
            dnsPoolsVersion={dnsPoolsVersion}
            onOpenDNSScanner={onOpenDNSScanner}
            previewText={previewJSON}
            previewWarnings={hyPreviewWarnings}
            previewErr={previewErr}
            loadingPreview={loadingPreview}
            onRefreshPreview={() => void loadOutboundPreview()}
          />
        )}

        {/* FIREFOX VPN TABS 2, 3, 4 */}
        {protocol === "firefoxvpn" && (
          <FirefoxVPNExtraTabPanels
            activeTab={tab}
            cfg={ffCfg}
            onChangeCfg={setFFCfg}
            dialerProxyID={dialerProxyID}
            onChangeDialerProxyID={setDialerProxyID}
            relayCandidates={relayCandidates}
            selectedRelay={selectedRelay ?? undefined}
            firefoxvpnStatus={firefoxvpnStatus}
            firefoxvpnRelayEvent={firefoxvpnRelayEvent}
            buildPayload={buildPayload}
          />
        )}

        {/* TAB 2: TRANSPORT / QUIC & HOP */}
        {canTransport && !isNativeHysteria && (
          <div
            role="tabpanel"
            aria-labelledby={`${idPrefix}-tab-transport`}
            hidden={tab !== "transport"}
          >
            {protocol === "hysteria2" ? (
              <div className="space-y-4 pt-1">
                <div className="rounded-2xl border border-cyan-500/20 bg-cyan-500/5 px-3.5 py-2.5 text-xs text-[var(--text-secondary)]">
                  {t("editor.hyTransportBanner")}
                </div>

                <fieldset className="grid gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5 sm:grid-cols-2">
                  <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
                    {t("editor.udpHopLegend")}
                  </legend>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("editor.hopPorts")}
                    <input
                      type="text"
                      name="hy_udphop_ports"
                      value={hyUDPHopPorts}
                      onChange={(e) => setHyUDPHopPorts(e.target.value)}
                      placeholder="e.g. 20000-50000 or 10000,10002-10010"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("editor.hopInterval")}
                    <input
                      type="text"
                      name="hy_udphop_interval"
                      disabled={!hyUDPHopPorts.trim()}
                      value={hyUDPHopInterval}
                      onChange={(e) => setHyUDPHopInterval(e.target.value)}
                      placeholder="30 or 10-30"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs disabled:opacity-50"
                    />
                  </label>
                </fieldset>

                <fieldset className="grid gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5 sm:grid-cols-3">
                  <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
                    {t("editor.quicTimersLegend")}
                  </legend>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("editor.udpIdleTimeout")}
                    <input
                      type="number"
                      name="hy_udp_idle_timeout"
                      min={0}
                      max={600}
                      value={hyUDPIdleTimeout}
                      onChange={(e) => setHyUDPIdleTimeout(Number(e.target.value))}
                      className="c2ray-input mt-1 tabular-nums"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("editor.maxIdleTimeout")}
                    <input
                      type="number"
                      name="hy_max_idle_timeout"
                      min={0}
                      max={120}
                      value={hyMaxIdleTimeout}
                      onChange={(e) => setHyMaxIdleTimeout(Number(e.target.value))}
                      className="c2ray-input mt-1 tabular-nums"
                    />
                  </label>
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("editor.keepAlivePeriod")}
                    <input
                      type="number"
                      name="hy_keep_alive_period"
                      min={0}
                      max={60}
                      value={hyKeepAlivePeriod}
                      onChange={(e) => setHyKeepAlivePeriod(Number(e.target.value))}
                      className="c2ray-input mt-1 tabular-nums"
                    />
                  </label>
                  <label className="flex cursor-pointer items-center gap-2.5 pt-1 text-xs text-[var(--text-secondary)] sm:col-span-3">
                    <input
                      type="checkbox"
                      checked={hyDisablePMTU}
                      onChange={(e) => setHyDisablePMTU(e.target.checked)}
                    />
                    <span>{t("editor.disablePmtu")}</span>
                  </label>
                </fieldset>
              </div>
            ) : (
              <div className="space-y-4 pt-1">
                <div className="grid gap-3 sm:grid-cols-2">
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    {t("editor.transportNetwork")}
                    <select
                      name="network"
                      value={network}
                      onChange={(e) => handleNetworkChange(e.target.value)}
                      className="c2ray-input mt-1"
                    >
                      <option value="tcp">tcp (RAW)</option>
                      <option value="raw">raw (modern TCP alias)</option>
                      <option value="xhttp">xhttp (SplitHTTP)</option>
                      <option value="ws">ws (WebSocket)</option>
                      <option value="grpc">grpc</option>
                      <option value="httpupgrade">httpupgrade</option>
                      <option value="kcp">kcp (mKCP — UDP, no TLS)</option>
                    </select>
                  </label>

                  {network === "xhttp" && (
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.xhttpMode")}
                      <select
                        name="xhttp_mode"
                        value={mode || "auto"}
                        onChange={(e) => setMode(e.target.value)}
                        className="c2ray-input mt-1"
                      >
                        <option value="auto">auto</option>
                        <option value="packet-up">packet-up</option>
                        <option value="stream-up">stream-up</option>
                        <option value="stream-one">stream-one</option>
                      </select>
                    </label>
                  )}

                  {network === "grpc" && (
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.grpcMode")}
                      <select
                        name="grpc_mode"
                        value={mode || "gun"}
                        onChange={(e) => setMode(e.target.value)}
                        className="c2ray-input mt-1"
                      >
                        <option value="gun">gun (single stream)</option>
                        <option value="multi">multi (multiMode)</option>
                      </select>
                    </label>
                  )}

                  {(network === "tcp" || network === "raw") && (
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.headerType")}
                      <select
                        name="header_type"
                        value={headerType || "none"}
                        onChange={(e) =>
                          setHeaderType(e.target.value === "none" ? "" : e.target.value)
                        }
                        className="c2ray-input mt-1"
                      >
                        <option value="none">{t("common.none")}</option>
                        <option value="http">http (HTTP masquerading)</option>
                      </select>
                    </label>
                  )}

                  {network === "kcp" && (
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.kcpHeaderType")}
                      <select
                        name="kcp_header_type"
                        value={headerType || "none"}
                        onChange={(e) =>
                          setHeaderType(e.target.value === "none" ? "" : e.target.value)
                        }
                        className="c2ray-input mt-1"
                      >
                        <option value="none">none</option>
                        <option value="srtp">srtp</option>
                        <option value="utp">utp</option>
                        <option value="wechat-video">wechat-video</option>
                        <option value="dtls">dtls</option>
                        <option value="wireguard">wireguard</option>
                        <option value="dns">dns</option>
                      </select>
                    </label>
                  )}
                </div>

                {(network === "ws" ||
                  network === "httpupgrade" ||
                  network === "xhttp" ||
                  ((network === "tcp" || network === "raw") &&
                    headerType === "http")) && (
                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.host")}
                      <input
                        type="text"
                        name="host"
                        value={host}
                        onChange={(e) => setHost(e.target.value)}
                        placeholder="cdn.example.com"
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.path")}
                      <input
                        type="text"
                        name="path"
                        value={path}
                        onChange={(e) => setPath(e.target.value)}
                        placeholder="/"
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                  </div>
                )}

                {network === "ws" && (
                  <label className="block max-w-xs text-xs font-medium text-[var(--text-secondary)]">
                    {t("editor.wsHeartbeat")}
                    <input
                      type="number"
                      name="ws_heartbeat"
                      min={0}
                      value={wsHeartbeat}
                      onChange={(e) => setWsHeartbeat(Number(e.target.value))}
                      className="c2ray-input mt-1 tabular-nums"
                    />
                  </label>
                )}

                {network === "grpc" && (
                  <div className="space-y-3">
                    <div className="grid gap-3 sm:grid-cols-2">
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.serviceName")}
                        <input
                          type="text"
                          name="service_name"
                          value={serviceName}
                          onChange={(e) => setServiceName(e.target.value)}
                          placeholder="grpcService"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.authority")}
                        <input
                          type="text"
                          name="authority"
                          value={authority}
                          onChange={(e) => setAuthority(e.target.value)}
                          placeholder="optional authority header"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                    </div>
                    <fieldset className="grid gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5 sm:grid-cols-3">
                      <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
                        {t("editor.grpcTuning")}
                      </legend>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.idleTimeoutOff")}
                        <input
                          type="number"
                          name="grpc_idle_timeout"
                          min={0}
                          value={grpcIdleTimeout}
                          onChange={(e) => setGrpcIdleTimeout(Number(e.target.value))}
                          className="c2ray-input mt-1 tabular-nums"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.healthCheckTimeout")}
                        <input
                          type="number"
                          name="grpc_health_check_timeout"
                          min={0}
                          value={grpcHealthCheckTimeout}
                          onChange={(e) =>
                            setGrpcHealthCheckTimeout(Number(e.target.value))
                          }
                          className="c2ray-input mt-1 tabular-nums"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        {t("editor.initialWindowSize")}
                        <input
                          type="number"
                          name="grpc_initial_windows_size"
                          min={0}
                          value={grpcInitialWindowsSize}
                          onChange={(e) =>
                            setGrpcInitialWindowsSize(Number(e.target.value))
                          }
                          className="c2ray-input mt-1 tabular-nums"
                        />
                      </label>
                      <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-2">
                        {t("editor.customUserAgent")}
                        <input
                          type="text"
                          name="grpc_user_agent"
                          value={grpcUserAgent}
                          onChange={(e) => setGrpcUserAgent(e.target.value)}
                          placeholder="Optional gRPC User-Agent"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      <label className="flex cursor-pointer items-center gap-2 self-end pb-2 text-xs text-[var(--text-secondary)]">
                        <input
                          type="checkbox"
                          checked={grpcPermitWithoutStream}
                          onChange={(e) => setGrpcPermitWithoutStream(e.target.checked)}
                        />
                        <span>{t("editor.permitWithoutStream")}</span>
                      </label>
                    </fieldset>
                  </div>
                )}

                {network === "kcp" && (
                  <div className="grid gap-3 sm:grid-cols-3">
                    <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-3">
                      {t("editor.kcpSeed")}
                      <input
                        type="text"
                        name="seed"
                        value={seed}
                        onChange={(e) => setSeed(e.target.value)}
                        placeholder="Optional obfuscation seed"
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      MTU (0 = 1350)
                      <input
                        type="number"
                        name="kcp_mtu"
                        min={0}
                        max={1460}
                        value={kcpMTU}
                        onChange={(e) => setKcpMTU(Number(e.target.value))}
                        className="c2ray-input mt-1 tabular-nums"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      TTI ms (0 = 20)
                      <input
                        type="number"
                        name="kcp_tti"
                        min={0}
                        max={1000}
                        value={kcpTTI}
                        onChange={(e) => setKcpTTI(Number(e.target.value))}
                        className="c2ray-input mt-1 tabular-nums"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      Uplink MB/s (0 = 5)
                      <input
                        type="number"
                        name="kcp_uplink"
                        min={0}
                        value={kcpUplink}
                        onChange={(e) => setKcpUplink(Number(e.target.value))}
                        className="c2ray-input mt-1 tabular-nums"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      Downlink MB/s (0 = 20)
                      <input
                        type="number"
                        name="kcp_downlink"
                        min={0}
                        value={kcpDownlink}
                        onChange={(e) => setKcpDownlink(Number(e.target.value))}
                        className="c2ray-input mt-1 tabular-nums"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      CWND Multiplier (0 = 1)
                      <input
                        type="number"
                        name="kcp_cwnd_multiplier"
                        min={0}
                        value={kcpCwndMultiplier}
                        onChange={(e) => setKcpCwndMultiplier(Number(e.target.value))}
                        className="c2ray-input mt-1 tabular-nums"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      Max Sending Window (0 = default)
                      <input
                        type="number"
                        name="kcp_max_sending_window"
                        min={0}
                        value={kcpMaxSendingWindow}
                        onChange={(e) => setKcpMaxSendingWindow(Number(e.target.value))}
                        className="c2ray-input mt-1 tabular-nums"
                      />
                    </label>
                  </div>
                )}

                {network === "xhttp" && (
                  <div className="space-y-4 border-t border-[var(--border-subtle)] pt-3">
                    <fieldset className="grid gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5 sm:grid-cols-3">
                      <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
                        {t("editor.xhttpOptions")}
                      </legend>
                      <label className="block text-xs font-medium text-[var(--text-secondary)]">
                        X-Padding Bytes
                        <input
                          type="text"
                          name="xhttp_padding_bytes"
                          value={xhttpPaddingBytes}
                          onChange={(e) => setXhttpPaddingBytes(e.target.value)}
                          placeholder="100-1000"
                          {...TECH_INPUT_PROPS}
                          className="c2ray-input mt-1 font-mono text-xs"
                        />
                      </label>
                      {(mode === "" || mode === "auto" || mode === "packet-up") && (
                        <>
                          <label className="block text-xs font-medium text-[var(--text-secondary)]">
                            Max Each Post Bytes
                            <input
                              type="text"
                              name="xhttp_sc_max_each_post_bytes"
                              value={xhttpScMaxEachPostBytes}
                              onChange={(e) =>
                                setXhttpScMaxEachPostBytes(e.target.value)
                              }
                              placeholder="1000000"
                              {...TECH_INPUT_PROPS}
                              className="c2ray-input mt-1 font-mono text-xs"
                            />
                          </label>
                          <label className="block text-xs font-medium text-[var(--text-secondary)]">
                            Min Posts Interval (ms)
                            <input
                              type="text"
                              name="xhttp_sc_min_posts_interval_ms"
                              value={xhttpScMinPostsIntervalMs}
                              onChange={(e) =>
                                setXhttpScMinPostsIntervalMs(e.target.value)
                              }
                              placeholder="30"
                              {...TECH_INPUT_PROPS}
                              className="c2ray-input mt-1 font-mono text-xs"
                            />
                          </label>
                        </>
                      )}
                      <div className="flex flex-wrap items-center gap-4 pt-1 sm:col-span-3">
                        <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                          <input
                            type="checkbox"
                            checked={xhttpNoGRPCHeader}
                            onChange={(e) => setXhttpNoGRPCHeader(e.target.checked)}
                          />
                          <span>
                            No gRPC Header (<code className="font-mono">noGRPCHeader</code>)
                          </span>
                        </label>
                        <label className="flex cursor-pointer items-center gap-2 text-xs text-[var(--text-secondary)]">
                          <input
                            type="checkbox"
                            checked={xhttpNoSSEHeader}
                            onChange={(e) => setXhttpNoSSEHeader(e.target.checked)}
                          />
                          <span>
                            No SSE Header (<code className="font-mono">noSSEHeader</code>)
                          </span>
                        </label>
                      </div>
                    </fieldset>

                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-[var(--text-primary)]">
                          XHTTP Extra JSON (<code className="font-mono">xhttpSettings.extra</code> — xmux, downloadSettings)
                        </span>
                        <div className="flex items-center gap-1.5">
                          <JSONValidationPill raw={extraJSON} />
                          <button
                            type="button"
                            onClick={() => setExtraJSON(XHTTP_EXTRA_TEMPLATE)}
                            className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-0.5 text-[11px] font-medium text-[var(--brand-primary)]"
                          >
                            {t("editor.insertTemplate")}
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              const fmt = prettyFormatJSON(extraJSON);
                              if (fmt !== null) setExtraJSON(fmt);
                            }}
                            className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                          >
                            <Wand2 className="h-3 w-3" />
                            {t("common.format")}
                          </button>
                        </div>
                      </div>
                      <textarea
                        name="extra_json"
                        rows={4}
                        value={extraJSON}
                        onChange={(e) => setExtraJSON(e.target.value)}
                        placeholder='{"scMaxEachPostBytes": 1000000, "xmux": {...}, "downloadSettings": {...}}'
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input c2ray-textarea-auto font-mono text-xs"
                      />
                    </div>

                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-[var(--text-primary)]">
                          XHTTP Settings Raw JSON Override (<code className="font-mono">streamSettings.xhttpSettings</code>)
                        </span>
                        <div className="flex items-center gap-1.5">
                          <JSONValidationPill raw={xhttpRawJSON} />
                          <button
                            type="button"
                            onClick={() => {
                              const fmt = prettyFormatJSON(xhttpRawJSON);
                              if (fmt !== null) setXhttpRawJSON(fmt);
                            }}
                            className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                          >
                            <Wand2 className="h-3 w-3" />
                            {t("common.format")}
                          </button>
                        </div>
                      </div>
                      <textarea
                        name="xhttp_raw_json"
                        rows={3}
                        value={xhttpRawJSON}
                        onChange={(e) => setXhttpRawJSON(e.target.value)}
                        placeholder='Optional raw JSON merged directly into xhttpSettings (e.g. custom headers, xPaddingObfsMode, sessionIDPlacement)'
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input c2ray-textarea-auto font-mono text-xs"
                      />
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* TAB 3: TLS / REALITY */}
        {canSecurity && !isNativeHysteria && (
          <div
            role="tabpanel"
            aria-labelledby={`${idPrefix}-tab-security`}
            hidden={tab !== "security"}
          >
            <div className="space-y-4 pt-1">
              <div className="grid gap-3 sm:grid-cols-2">
                {protocol === "hysteria2" ? (
                  <div className="flex flex-col justify-center rounded-xl border border-cyan-500/20 bg-cyan-500/5 px-3 py-2 text-xs text-[var(--text-secondary)]">
                    <span className="font-semibold text-[var(--text-primary)]">
                      {t("editor.hyTlsRequired")}
                    </span>
                    <span className="text-[11px] text-[var(--text-muted)]">
                      {t("editor.hyTlsRequiredDesc")}
                    </span>
                  </div>
                ) : (
                  <fieldset className="space-y-1.5">
                    <legend className="text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.transportSecurity")}
                    </legend>
                    <div className="flex flex-wrap gap-1.5 pt-0.5">
                      {(
                        [
                          { value: "none", label: t("common.none") },
                          { value: "tls", label: "TLS" },
                          ...(canReality
                            ? [{ value: "reality", label: "REALITY" }]
                            : []),
                        ] as const
                      ).map((opt) => {
                        const checked = security === opt.value;
                        return (
                          <label
                            key={opt.value}
                            className={`inline-flex cursor-pointer items-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-semibold transition-colors ${
                              checked
                                ? "border-cyan-500/50 bg-cyan-500/15 text-[var(--brand-primary)]"
                                : "border-[var(--border-subtle)] bg-[var(--bg-muted)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                            }`}
                          >
                            <input
                              type="radio"
                              name={`${idPrefix}-security`}
                              value={opt.value}
                              checked={checked}
                              onChange={() => handleSecurityChange(opt.value)}
                              className="sr-only"
                            />
                            <span>{opt.label}</span>
                          </label>
                        );
                      })}
                    </div>
                  </fieldset>
                )}

                {security !== "none" && (
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    SNI (Server Name)
                    <input
                      type="text"
                      name="sni"
                      value={sni}
                      onChange={(e) => setSni(e.target.value)}
                      placeholder="www.example.com"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>
                )}
              </div>

              {security === "tls" && (
                <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/60 p-4">
                  <legend className="inline-flex items-center gap-2 px-1 text-xs font-semibold text-[var(--text-primary)]">
                    <Shield className="h-4 w-4 text-[var(--brand-primary)]" />
                    {t("editor.tlsSettingsTitle")}
                  </legend>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.utlsFingerprint")}
                      <input
                        type="text"
                        name="fingerprint"
                        list={fpTlsListId}
                        value={fingerprint}
                        onChange={(e) => setFingerprint(e.target.value)}
                        placeholder="Leave blank for Go TLS, or chrome, firefox, randomized..."
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.alpnCsv")}
                      <input
                        type="text"
                        name="alpn"
                        value={alpn}
                        onChange={(e) => setAlpn(e.target.value)}
                        placeholder={
                          protocol === "hysteria2" ? "h3" : "h2,http/1.1 or h3"
                        }
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.minTlsVersion")}
                      <select
                        name="tls_min_version"
                        value={tlsMinVersion}
                        onChange={(e) => setTlsMinVersion(e.target.value)}
                        className="c2ray-input mt-1"
                      >
                        <option value="">{t("common.default")} (1.2)</option>
                        <option value="1.2">1.2</option>
                        <option value="1.3">1.3</option>
                      </select>
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.maxTlsVersion")}
                      <select
                        name="tls_max_version"
                        value={tlsMaxVersion}
                        onChange={(e) => setTlsMaxVersion(e.target.value)}
                        className="c2ray-input mt-1"
                      >
                        <option value="">{t("common.default")} (1.3)</option>
                        <option value="1.2">1.2</option>
                        <option value="1.3">1.3</option>
                      </select>
                    </label>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-3">
                    <label className="block text-xs font-medium text-[var(--text-secondary)] sm:col-span-2">
                      {t("editor.echConfigList")}
                      <input
                        type="text"
                        name="ech_config_list"
                        value={echConfigList}
                        onChange={(e) => setEchConfigList(e.target.value)}
                        placeholder="Base64 ECH config list or domain+DoH query"
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.echForceQuery")}
                      <select
                        name="ech_force_query"
                        value={echForceQuery}
                        onChange={(e) => setEchForceQuery(e.target.value)}
                        className="c2ray-input mt-1"
                      >
                        <option value="">{t("common.default")}</option>
                        <option value="none">none</option>
                        <option value="half">half</option>
                        <option value="full">full</option>
                      </select>
                    </label>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.verifyPeerCert")}
                      <input
                        type="text"
                        name="verify_peer_cert_by_name"
                        value={verifyPeerCertByName}
                        onChange={(e) => setVerifyPeerCertByName(e.target.value)}
                        placeholder="cert-domain.example.com"
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      {t("editor.pinnedCert")}
                      <input
                        type="text"
                        name="pinned_peer_cert_sha256"
                        value={pinnedPeerCertSha256}
                        onChange={(e) => setPinnedPeerCertSha256(e.target.value)}
                        placeholder="SHA-256 hex fingerprint (replaces allowInsecure)"
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                  </div>

                  <div className="space-y-1.5 pt-1">
                    <label className="flex cursor-pointer items-center gap-2.5 text-xs text-[var(--text-secondary)]">
                      <input
                        type="checkbox"
                        checked={allowInsecure}
                        onChange={(e) => setAllowInsecure(e.target.checked)}
                      />
                      <span>{t("editor.allowInsecure")}</span>
                    </label>
                    {allowInsecure && (
                      <div className="flex items-start gap-2 rounded-xl border border-amber-500/40 bg-amber-500/15 px-3 py-2 text-[11px] text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200">
                        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-700 dark:text-amber-400" />
                        <span>{t("editor.allowInsecureWarn")}</span>
                      </div>
                    )}
                  </div>
                </fieldset>
              )}

              {security === "reality" && canReality && (
                <fieldset className="space-y-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/60 p-4">
                  <legend className="inline-flex items-center gap-2 px-1 text-xs font-semibold text-[var(--text-primary)]">
                    <Sparkles className="h-4 w-4 text-[var(--brand-secondary)]" />
                    {t("editor.realitySettingsTitle")}
                  </legend>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      Fingerprint (<code className="font-mono">fp</code>)
                      <input
                        type="text"
                        name="reality_fingerprint"
                        list={fpRealityListId}
                        value={fingerprint}
                        onChange={(e) => setFingerprint(e.target.value)}
                        placeholder="chrome"
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      Short ID (<code className="font-mono">sid</code>)
                      <input
                        type="text"
                        name="short_id"
                        value={shortID}
                        onChange={(e) => setShortID(e.target.value)}
                        placeholder="0123456789abcdef"
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                  </div>

                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    Public Key (<code className="font-mono">pbk</code>)
                    <input
                      type="text"
                      name="public_key"
                      value={publicKey}
                      onChange={(e) => setPublicKey(e.target.value)}
                      placeholder="Server X25519 public key"
                      {...TECH_INPUT_PROPS}
                      className="c2ray-input mt-1 font-mono text-xs"
                    />
                  </label>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      SpiderX (<code className="font-mono">spx</code>)
                      <input
                        type="text"
                        name="spider_x"
                        value={spiderX}
                        onChange={(e) => setSpiderX(e.target.value)}
                        placeholder="/"
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                    <label className="block text-xs font-medium text-[var(--text-secondary)]">
                      ML-DSA-65 Verify (<code className="font-mono">mldsa65Verify / pqv</code>)
                      <input
                        type="text"
                        name="mldsa65_verify"
                        value={mldsa65Verify}
                        onChange={(e) => setMldsa65Verify(e.target.value)}
                        placeholder="Post-quantum verification key"
                        {...TECH_INPUT_PROPS}
                        className="c2ray-input mt-1 font-mono text-xs"
                      />
                    </label>
                  </div>
                </fieldset>
              )}

              {security === "none" && (
                <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/50 p-4 text-xs text-[var(--text-secondary)]">
                  {t("editor.tlsDisabledNotice")}
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 4: FINALMASK, CHAIN PROXY & ADVANCED */}
        {protocol !== "custom" && protocol !== "aether" && protocol !== "psiphon" && !isNativeHysteria && (
          <div
            role="tabpanel"
            aria-labelledby={`${idPrefix}-tab-finalmask`}
            hidden={tab !== "finalmask"}
          >
            <div className="space-y-4 pt-1">
              {/* Chain Proxy / dialerProxy */}
              <div className="space-y-2.5 rounded-2xl border border-violet-500/25 bg-violet-500/6 p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Link2 className="h-4 w-4 text-violet-600 dark:text-violet-400" />
                    <div>
                      <div className="text-xs font-semibold text-[var(--text-primary)]">
                        {t("editor.chainProxyTitle")}
                      </div>
                      <p className="text-[11px] text-[var(--text-muted)]">
                        {t("editor.chainProxyDesc")}
                      </p>
                    </div>
                  </div>
                  {dialerProxyID && (
                    <button
                      type="button"
                      onClick={() => setDialerProxyID("")}
                      className="rounded-lg border border-red-500/20 bg-red-500/10 px-2 py-0.5 text-[11px] font-medium text-[var(--status-danger)]"
                    >
                      {t("editor.unchain")}
                    </button>
                  )}
                </div>

                <select
                  aria-label="Upstream relay server"
                  name="dialer_proxy_id"
                  value={dialerProxyID}
                  onChange={(e) => setDialerProxyID(e.target.value)}
                  className="c2ray-input text-xs"
                >
                  <option value="">{t("editor.directNoRelay")}</option>
                  {relayCandidates.map((cand) => (
                    <option key={cand.id} value={String(cand.id)}>
                      {cand.remark} (
                      {cand.protocol === "aether"
                        ? `AETHER · ${(cand.settings.aether?.protocol || "masque").toUpperCase()}`
                        : cand.protocol === "psiphon"
                          ? `PSIPHON${cand.settings.psiphon?.region ? ` · ${cand.settings.psiphon.region}` : ""}`
                          : cand.protocol === "firefoxvpn"
                            ? `FIREFOX VPN · ${(cand.settings.firefoxvpn?.country || cand.settings.firefoxvpn?.selection_mode || "fastest").toUpperCase()}`
                            : `${cand.protocol.toUpperCase()} · ${cand.address}:${cand.port}`}
                      )
                    </option>
                  ))}
                </select>

                {selectedRelay &&
                  ["firefoxvpn", "ffvpn", "armanvpn"].includes(selectedRelay.protocol.toLowerCase()) &&
                  !isMozillaAllowedPort(
                    Number(port) || 0,
                    protocol === "wireguard" || protocol === "hysteria2" || network === "kcp",
                  ) && (
                    <div className="rounded-xl border border-amber-500/40 bg-amber-500/15 p-2.5 text-[11px] text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
                      {t("firefoxvpn.mozillaPortChainWarning", { port: Number(port) || 0 })}
                    </div>
                  )}

                {selectedRelay &&
                  (selectedRelay.protocol.toLowerCase() === "psiphon" ||
                    (selectedRelay.protocol.toLowerCase() === "aether" &&
                      (selectedRelay.settings.aether?.psiphon_mode === "only" ||
                        selectedRelay.settings.aether?.psiphon_mode === "chain"))) &&
                  (protocol === "wireguard" ||
                    protocol === "hysteria2" ||
                    network === "kcp") && (
                    <div className="rounded-xl border border-amber-500/40 bg-amber-500/15 p-2.5 text-[11px] text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/10 dark:text-amber-300">
                      {t("psi.udpChainWarning")}
                    </div>
                  )}

                {selectedRelay && (
                  <div className="flex flex-wrap items-center gap-1.5 rounded-xl bg-[var(--bg-surface)] px-3 py-2 text-[11px] text-[var(--text-secondary)]">
                    <span className="font-semibold text-[var(--text-muted)]">
                      {t("editor.hopPath")}
                    </span>
                    <span className="rounded bg-[var(--bg-muted)] px-1.5 py-0.5 font-medium text-[var(--text-primary)]">
                      Client
                    </span>
                    <ArrowRight className="h-3 w-3 text-violet-600 dark:text-violet-400" />
                    <span className="rounded bg-violet-500/15 px-1.5 py-0.5 font-semibold text-violet-700 dark:text-violet-300">
                      <FlagText text={selectedRelay.remark} />
                    </span>
                    <ArrowRight className="h-3 w-3 text-violet-600 dark:text-violet-400" />
                    <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 font-semibold text-[var(--brand-primary)]">
                      <FlagText text={remark || address || "This Server"} />
                    </span>
                    <ArrowRight className="h-3 w-3 text-violet-600 dark:text-violet-400" />
                    <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-medium text-[var(--status-success)]">
                      Internet
                    </span>
                  </div>
                )}
              </div>

              {/* Outbound-level targetStrategy & sendThrough */}
              <fieldset className="grid gap-3 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/45 p-3.5 sm:grid-cols-2">
                <legend className="px-1 text-[11px] font-semibold text-[var(--text-primary)]">
                  {t("editor.outboundEgressTitle")}
                </legend>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("editor.targetStrategy")}
                  <select
                    name="target_strategy"
                    value={targetStrategy}
                    onChange={(e) => setTargetStrategy(e.target.value)}
                    className="c2ray-input mt-1"
                  >
                    <option value="">{t("common.default")} (AsIs)</option>
                    {OUTBOUND_DOMAIN_STRATEGIES.map((ds) => (
                      <option key={ds} value={ds}>
                        {ds}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="block text-xs font-medium text-[var(--text-secondary)]">
                  {t("editor.sendThrough")}
                  <input
                    type="text"
                    name="send_through"
                    value={sendThrough}
                    onChange={(e) => setSendThrough(e.target.value)}
                    placeholder="e.g. 0.0.0.0 or local interface IP"
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input mt-1 font-mono text-xs"
                  />
                </label>
              </fieldset>

              {fmFamily !== "none" && (
                <div className="space-y-2 border-t border-[var(--border-subtle)] pt-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <div className="text-xs font-semibold text-[var(--text-primary)]">
                        {fmFamily === "udp"
                          ? t("editor.udpFinalMask")
                          : t("editor.tcpFinalMask")}
                      </div>
                      <p className="text-[11px] text-[var(--text-muted)]">
                        {fmFamily === "udp"
                          ? "UDP masks for QUIC/mKCP/WireGuard: salamander, udphop, noise, xdns, mkcp-legacy, header-custom."
                          : "TCP masks for RAW/WS/gRPC/HTTPUpgrade/XHTTP: fragment, header-custom, sudoku."}
                      </p>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <JSONValidationPill raw={finalMaskJSON} />
                      <button
                        type="button"
                        onClick={() => {
                          const fmt = prettyFormatJSON(finalMaskJSON);
                          if (fmt !== null) setFinalMaskJSON(fmt);
                        }}
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                      >
                        <Wand2 className="h-3 w-3" />
                        {t("common.format")}
                      </button>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    {visibleFinalMaskTemplates.map((tpl) => (
                      <button
                        key={tpl.label}
                        type="button"
                        onClick={() => setFinalMaskJSON(tpl.json)}
                        className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 text-[11px] font-medium text-[var(--brand-primary)] hover:border-cyan-500/40"
                      >
                        + {tpl.label}
                      </button>
                    ))}
                    {finalMaskJSON.trim() && (
                      <button
                        type="button"
                        onClick={() => setFinalMaskJSON("")}
                        className="rounded-lg border border-red-500/20 bg-red-500/10 px-2.5 py-1 text-[11px] font-medium text-[var(--status-danger)]"
                      >
                        {t("common.clear")}
                      </button>
                    )}
                  </div>

                  <textarea
                    name="finalmask_json"
                    rows={6}
                    value={finalMaskJSON}
                    onChange={(e) => setFinalMaskJSON(e.target.value)}
                    placeholder={
                      fmFamily === "udp"
                        ? '{"udp": [{"type": "salamander", "settings": {"password": "..."}}]}'
                        : '{"tcp": [{"type": "fragment", "settings": {"packets": "tlshello", "length": "100-200", "delay": "10-20"}}]}'
                    }
                    {...TECH_INPUT_PROPS}
                    className="c2ray-input c2ray-textarea-auto font-mono text-xs"
                  />
                </div>
              )}

              {DIAL_MODE_PROTOCOLS.has(protocol) && (
                <DialModeEditor
                  value={dialMode}
                  onChange={setDialMode}
                  network={network}
                  security={security}
                  hasDialerProxy={Boolean(dialerProxyID)}
                  finalMaskJSON={finalMaskJSON}
                  sockoptJSON={sockoptJSON}
                  coreStatus={coreStatus}
                  hostOS={hostOS}
                  address={address}
                  scanEvent={sniSpoofScanEvent}
                  onApplyScanResult={(ip, domain) => {
                    setAddress(ip);
                    const isRawIP =
                      /^\d{1,3}(\.\d{1,3}){3}$/.test(domain) ||
                      domain.includes(":");
                    if (!isRawIP && domain.trim()) {
                      const existing = parseDecoy222(dialMode);
                      const next = buildDecoy222({
                        strict: existing?.strict ?? false,
                        method:
                          existing && existing.method !== "hex"
                            ? existing.method
                            : "clienthello",
                        drop: existing?.drop ?? "auto",
                        ttl: existing?.ttl ?? 10,
                        target: domain,
                      });
                      setDialMode(next);
                      pushToast(
                        t("editor.sniScanApplied", { ip, domain }),
                        "success",
                      );
                    } else {
                      pushToast(
                        t("editor.sniScanAppliedIpOnly", { ip }),
                        "success",
                      );
                    }
                  }}
                />
              )}

              <div className="space-y-2 border-t border-[var(--border-subtle)] pt-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-xs font-semibold text-[var(--text-primary)]">
                      {t("editor.sockoptTitle")}
                    </div>
                    <p className="text-[11px] text-[var(--text-muted)]">
                      Optional overrides merged with global Fragment &amp; TUN sockopt (e.g.{" "}
                      <code className="font-mono">tcpFastOpen</code>,{" "}
                      <code className="font-mono">tcpMptcp</code>,{" "}
                      <code className="font-mono">interface</code>,{" "}
                      <code className="font-mono">mark</code>).
                    </p>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <JSONValidationPill raw={sockoptJSON} />
                    <button
                      type="button"
                      onClick={() => setSockoptJSON(SOCKOPT_TEMPLATE)}
                      className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-0.5 text-[11px] font-medium text-[var(--brand-primary)]"
                    >
                      + TFO / MPTCP
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        const fmt = prettyFormatJSON(sockoptJSON);
                        if (fmt !== null) setSockoptJSON(fmt);
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2 py-0.5 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    >
                      <Wand2 className="h-3 w-3" />
                      {t("common.format")}
                    </button>
                  </div>
                </div>
                <textarea
                  name="sockopt_json"
                  rows={4}
                  value={sockoptJSON}
                  onChange={(e) => setSockoptJSON(e.target.value)}
                  placeholder='{"tcpFastOpen": true, "tcpMptcp": true}'
                  {...TECH_INPUT_PROPS}
                  className="c2ray-input c2ray-textarea-auto font-mono text-xs"
                />
              </div>
            </div>
          </div>
        )}

        {/* TAB 5: LIVE OUTBOUND JSON PREVIEW */}
        {protocol !== "custom" && protocol !== "aether" && protocol !== "psiphon" && !isNativeHysteria && (
          <div
            role="tabpanel"
            aria-labelledby={`${idPrefix}-tab-preview`}
            hidden={tab !== "preview"}
          >
            <div className="space-y-3 pt-1">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--text-primary)]">
                  <Code2 className="h-4 w-4 text-[var(--brand-primary)]" />
                  {t("editor.generatedOutboundJson")}
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={loadingPreview}
                    onClick={() => void loadOutboundPreview()}
                    className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  >
                    <RefreshCw
                      className={`h-3 w-3 ${loadingPreview ? "animate-spin" : ""}`}
                    />
                    {t("common.refresh")}
                  </button>
                  <button
                    type="button"
                    disabled={!previewJSON}
                    onClick={async () => {
                      await navigator.clipboard.writeText(previewJSON);
                      pushToast(t("editor.toastCopiedOutboundJson"), "success");
                    }}
                    className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-muted)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] disabled:opacity-45"
                  >
                    <Copy className="h-3 w-3" />
                    {t("common.copy")}
                  </button>
                </div>
              </div>

              {previewErr && (
                <div
                  role="alert"
                  className="rounded-xl border border-red-500/30 bg-red-500/10 px-3.5 py-2.5 text-xs text-[var(--status-danger)]"
                >
                  {previewErr}
                </div>
              )}

              <pre className="custom-scroll max-h-[430px] overflow-auto rounded-2xl border border-[var(--border-subtle)] bg-slate-950/90 p-4 font-mono text-[11px] leading-relaxed text-cyan-100">
                {loadingPreview
                  ? t("editor.generatingJson")
                  : previewJSON || t("editor.noPreview")}
              </pre>
            </div>
          </div>
        )}
          </div>
        </div>

        <div className="flex shrink-0 items-center justify-between gap-3 border-t border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-6 py-3.5">
          <div>
            {tabItems.length > 1 && (
              <div className="inline-flex items-center gap-1 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-muted)]/70 p-0.5">
                <button
                  type="button"
                  disabled={activeTabIndex <= 0}
                  onClick={() => selectTab(tabItems[activeTabIndex - 1].id)}
                  title={t("editor.prevTab")}
                  aria-label={t("editor.prevTab")}
                  className="inline-flex h-7 w-7 items-center justify-center rounded-lg text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] disabled:pointer-events-none disabled:opacity-35"
                >
                  <ChevronLeft className="h-4 w-4" />
                </button>
                <span className="px-1.5 text-[11px] font-semibold tabular-nums text-[var(--text-muted)]">
                  {activeTabIndex + 1} / {tabItems.length}
                </span>
                <button
                  type="button"
                  disabled={activeTabIndex >= tabItems.length - 1}
                  onClick={() => selectTab(tabItems[activeTabIndex + 1].id)}
                  title={t("editor.nextTab")}
                  aria-label={t("editor.nextTab")}
                  className="inline-flex h-7 w-7 items-center justify-center rounded-lg text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-elevated)] hover:text-[var(--text-primary)] disabled:pointer-events-none disabled:opacity-35"
                >
                  <ChevronRight className="h-4 w-4" />
                </button>
              </div>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-xl border border-[var(--border-subtle)] px-4 py-2 text-xs font-medium text-[var(--text-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
            >
              {t("common.cancel")}
            </button>
            <button
              type="submit"
              disabled={saving}
              className={`rounded-xl px-5 py-2 text-xs font-semibold transition-all hover:brightness-110 active:scale-[0.98] disabled:opacity-60 ${activeCoreTheme.buttonGradient}`}
            >
              {saving ? t("common.saving") : t("editor.saveServerBtn")}
            </button>
          </div>
        </div>
      </form>
    </Modal>
  );
}
