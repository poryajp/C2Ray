import { useEffect, useRef } from "react";
import type {
  AetherScanEvent,
  AetherStatus,
  ConnectionEntry,
  CoreStatus,
  DNSTunnelScanEvent,
  DNSTunnelStatus,
  DownloadProgress,
  FailoverEvent,
  FirefoxVPNPingStreamEvent,
  FirefoxVPNRelayStreamEvent,
  FirefoxVPNStatus,
  HysteriaStatus,
  LogEntry,
  PsiphonStatus,
  SNISpoofScanEvent,
  TestProgressEvent,
  TrafficSample,
} from "./types";

interface WSMessage {
  type: string;
  data: unknown;
}

interface UseWebSocketOptions {
  enabled: boolean;
  onLog?: (entry: LogEntry) => void;
  onTraffic?: (sample: TrafficSample) => void;
  onCoreStatus?: (status: CoreStatus) => void;
  onAetherStatus?: (status: AetherStatus) => void;
  onAetherScan?: (ev: AetherScanEvent) => void;
  onSNISpoofScan?: (ev: SNISpoofScanEvent) => void;
  onPsiphonStatus?: (status: PsiphonStatus) => void;
  onHysteriaStatus?: (status: HysteriaStatus) => void;
  onDNSTunnelStatus?: (status: DNSTunnelStatus) => void;
  onDNSTunnelScan?: (ev: DNSTunnelScanEvent) => void;
  onFirefoxVPNStatus?: (status: FirefoxVPNStatus) => void;
  onFirefoxVPNPing?: (ev: FirefoxVPNPingStreamEvent) => void;
  onFirefoxVPNRelayTest?: (ev: FirefoxVPNRelayStreamEvent) => void;
  onTestProgress?: (ev: TestProgressEvent) => void;
  onDownloadProgress?: (ev: DownloadProgress) => void;
  onFailover?: (ev: FailoverEvent) => void;
  onConnection?: (entry: ConnectionEntry) => void;
}

export function useWebSocket({
  enabled,
  onLog,
  onTraffic,
  onCoreStatus,
  onAetherStatus,
  onAetherScan,
  onSNISpoofScan,
  onPsiphonStatus,
  onHysteriaStatus,
  onDNSTunnelStatus,
  onDNSTunnelScan,
  onFirefoxVPNStatus,
  onFirefoxVPNPing,
  onFirefoxVPNRelayTest,
  onTestProgress,
  onDownloadProgress,
  onFailover,
  onConnection,
}: UseWebSocketOptions) {
  const callbacksRef = useRef({
    onLog,
    onTraffic,
    onCoreStatus,
    onAetherStatus,
    onAetherScan,
    onSNISpoofScan,
    onPsiphonStatus,
    onHysteriaStatus,
    onDNSTunnelStatus,
    onDNSTunnelScan,
    onFirefoxVPNStatus,
    onFirefoxVPNPing,
    onFirefoxVPNRelayTest,
    onTestProgress,
    onDownloadProgress,
    onFailover,
    onConnection,
  });
  callbacksRef.current = {
    onLog,
    onTraffic,
    onCoreStatus,
    onAetherStatus,
    onAetherScan,
    onSNISpoofScan,
    onPsiphonStatus,
    onHysteriaStatus,
    onDNSTunnelStatus,
    onDNSTunnelScan,
    onFirefoxVPNStatus,
    onFirefoxVPNPing,
    onFirefoxVPNRelayTest,
    onTestProgress,
    onDownloadProgress,
    onFailover,
    onConnection,
  };

  useEffect(() => {
    if (!enabled) return;

    let ws: WebSocket | null = null;
    let closedByEffect = false;
    let retryTimer: number | undefined;

    function connect() {
      if (closedByEffect) return;
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      ws = new WebSocket(`${proto}//${window.location.host}/ws`);

      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data as string) as WSMessage;
          switch (msg.type) {
            case "log":
              callbacksRef.current.onLog?.(msg.data as LogEntry);
              break;
            case "traffic":
              callbacksRef.current.onTraffic?.(msg.data as TrafficSample);
              break;
            case "core_status":
              callbacksRef.current.onCoreStatus?.(msg.data as CoreStatus);
              break;
            case "aether_status":
              callbacksRef.current.onAetherStatus?.(msg.data as AetherStatus);
              break;
            case "aether_scan":
              callbacksRef.current.onAetherScan?.(msg.data as AetherScanEvent);
              break;
            case "snispoof_scan":
              callbacksRef.current.onSNISpoofScan?.(msg.data as SNISpoofScanEvent);
              break;
            case "psiphon_status":
              callbacksRef.current.onPsiphonStatus?.(msg.data as PsiphonStatus);
              break;
            case "hysteria_status":
              callbacksRef.current.onHysteriaStatus?.(msg.data as HysteriaStatus);
              break;
            case "dnstunnel_status":
              callbacksRef.current.onDNSTunnelStatus?.(msg.data as DNSTunnelStatus);
              break;
            case "dnstunnel_scan":
              callbacksRef.current.onDNSTunnelScan?.(msg.data as DNSTunnelScanEvent);
              break;
            case "firefoxvpn_status":
              callbacksRef.current.onFirefoxVPNStatus?.(msg.data as FirefoxVPNStatus);
              break;
            case "firefoxvpn_ping":
              callbacksRef.current.onFirefoxVPNPing?.(msg.data as FirefoxVPNPingStreamEvent);
              break;
            case "firefoxvpn_relay_test":
              callbacksRef.current.onFirefoxVPNRelayTest?.(msg.data as FirefoxVPNRelayStreamEvent);
              break;
            case "test_progress":
              callbacksRef.current.onTestProgress?.(
                msg.data as TestProgressEvent,
              );
              break;
            case "download_progress":
              callbacksRef.current.onDownloadProgress?.(
                msg.data as DownloadProgress,
              );
              break;
            case "failover":
              callbacksRef.current.onFailover?.(msg.data as FailoverEvent);
              break;
            case "connection":
              callbacksRef.current.onConnection?.(msg.data as ConnectionEntry);
              break;
          }
        } catch {
          // Ignore malformed frames
        }
      };

      ws.onclose = () => {
        if (!closedByEffect) {
          retryTimer = window.setTimeout(connect, 2500);
        }
      };
    }

    connect();

    return () => {
      closedByEffect = true;
      if (retryTimer) window.clearTimeout(retryTimer);
      ws?.close();
    };
  }, [enabled]);
}
