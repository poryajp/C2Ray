import { useEffect, useRef } from "react";
import type {
  AetherScanEvent,
  AetherStatus,
  ConnectionEntry,
  CoreStatus,
  DownloadProgress,
  FailoverEvent,
  LogEntry,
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
