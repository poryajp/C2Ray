import type { SVGProps } from "react";

export type CoreIconName =
  | "xray"
  | "aether"
  | "psiphon"
  | "hysteria"
  | "dnstunnel"
  | "firefoxvpn"
  | "geo";

export type CoreIconProps = SVGProps<SVGSVGElement>;

/** Xray-core: faceted prism / crossing X-ray beams meeting at a diamond core. */
export function XrayIcon({ className = "h-5 w-5", ...props }: CoreIconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.85}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...props}
    >
      <path d="M4.5 4.5 10 10" />
      <path d="m14 14 5.5 5.5" />
      <path d="M19.5 4.5 14 10" />
      <path d="m10 14-5.5 5.5" />
      <path d="M12 7.5 16.5 12 12 16.5 7.5 12Z" />
      <path d="M12 3v2" />
      <path d="M12 19v2" />
      <path d="M3 12h2" />
      <path d="M19 12h2" />
    </svg>
  );
}

/** Aether (WARP / MASQUE): protective shield enclosing an orbital warp ring and chevron. */
export function AetherIcon({ className = "h-5 w-5", ...props }: CoreIconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.85}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...props}
    >
      <path d="M12 2.75 19.25 5.75v5.6c0 4.65-3.05 8.55-7.25 9.9-4.2-1.35-7.25-5.25-7.25-9.9v-5.6L12 2.75Z" />
      <ellipse cx="12" cy="11.5" rx="4.25" ry="2.2" transform="rotate(-18 12 11.5)" />
      <path d="m9.75 13 2.25-2.5 2.25 2.5" />
    </svg>
  );
}

/** Psiphon: vertical censorship wall bypassed by a sweeping siphon conduit arrow. */
export function PsiphonIcon({ className = "h-5 w-5", ...props }: CoreIconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.85}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...props}
    >
      <path d="M11.5 3.5v4.2" />
      <path d="M11.5 16.3v4.2" />
      <path d="M3.5 15.5c2.2 0 3.3-7 8-7s5.6 5.5 8.7 5.5" />
      <path d="m17.5 11.2 3 2.8-3 2.8" />
      <circle cx="4.5" cy="15.5" r="1.25" fill="currentColor" stroke="none" />
    </svg>
  );
}

/** Hysteria 2: high-speed QUIC lightning bolt paired with twin UDP velocity waves. */
export function HysteriaIcon({ className = "h-5 w-5", ...props }: CoreIconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.85}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...props}
    >
      <path d="M13.5 2.75 6.5 13h5.25L10.5 21.25 18 10.75h-5.25L13.5 2.75Z" />
      <path d="M3.5 7.5h3" />
      <path d="M17.5 16.5h3" />
    </svg>
  );
}

/** DNS Tunnel: universal DNS hierarchy icon (root node branching to 3 resolver nodes under a packet arc). */
export function DNSTunnelIcon({ className = "h-5 w-5", ...props }: CoreIconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.85}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...props}
    >
      <path d="M4.75 7.5a9.2 9.2 0 0 1 14.5 0" />
      <circle cx="12" cy="7.5" r="2.1" />
      <path d="M12 9.6v3.4" />
      <path d="M5.5 16.2V13h13v3.2" />
      <circle cx="5.5" cy="18.2" r="1.8" />
      <circle cx="12" cy="18.2" r="1.8" />
      <circle cx="18.5" cy="18.2" r="1.8" />
    </svg>
  );
}

/** Firefox VPN (arman-vpn-core): orbital fox-tail flame sweep enclosing a protected inner node. */
export function FirefoxVPNIcon({ className = "h-5 w-5", ...props }: CoreIconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.85}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...props}
    >
      <path d="M19.8 11.4c.55 4.45-2.8 8.85-7.45 9.25-4.85.42-9-3.4-9-8.25 0-3.35 1.95-6.25 4.8-7.6-.85 2.05-.35 4.25 1.15 5.4.15-2.55 1.85-4.7 4.45-5.7-.3 1.75.4 3.35 1.8 4.25 1.8-1 3.15-.15 4.25 2.65Z" />
      <circle cx="12.1" cy="14.1" r="2.35" />
    </svg>
  );
}

/** GeoIP / GeoSite Assets: globe with meridian arcs and routing pin. */
export function GeoAssetsIcon({ className = "h-5 w-5", ...props }: CoreIconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.85}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...props}
    >
      <circle cx="12" cy="12" r="8.75" />
      <path d="M3.5 12h17" />
      <path d="M12 3.25c2.65 2.45 4 5.5 4 8.75s-1.35 6.3-4 8.75c-2.65-2.45-4-5.5-4-8.75s1.35-6.3 4-8.75Z" />
    </svg>
  );
}

export function CoreIcon({
  name,
  className = "h-5 w-5",
  ...props
}: CoreIconProps & { name: CoreIconName }) {
  switch (name) {
    case "xray":
      return <XrayIcon className={className} {...props} />;
    case "aether":
      return <AetherIcon className={className} {...props} />;
    case "psiphon":
      return <PsiphonIcon className={className} {...props} />;
    case "hysteria":
      return <HysteriaIcon className={className} {...props} />;
    case "dnstunnel":
      return <DNSTunnelIcon className={className} {...props} />;
    case "firefoxvpn":
      return <FirefoxVPNIcon className={className} {...props} />;
    case "geo":
      return <GeoAssetsIcon className={className} {...props} />;
  }
}
