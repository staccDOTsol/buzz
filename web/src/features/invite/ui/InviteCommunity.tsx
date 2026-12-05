import * as React from "react";
import { toast } from "sonner";
import { relayHttpUrl } from "@/shared/lib/relay-url";

/** Keep custom names; shorten only known hosted community suffixes. */
export function communityName(name: unknown, host: string): string {
  if (
    typeof name === "string" &&
    name.trim() &&
    name !== "Buzz Relay" &&
    name !== host
  )
    return name;
  for (const suffix of [
    ".communities.buzz.xyz",
    ".communities.public.builderlabstaging.xyz",
  ]) {
    if (host.endsWith(suffix) && host.length > suffix.length)
      return host.slice(0, -suffix.length);
  }
  return host;
}

/** A Tor v3 onion address: 56 base32 characters, then `.onion`. */
const ONION_ADDRESS = /^[a-z2-7]{56}\.onion$/i;

/**
 * The onion address a relay published in its NIP-11 document, when the value
 * is shaped like one.
 *
 * Anything else is dropped rather than displayed: the page would otherwise
 * present an arbitrary relay string as a place to reach over Tor.
 */
export function onionAddress(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const candidate = value.trim();
  return ONION_ADDRESS.test(candidate) ? candidate.toLowerCase() : undefined;
}

/**
 * The community's onion address (NIP-EI) and a way to carry it elsewhere.
 *
 * Only a Tor client can open an onion address, so it is not a link: it is
 * text to select and copy.
 */
function InviteOnion({ address }: { address: string }) {
  const [copied, setCopied] = React.useState(false);
  React.useEffect(() => {
    if (!copied) return;
    // Long enough to read; short enough that the next copy is offered again.
    const timer = window.setTimeout(() => setCopied(false), 2000);
    return () => window.clearTimeout(timer);
  }, [copied]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(address);
      setCopied(true);
    } catch {
      toast.error(
        "Could not copy the onion address. Select it and copy it instead.",
      );
    }
  };
  return (
    <div className="invite-onion">
      <span>Also reachable over Tor</span>
      <div className="invite-onion-row">
        <code className="invite-onion-address">
          {address.slice(0, -".onion".length)}
          <span className="invite-onion-suffix">.onion</span>
        </code>
        <button
          type="button"
          className="invite-onion-copy"
          aria-label={copied ? "Onion address copied" : "Copy onion address"}
          onClick={copy}
        >
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
    </div>
  );
}

/** Public community metadata is decorative; failures never prevent joining. */
export function InviteCommunity({
  relay,
  host,
}: {
  relay: string;
  host: string;
}) {
  const [metadata, setMetadata] = React.useState<{
    name?: unknown;
    icon?: string;
    onion?: string;
  }>({});
  const [loaded, setLoaded] = React.useState(false);
  React.useEffect(() => {
    const controller = new AbortController();
    setMetadata({});
    setLoaded(false);
    fetch(relayHttpUrl(relay), {
      headers: { Accept: "application/nostr+json" },
      signal: controller.signal,
    })
      .then(async (response) => {
        if (!response.ok) return;
        const value = await response.json();
        if (!controller.signal.aborted && value && typeof value === "object") {
          setMetadata({
            name: value.name,
            icon: typeof value.icon === "string" ? value.icon : undefined,
            onion: onionAddress(value.onion),
          });
        }
      })
      .catch(() => {
        /* The hostname remains available when metadata cannot load. */
      });
    return () => controller.abort();
  }, [relay]);
  const clipId = React.useId();
  return (
    <div className="invite-community">
      <svg
        width="0"
        height="0"
        aria-hidden="true"
        style={{ position: "absolute" }}
      >
        <defs>
          <clipPath id={clipId} clipPathUnits="objectBoundingBox">
            <path d="M .5 0 C .93 0 1 .07 1 .5 C 1 .93 .93 1 .5 1 C .07 1 0 .93 0 .5 C 0 .07 .07 0 .5 0 Z" />
          </clipPath>
        </defs>
      </svg>
      <div className="invite-community-main">
        {metadata.icon ? (
          <img
            className="invite-community-icon"
            style={{
              display: loaded ? undefined : "none",
              clipPath: `url(#${clipId})`,
            }}
            src={metadata.icon}
            alt=""
            onLoad={() => setLoaded(true)}
            onError={() => setLoaded(false)}
          />
        ) : null}
        <p>{communityName(metadata.name, host)}</p>
      </div>
      {metadata.onion ? <InviteOnion address={metadata.onion} /> : null}
    </div>
  );
}
