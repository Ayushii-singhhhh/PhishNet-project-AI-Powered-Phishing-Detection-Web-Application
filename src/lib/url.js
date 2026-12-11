const SECOND_LEVEL_PUBLIC = new Set([
  "co",
  "com",
  "org",
  "net",
  "gov",
  "ac",
  "edu",
  "nic",
  "res",
  "sbi",
]);

function looksLikeIp(host) {
  if (!host) return false;
  if (/^\[.*:.*\]$/.test(host) || host.includes(":")) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (/^(0x[0-9a-f]+)(\.0x[0-9a-f]+)*$/i.test(host)) return true;
  if (/^\d{8,10}$/.test(host)) return true;
  return false;
}

export function parseAddress(input, knownDomain) {
  const raw = (input || "").trim();
  if (!raw) return null;

  const schemeMatch = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)/);
  const scheme = schemeMatch ? schemeMatch[1] : "";
  const rest = schemeMatch ? raw.slice(scheme.length) : raw;

  const delimMatch = rest.match(/[/?#]/);
  const splitIdx = delimMatch ? delimMatch.index : rest.length;
  const authority = rest.slice(0, splitIdx);
  const tail = rest.slice(splitIdx);

  let userinfo = "";
  let hostPort = authority;
  const atIdx = authority.lastIndexOf("@");
  if (atIdx !== -1) {
    userinfo = authority.slice(0, atIdx);
    hostPort = authority.slice(atIdx + 1);
  }

  let host = hostPort;
  let port = "";
  const v6Match = hostPort.match(/^(\[[^\]]+\])(?::(\d+))?$/);
  if (v6Match) {
    host = v6Match[1];
    port = v6Match[2] || "";
  } else {
    const portMatch = hostPort.match(/^([^:]+):(\d+)$/);
    if (portMatch) {
      host = portMatch[1];
      port = portMatch[2];
    }
  }

  const hostLower = host.toLowerCase();
  const isIp = looksLikeIp(hostLower);

  let domain = hostLower;
  let sub = "";

  if (!isIp && hostLower) {
    const known = (knownDomain || "").trim().toLowerCase();
    if (
      known &&
      (hostLower === known || hostLower.endsWith(`.${known}`))
    ) {
      domain = known;
    } else {
      const parts = hostLower.split(".").filter(Boolean);
      if (
        parts.length >= 3 &&
        parts[parts.length - 1].length === 2 &&
        SECOND_LEVEL_PUBLIC.has(parts[parts.length - 2])
      ) {
        domain = parts.slice(-3).join(".");
      } else if (parts.length >= 2) {
        domain = parts.slice(-2).join(".");
      } else {
        domain = hostLower;
      }
    }

    if (hostLower.length > domain.length && hostLower.endsWith(`.${domain}`)) {
      sub = hostLower.slice(0, hostLower.length - domain.length);
    }
  }

  return {
    scheme,
    userinfo,
    sub,
    domain,
    port,
    tail,
    isIp,
    host: hostLower,
  };
}
