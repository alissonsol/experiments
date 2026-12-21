// Requirements: PRX-003, PRX-006, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427e30fa-01b5-48ac-87b3-141cdfcf470e
function FindProxyForURL(url, host) {
    var name = host.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
    if (!/^https?:/i.test(url) || name === "@GATEWAY@" || name === "@PROBE@" ||
        name === "enroll.vopnsense.internal" || !/[.:]/.test(name) ||
        /\.(local|localhost|lan|internal|home\.arpa)$/.test(name)) {
        return "DIRECT";
    }
    if (/^\d+\.\d+\.\d+\.\d+$/.test(name) &&
        /^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(name)) {
        return "DIRECT";
    }
    if (/^(::1$|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:)/.test(name)) {
        return "DIRECT";
    }
    return "PROXY @PROXY@";
}
