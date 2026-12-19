// Runs the rendered Page Protect beacon under Node with stubbed browser
// globals. argv: <beacon.js> <scenario.json>. Prints {calls, store}.
"use strict";
const fs = require("fs");
const { webcrypto } = require("crypto");

const src = fs.readFileSync(process.argv[2], "utf8");
const sc = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const calls = [];
const store = sc.store || {};
const realTimeout = setTimeout;

function define(name, value) {
  Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
}

define("window", globalThis);
define("isSecureContext", sc.secure !== false);
define("crypto", webcrypto);
define("localStorage", {
  getItem: (k) => (k in store ? store[k] : null),
  setItem: (k, v) => {
    store[k] = String(v);
  },
});
define("location", { href: "https://site.example/page", origin: "https://site.example" });
define("document", {
  readyState: "complete",
  visibilityState: "visible",
  currentScript: { src: "https://site.example/_cx-assets.js?v=1" },
  getElementsByTagName: () => [],
  addEventListener() {},
});
define("performance", {
  getEntriesByType: (t) => (t === "resource" ? sc.resources : []),
  getEntries: () => [{ serverTiming: [{ name: "cxid", description: "v1.testcxid" }] }],
});
define("navigator", {
  sendBeacon: (url, body) => {
    calls.push({ kind: "beacon", url, body: JSON.parse(body) });
    return true;
  },
});
define("addEventListener", () => {});
define("setTimeout", (fn) => realTimeout(fn, 0));
Math.random = () => 0;

function headers(map) {
  return { get: (k) => map[k.toLowerCase()] ?? null };
}

define("fetch", async (url, opts = {}) => {
  const hdrs = opts.headers || {};
  if (url === sc.cfg.q) {
    const body = JSON.parse(opts.body);
    calls.push({ kind: "query", url, body });
    const want = sc.want
      ? body.items.map((i) => `${i.h}.0123456789abcdef.${i.n}.9999999999.mac`).join(",")
      : null;
    const ack = "ack" in sc ? sc.ack : "1".repeat(body.items.length);
    return { ok: true, headers: headers({ "x-cx-want": want, "x-cx-ack": ack }) };
  }
  if (url === sc.cfg.u) {
    calls.push({
      kind: "upload",
      url,
      ticket: hdrs["X-Cx-Ticket"],
      ct: hdrs["X-Cx-Ct"],
      size: opts.body.byteLength,
    });
    return { ok: true, headers: headers({}) };
  }
  calls.push({ kind: "fetch", url, credentials: opts.credentials });
  if (!(url in sc.bodies)) {
    throw new TypeError("Failed to fetch (CORS)");
  }
  const bytes = new TextEncoder().encode(sc.bodies[url]);
  return {
    ok: true,
    type: "cors",
    headers: headers({ "content-type": "text/javascript" }),
    arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
  };
});

new Function(src)();
realTimeout(() => process.stdout.write(JSON.stringify({ calls, store })), 300);
