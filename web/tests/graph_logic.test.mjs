import test from "node:test";
import assert from "node:assert/strict";
import {
  classifyHop,
  truncateLabel,
  parseDisplayUrl,
  buildGraphLayout,
  validateClientUrl,
  NODE_WIDTH,
} from "../static/graph_logic.js";

test("classifyHop handles 3xx, 200 OK, meta-refresh, downgrade, and errors", () => {
  assert.equal(classifyHop({ status_code: 301 }).kind, "redirect");
  assert.equal(classifyHop({ status_code: 200 }).kind, "ok");
  assert.equal(classifyHop({ status_code: 200, redirect_type: "meta_refresh" }).kind, "meta");
  assert.equal(
    classifyHop({ status_code: 200, warnings: ["HTTP Downgrade Detected: HTTPS -> HTTP"] }).kind,
    "downgrade"
  );
  assert.equal(classifyHop({ status_code: 502 }).kind, "error");
});

test("truncateLabel handles boundary lengths", () => {
  assert.equal(truncateLabel("short.test", 24), "short.test");
  assert.equal(truncateLabel("a".repeat(24), 24), "a".repeat(24));
  const cut = truncateLabel("a".repeat(25), 24);
  assert.equal(cut.length, 24);
  assert.ok(cut.endsWith("…"));
});

test("parseDisplayUrl parses valid URL and degrades gracefully on malformed input", () => {
  const ok = parseDisplayUrl("https://target.example:8443/landing?ref=1");
  assert.equal(ok.scheme, "HTTPS");
  assert.equal(ok.host, "target.example:8443");
  assert.equal(ok.path, "/landing?ref=1");

  const bad = parseDisplayUrl("not a url");
  assert.equal(bad.scheme, "URL");
  assert.equal(bad.host, "not a url");
});

test("buildGraphLayout computes orthogonal coordinates and cross-domain flag", () => {
  const layout = buildGraphLayout({
    status: "OK",
    hops: [
      { hop_index: 1, url: "https://short.test/a", status_code: 301, response_time_ms: 4 },
      { hop_index: 2, url: "https://landing.test/b", status_code: 200, response_time_ms: 6 },
    ],
  });
  assert.equal(layout.nodes.length, 2);
  assert.equal(layout.edges.length, 1);
  assert.equal(layout.nodes[0].crossDomain, false);
  assert.equal(layout.nodes[1].crossDomain, true);
  assert.equal(layout.edges[0].fromX, layout.nodes[0].x + NODE_WIDTH);
  assert.equal(layout.edges[0].toX, layout.nodes[1].x);
  assert.equal(layout.edges[0].fromY, layout.edges[0].toY);
});

test("validateClientUrl enforces schemes and 2048-char boundary", () => {
  assert.equal(validateClientUrl("https://example.org/x").valid, true);
  assert.equal(validateClientUrl("http://example.org/x").valid, true);
  assert.equal(validateClientUrl("").valid, false);
  assert.equal(validateClientUrl("ftp://example.org/x").valid, false);
  assert.equal(validateClientUrl("javascript:alert(1)").valid, false);
  assert.equal(validateClientUrl("https://example.org/" + "a".repeat(2028)).valid, true);
  assert.equal(validateClientUrl("https://example.org/" + "a".repeat(2029)).valid, false);
});
