// Pure ES module for redirect chain layout & security classification.
// Tested directly in Node.js via `node --test` and imported by browser UI (app.js).

export const NODE_WIDTH = 178;
export const NODE_HEIGHT = 96;
export const NODE_GAP = 42;
export const CANVAS_PADDING = 24;

/**
 * Classifies a hop status for accessible visual rendering (color + label + border style).
 * @param {object} hop
 * @returns {{ kind: string, label: string, stroke: string, fill: string, dashed: boolean }}
 */
export function classifyHop(hop) {
  const code = Number(hop?.status_code || 0);
  const warnings = Array.isArray(hop?.warnings) ? hop.warnings : [];
  const hasDowngrade = warnings.some((w) => String(w).includes("HTTP Downgrade"));

  if (hasDowngrade) {
    return { kind: "downgrade", label: `${code} [DOWNGRADE]`, stroke: "#b45309", fill: "#fffbeb", dashed: true };
  }
  if (code >= 300 && code <= 399) {
    return { kind: "redirect", label: `${code} [3XX]`, stroke: "#1e4b7a", fill: "#eff6ff", dashed: false };
  }
  if (hop?.redirect_type === "meta_refresh") {
    return { kind: "meta", label: `${code} [META]`, stroke: "#4338ca", fill: "#eef2ff", dashed: true };
  }
  if (code >= 200 && code <= 299) {
    return { kind: "ok", label: `${code} [OK]`, stroke: "#15803d", fill: "#f0fdf4", dashed: false };
  }
  return { kind: "error", label: `${code || "ERR"} [ERR]`, stroke: "#b91c1c", fill: "#fef2f2", dashed: true };
}

/**
 * Truncates long URLs safely for Canvas node labels.
 * @param {string} rawUrl
 * @param {number} maxLen
 * @returns {string}
 */
export function truncateLabel(rawUrl, maxLen = 24) {
  const s = String(rawUrl || "");
  if (s.length <= maxLen) return s;
  return s.slice(0, Math.max(4, maxLen - 1)) + "…";
}

/**
 * Extracts host + path summary from a URL string.
 * @param {string} rawUrl
 * @returns {{ scheme: string, host: string, path: string }}
 */
export function parseDisplayUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return {
      scheme: u.protocol.replace(":", "").toUpperCase(),
      host: u.host,
      path: u.pathname + u.search,
    };
  } catch {
    return { scheme: "URL", host: String(rawUrl || ""), path: "" };
  }
}

/**
 * Computes orthogonal node coordinates and canvas dimensions for a ScanReport.
 * @param {object} report
 * @returns {{ width: number, height: number, nodes: Array<object>, edges: Array<object> }}
 */
export function buildGraphLayout(report) {
  const hops = Array.isArray(report?.hops) ? report.hops : [];
  const nodes = [];
  const edges = [];

  for (let i = 0; i < hops.length; i++) {
    // eslint-disable-next-line security/detect-object-injection -- FP-01 (Lab 11 Registry): bounded numeric loop index on verified Array
    const hop = hops[i];
    const x = CANVAS_PADDING + i * (NODE_WIDTH + NODE_GAP);
    const y = 62;
    const style = classifyHop(hop);
    const parsed = parseDisplayUrl(hop.url);
    const prevHost = i > 0 ? parseDisplayUrl(hops[i - 1].url).host : parsed.host;
    nodes.push({
      index: hop.hop_index ?? i + 1,
      x,
      y,
      w: NODE_WIDTH,
      h: NODE_HEIGHT,
      scheme: parsed.scheme,
      host: truncateLabel(parsed.host, 22),
      path: truncateLabel(parsed.path || "/", 22),
      durationMs: Number(hop.response_time_ms || 0),
      crossDomain: i > 0 && parsed.host !== prevHost,
      style,
    });

    if (i > 0) {
      edges.push({
        fromX: nodes[i - 1].x + NODE_WIDTH,
        fromY: y + NODE_HEIGHT / 2,
        toX: x,
        toY: y + NODE_HEIGHT / 2,
        label: hops[i - 1].redirect_type === "meta_refresh" ? "META" : String(hops[i - 1].status_code),
      });
    }
  }

  const totalNodes = Math.max(nodes.length, 1);
  const width = Math.max(920, CANVAS_PADDING * 2 + totalNodes * NODE_WIDTH + (totalNodes - 1) * NODE_GAP);
  const height = 225;
  return { width, height, nodes, edges };
}

/**
 * Validates client-side URL input before submission.
 * @param {string} raw
 * @returns {{ valid: boolean, error: string }}
 */
export function validateClientUrl(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return { valid: false, error: "URL не може бути порожнім" };
  if (trimmed.length > 2048) return { valid: false, error: "URL перевищує 2048 символів" };
  try {
    const u = new URL(trimmed);
    if (u.protocol !== "http:" && u.protocol !== "https:") {
      return { valid: false, error: "Дозволені лише схеми http:// та https://" };
    }
    return { valid: true, error: "" };
  } catch {
    return { valid: false, error: "Некоректний формат URL" };
  }
}
