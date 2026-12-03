import http from "k6/http";
import { check, sleep } from "k6";
import { Counter } from "k6/metrics";

// Load testing script for RedirectAnalyzer (Lab 10: NFR-01, NFR-06, Acceptance Criterion 5-hop < 3s).
// Modes:
//   MODE=smoke -> 5 VUs for 5s (sanity check before measurements)
//   MODE=load  -> 5s warm-up (excluded via scenario tagging / stages) + 20s sustained 50 VUs (NFR-06)

const APP_URL = __ENV.APP_URL || "http://127.0.0.1:18080";
const MOCK_URL = __ENV.MOCK_URL || "http://127.0.0.1:18081";
const MODE = __ENV.MODE || "smoke";

const correctnessFailures = new Counter("correctness_failures");

export const options =
  MODE === "load"
    ? {
        scenarios: {
          warmup: {
            executor: "constant-vus",
            vus: 15,
            duration: "5s",
            exec: "runAnalyze",
            tags: { phase: "warmup" },
          },
          measured: {
            executor: "constant-vus",
            vus: 50,
            duration: "20s",
            startTime: "5s",
            exec: "runAnalyze",
            tags: { phase: "measured" },
          },
        },
        thresholds: {
          "http_req_failed{phase:measured}": ["rate<0.01"],
          "http_req_duration{phase:measured}": ["p(95)<500"],
          "checks{phase:measured}": ["rate>0.99"],
          correctness_failures: ["count==0"],
        },
      }
    : {
        scenarios: {
          smoke: {
            executor: "constant-vus",
            vus: 5,
            duration: "5s",
            exec: "runAnalyze",
            tags: { phase: "smoke" },
          },
        },
        thresholds: {
          http_req_failed: ["rate==0"],
          http_req_duration: ["p(95)<500"],
          correctness_failures: ["count==0"],
        },
      };

export function setup() {
  const loginRes = http.post(
    `${APP_URL}/api/auth/login`,
    JSON.stringify({ username: "user1", password: "UserPass123!" }),
    { headers: { "Content-Type": "application/json" } }
  );
  if (loginRes.status !== 200) {
    throw new Error(`Login failed in k6 setup: status=${loginRes.status} body=${loginRes.body}`);
  }
  const body = loginRes.json();
  return { token: body.token };
}

export function runAnalyze(data) {
  const payload = JSON.stringify({
    url: `${MOCK_URL}/chain/5`,
    max_hops: 15,
    timeout_sec: 3,
  });

  const res = http.post(`${APP_URL}/api/analyze`, payload, {
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${data.token}`,
    },
    timeout: "10s",
  });

  let parsed = null;
  try {
    parsed = res.json();
  } catch (_) {
    parsed = null;
  }

  const ok = check(res, {
    "status is 200": (r) => r.status === 200,
    "report status is OK": () => parsed !== null && parsed.status === "OK",
    "hop_count is 6 (5 redirects + final)": () => parsed !== null && parsed.hop_count === 6,
    "final_url ends with /final": () =>
      parsed !== null && typeof parsed.final_url === "string" && parsed.final_url.endsWith("/final"),
  });

  if (!ok) {
    correctnessFailures.add(1);
  }
  sleep(0.05);
}
