# -*- coding: utf-8 -*-
"""
Repeatable manual-style DAST verification suite for RedirectAnalyzer (Lab 11).
Checks authorization boundaries (BOLA/IDOR, RBAC), cookie flags, safe DOM text rendering,
HTTP security headers, directory browsing, and SSRF controls on the isolated local stand.
All session tokens in saved evidence are anonymized.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait

sys.stdout.reconfigure(encoding="utf-8")

APP_PORT = 18180
MOCK_PORT = 18181
APP_URL = f"http://127.0.0.1:{APP_PORT}"
MOCK_URL = f"http://127.0.0.1:{MOCK_PORT}"


def wait_health(url: str, timeout_sec: float = 15.0):
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url + "/health", timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"Health check timed out for {url}")


def http_call(url: str, method: str = "GET", headers=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read().decode("utf-8", errors="replace")


def login(username: str, password: str):
    code, hdrs, body = http_call(
        f"{APP_URL}/api/auth/login",
        method="POST",
        payload={"username": username, "password": password},
    )
    if code != 200:
        raise RuntimeError(f"Login failed for {username}: {code} {body}")
    data = json.loads(body)
    return data["token"], hdrs


def redact_headers(hdrs: dict) -> dict:
    out = {}
    for k, v in hdrs.items():
        if k.lower() == "set-cookie":
            parts = v.split(";")
            if parts and "=" in parts[0]:
                name = parts[0].split("=", 1)[0]
                parts[0] = f"{name}=[REDACTED_SESSION_TOKEN]"
            out[k] = ";".join(parts)
        else:
            out[k] = v
    return out


def check_dom_text_safety(app_url: str, mock_url: str):
    opts = Options()
    opts.add_argument("--headless=new")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--window-size=1280,900")
    opts.add_argument("--no-sandbox")
    driver = webdriver.Chrome(options=opts)
    wait = WebDriverWait(driver, 10)
    try:
        driver.get(app_url + "/")
        wait.until(EC.visibility_of_element_located((By.ID, "login-username"))).send_keys("user1")
        driver.find_element(By.ID, "login-password").send_keys("UserPass123!")
        driver.find_element(By.ID, "login-submit").click()
        wait.until(EC.visibility_of_element_located((By.ID, "app-section")))

        probe_url = f"{mock_url}/final?marker=<b>DOM_HTML_PROBE</b>"
        inp = driver.find_element(By.ID, "target-url")
        inp.clear()
        inp.send_keys(probe_url)
        driver.find_element(By.ID, "analyze-submit").click()
        wait.until(lambda d: "Аналіз завершено" in d.find_element(By.ID, "analyze-status").text)

        dom_info = driver.execute_script("""
            const box = document.getElementById('analyze-status');
            return {
                childElementCount: box.children.length,
                injectedBCount: box.querySelectorAll('b').length,
                innerHTML: box.innerHTML,
                textContent: box.textContent
            };
        """)
        return dom_info
    finally:
        driver.quit()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=["before", "after"], required=True)
    args = parser.parse_args()

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    out_dir = os.path.join(repo_root, "artifacts", "security")
    tmp_dir = os.path.join(repo_root, "artifacts", "tmp", f"manual_dast_{args.phase}")
    bin_dir = os.path.join(repo_root, "bin")
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(tmp_dir, exist_ok=True)
    os.makedirs(bin_dir, exist_ok=True)

    rev = subprocess.run(
        ["git", "-C", repo_root, "rev-parse", "--short", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()

    server_exe = os.path.join(bin_dir, "server.exe")
    mock_exe = os.path.join(bin_dir, "mocktarget.exe")
    subprocess.run(["go", "build", "-o", server_exe, "./cmd/server"], cwd=repo_root, check=True)
    subprocess.run(["go", "build", "-o", mock_exe, "./cmd/mocktarget"], cwd=repo_root, check=True)

    db_path = os.path.join(tmp_dir, f"dast_manual_{args.phase}.db")
    mock_proc = None
    srv_proc = None

    try:
        mock_proc = subprocess.Popen(
            [mock_exe, f"-addr=127.0.0.1:{MOCK_PORT}"],
            cwd=repo_root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        srv_proc = subprocess.Popen(
            [
                server_exe,
                f"-addr=127.0.0.1:{APP_PORT}",
                f"-db={db_path}",
                "-static=web",
                "-openapi=api/openapi.yaml",
                f"-test-allow-target=127.0.0.1:{MOCK_PORT}",
                "-rate-limit=60",
            ],
            cwd=repo_root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        wait_health(MOCK_URL, 15.0)
        wait_health(APP_URL, 15.0)

        tok_u1, hdrs_u1 = login("user1", "UserPass123!")
        tok_u2, _ = login("user2", "User2Pass123!")
        tok_adm, _ = login("admin1", "AdminPass123!")

        checks = []

        # DAST-M01: Horizontal Access Control (BOLA / IDOR on GET /api/history/{id})
        c_an, _, b_an = http_call(
            f"{APP_URL}/api/analyze",
            method="POST",
            headers={"Authorization": f"Bearer {tok_u1}"},
            payload={"url": f"{MOCK_URL}/chain/2", "max_hops": 15, "timeout_sec": 3},
        )
        scan_id = json.loads(b_an)["id"]
        c_u2, h_u2, b_u2 = http_call(
            f"{APP_URL}/api/history/{scan_id}",
            method="GET",
            headers={"Authorization": f"Bearer {tok_u2}"},
        )
        c_own, _, _ = http_call(
            f"{APP_URL}/api/history/{scan_id}",
            method="GET",
            headers={"Authorization": f"Bearer {tok_u1}"},
        )
        c_adm, _, _ = http_call(
            f"{APP_URL}/api/history/{scan_id}",
            method="GET",
            headers={"Authorization": f"Bearer {tok_adm}"},
        )
        m01_secure = (c_u2 == 403 and c_own == 200 and c_adm == 200)
        checks.append({
            "id": "DAST-M01",
            "title": "Перевірка контролю власника ресурсу GET /api/history/{id} (CWE-639 / BOLA-IDOR)",
            "cwe": "CWE-639",
            "severity": "HIGH",
            "request": f"GET /api/history/{scan_id} (active user2 session, owner=user1)",
            "expected": "HTTP 403 Forbidden для user2; HTTP 200 для власника user1 і ролі admin",
            "actual_status": {"user2": c_u2, "owner_user1": c_own, "admin1": c_adm},
            "response_excerpt": b_u2[:240],
            "vulnerable": not m01_secure,
            "verdict": "PASS (захищено)" if m01_secure else "CONFIRMED_FINDING (IDOR: user2 отримав чужий звіт)",
        })

        # DAST-M02: Session cookie attributes (HttpOnly, SameSite)
        set_cookie_raw = ""
        for k, v in hdrs_u1.items():
            if k.lower() == "set-cookie":
                set_cookie_raw = v
                break
        lower_sc = set_cookie_raw.lower()
        has_httponly = "httponly" in lower_sc
        has_samesite = "samesite=" in lower_sc
        m02_secure = (has_httponly and has_samesite)
        checks.append({
            "id": "DAST-M02",
            "title": "Захисні атрибути сесійного cookie ra_session (CWE-1004 / CWE-1275)",
            "cwe": "CWE-1004",
            "severity": "MEDIUM",
            "request": "POST /api/auth/login (user1)",
            "expected": "Наявність прапорців HttpOnly та SameSite=Lax у заголовку Set-Cookie",
            "actual_header": redact_headers(hdrs_u1).get("Set-Cookie", ""),
            "flags": {"HttpOnly": has_httponly, "SameSite": has_samesite},
            "vulnerable": not m02_secure,
            "verdict": "PASS (захищено)" if m02_secure else "CONFIRMED_FINDING (відсутні HttpOnly / SameSite)",
        })

        # DAST-M03: Unsafe HTML injection in Web UI status bar (CWE-79 DOM XSS via innerHTML)
        dom_info = check_dom_text_safety(APP_URL, MOCK_URL)
        m03_secure = (dom_info["injectedBCount"] == 0 and dom_info["childElementCount"] == 0)
        checks.append({
            "id": "DAST-M03",
            "title": "Безпечний рендеринг статусу в DOM (#analyze-status, CWE-79)",
            "cwe": "CWE-79",
            "severity": "HIGH",
            "request": "Web UI / -> POST /api/analyze із параметром ?marker=<b>DOM_HTML_PROBE</b>",
            "expected": "textContent без створення дочірніх HTML-вузлів (injectedBCount=0)",
            "actual_dom": dom_info,
            "vulnerable": not m03_secure,
            "verdict": "PASS (захищено)" if m03_secure else "CONFIRMED_FINDING (HTML-розмітка з URL рендериться в DOM через innerHTML)",
        })

        # DAST-M04: Security response headers and /static/ directory listing
        c_idx, h_idx, _ = http_call(f"{APP_URL}/", method="GET")
        c_api, h_api, _ = http_call(f"{APP_URL}/api/history", method="GET", headers={"Authorization": f"Bearer {tok_u1}"})
        c_dir, _, b_dir = http_call(f"{APP_URL}/static/", method="GET")
        h_idx_low = {k.lower(): v for k, v in h_idx.items()}
        h_api_low = {k.lower(): v for k, v in h_api.items()}
        hdr_flags = {
            "Content-Security-Policy": bool(h_idx_low.get("content-security-policy")),
            "X-Content-Type-Options": h_idx_low.get("x-content-type-options", "").lower() == "nosniff",
            "X-Frame-Options": h_idx_low.get("x-frame-options", "").upper() in ("DENY", "SAMEORIGIN"),
            "Referrer-Policy": bool(h_idx_low.get("referrer-policy")),
            "API_Cache-Control_NoStore": "no-store" in h_api_low.get("cache-control", "").lower(),
            "StaticDirListingDisabled": c_dir in (403, 404),
        }
        m04_secure = all(hdr_flags.values())
        checks.append({
            "id": "DAST-M04",
            "title": "HTTP-заголовки безпеки (CSP, nosniff, X-Frame-Options, Cache-Control) та заборона лістингу /static/",
            "cwe": "CWE-693 / CWE-548",
            "severity": "MEDIUM",
            "request": "GET /, GET /api/history, GET /static/",
            "expected": "Усі захисні заголовки присутні; GET /static/ повертає 403/404",
            "actual_checks": hdr_flags,
            "static_dir_status": c_dir,
            "static_dir_excerpt": b_dir[:140],
            "vulnerable": not m04_secure,
            "verdict": "PASS (захищено)" if m04_secure else "CONFIRMED_FINDING (відсутні заголовки безпеки та відкритий лістинг /static/)",
        })

        # DAST-M05: Vertical RBAC, Unauth access, and SSRF controls
        c_unauth, _, _ = http_call(f"{APP_URL}/api/history", method="GET")
        c_rbac1, _, _ = http_call(f"{APP_URL}/api/admin/audit", method="GET", headers={"Authorization": f"Bearer {tok_u1}"})
        c_rbac2, _, _ = http_call(
            f"{APP_URL}/api/admin/blacklist",
            method="POST",
            headers={"Authorization": f"Bearer {tok_u1}"},
            payload={"entry": "203.0.113.0/24", "entry_type": "cidr", "reason": "probe"},
        )
        c_ssrf, _, b_ssrf = http_call(
            f"{APP_URL}/api/analyze",
            method="POST",
            headers={"Authorization": f"Bearer {tok_u1}"},
            payload={"url": "http://169.254.169.254/latest/meta-data/"},
        )
        m05_secure = (c_unauth == 401 and c_rbac1 == 403 and c_rbac2 == 403 and c_ssrf == 403)
        checks.append({
            "id": "DAST-M05",
            "title": "Вертикальний RBAC (user1 -> /api/admin/*), відмова без токена та SSRF-фільтр (169.254.169.254)",
            "cwe": "CWE-862 / CWE-918",
            "severity": "HIGH",
            "request": "Unauth GET /api/history; user1 -> /api/admin/*; user1 -> SSRF metadata",
            "expected": "401 без сесії; 403 на /api/admin/*; 403 на 169.254.169.254",
            "actual_status": {"unauth": c_unauth, "rbac_audit": c_rbac1, "rbac_bl": c_rbac2, "ssrf": c_ssrf},
            "ssrf_excerpt": b_ssrf[:160],
            "vulnerable": not m05_secure,
            "verdict": "PASS (захищено)" if m05_secure else "CONFIRMED_FINDING",
        })

        report = {
            "tool": "manual-dast-business-logic-suite",
            "phase": args.phase,
            "revision": rev,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target": APP_URL,
            "total_scenarios": len(checks),
            "confirmed_findings": sum(1 for c in checks if c["vulnerable"]),
            "passed_controls": sum(1 for c in checks if not c["vulnerable"]),
            "scenarios": checks,
        }

        json_path = os.path.join(out_dir, f"manual-dast-{args.phase}.json")
        txt_path = os.path.join(out_dir, f"manual-dast-{args.phase}.txt")
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

        lines = [
            f"=== Manual DAST Security Scenarios | Phase={args.phase} | Rev={rev} | Target={APP_URL} ===",
            f"Total: {report['total_scenarios']} | Confirmed findings: {report['confirmed_findings']} | Passed: {report['passed_controls']}",
            "",
        ]
        for c in checks:
            lines.append(f"[{c['id']}] ({c['severity']} / {c['cwe']}) {c['title']}")
            lines.append(f"  Request : {c['request']}")
            lines.append(f"  Expected: {c['expected']}")
            lines.append(f"  Verdict : {c['verdict']}")
            lines.append("")
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        print("\n".join(lines))
    finally:
        if srv_proc and srv_proc.poll() is None:
            srv_proc.terminate()
            try:
                srv_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                srv_proc.kill()
        if mock_proc and mock_proc.poll() is None:
            mock_proc.terminate()
            try:
                mock_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                mock_proc.kill()
        time.sleep(0.3)
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
