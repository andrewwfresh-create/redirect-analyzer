# -*- coding: utf-8 -*-
"""
Automated Browser End-to-End (E2E) test suite for RedirectAnalyzer (Lab 10).
Runs against live compiled server.exe and mocktarget.exe processes via Chrome/Selenium.
Captures real Canvas graph screenshot (FR-07) and verifies direct RBAC & SSRF refusal.
"""
import json
import os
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

APP_URL = os.environ.get("RA_E2E_APP_URL", "http://127.0.0.1:18080")
MOCK_URL = os.environ.get("RA_E2E_MOCK_URL", "http://127.0.0.1:18081")
OUT_JSON = os.environ.get("RA_E2E_OUT_JSON", "artifacts/e2e-results.json")
OUT_SCREENSHOT = os.environ.get("RA_E2E_SCREENSHOT", "artifacts/e2e_canvas_graph.png")


def wait_health(url: str, timeout_sec: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_sec
    last_err = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url + "/health", timeout=2) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:
            last_err = exc
        time.sleep(0.2)
    raise RuntimeError(f"Service {url} failed health check within {timeout_sec}s: {last_err}")


def http_request_with_cookie(url: str, method: str, cookie_val: str, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Cookie", f"ra_session={cookie_val}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def run_suite():
    wait_health(MOCK_URL, 15.0)
    wait_health(APP_URL, 15.0)

    opts = Options()
    opts.add_argument("--headless=new")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--window-size=1280,1050")
    opts.add_argument("--no-sandbox")

    results = []
    driver = webdriver.Chrome(options=opts)
    wait = WebDriverWait(driver, 10)

    def record(case_id: str, title: str, passed: bool, detail: str):
        results.append({
            "id": case_id,
            "title": title,
            "passed": passed,
            "detail": detail,
        })
        mark = "PASS" if passed else "FAIL"
        print(f"[{mark}] {case_id}: {title} -> {detail}")

    try:
        # E2E-01: Main user path (Login -> 4-redirect chain -> Canvas render -> History)
        driver.get(APP_URL + "/")
        wait.until(EC.visibility_of_element_located((By.ID, "login-username"))).send_keys("user1")
        driver.find_element(By.ID, "login-password").send_keys("UserPass123!")
        driver.find_element(By.ID, "login-submit").click()
        wait.until(EC.visibility_of_element_located((By.ID, "app-section")))

        url_input = driver.find_element(By.ID, "target-url")
        url_input.clear()
        url_input.send_keys(f"{MOCK_URL}/chain/4")
        driver.find_element(By.ID, "analyze-submit").click()

        wait.until(EC.visibility_of_element_located((By.ID, "result-card")))
        wait.until(lambda d: len(d.find_elements(By.CSS_SELECTOR, "#hops-tbody tr")) == 5)
        status_text = driver.find_element(By.ID, "analyze-status").text

        # Verify Canvas actually drew non-blank graph pixels (FR-07)
        canvas_stats = driver.execute_script("""
            const c = document.getElementById('redirect-canvas');
            const ctx = c.getContext('2d');
            const img = ctx.getImageData(0, 0, c.width, c.height).data;
            let nonWhite = 0;
            for (let i = 0; i < img.length; i += 4) {
                if (img[i] < 250 || img[i+1] < 250 || img[i+2] < 250) nonWhite++;
            }
            return {width: c.width, height: c.height, nonWhitePixels: nonWhite};
        """)
        hist_rows = len(driver.find_elements(By.CSS_SELECTOR, "#history-tbody tr"))

        os.makedirs(os.path.dirname(OUT_SCREENSHOT), exist_ok=True)
        driver.save_screenshot(OUT_SCREENSHOT)

        ok1 = ("OK" in status_text and canvas_stats["nonWhitePixels"] > 5000 and hist_rows == 1)
        record(
            "TC-E01",
            "Головний користувацький шлях: вхід -> трасування 5 хопів -> Canvas -> історія",
            ok1,
            f"status='{status_text}', canvas={canvas_stats}, history_rows={hist_rows}, screenshot={OUT_SCREENSHOT}",
        )

        # E2E-02: Loop detection through browser form
        url_input = driver.find_element(By.ID, "target-url")
        url_input.clear()
        url_input.send_keys(f"{MOCK_URL}/loop/a")
        driver.find_element(By.ID, "analyze-submit").click()
        wait.until(lambda d: "LOOP_DETECTED" in d.find_element(By.ID, "analyze-status").text)
        loop_text = driver.find_element(By.ID, "analyze-status").text
        hist_rows_after_loop = len(driver.find_elements(By.CSS_SELECTOR, "#history-tbody tr"))
        record(
            "TC-E02",
            "Виявлення циклічного перенаправлення через вебінтерфейс (UC-02 / FR-05)",
            ("LOOP_DETECTED" in loop_text and hist_rows_after_loop == 2),
            f"status='{loop_text}', history_rows={hist_rows_after_loop}",
        )

        # E2E-03: SSRF attempt rejected through browser UI without adding scan to history
        url_input = driver.find_element(By.ID, "target-url")
        url_input.clear()
        url_input.send_keys("http://169.254.169.254/latest/meta-data/")
        driver.find_element(By.ID, "analyze-submit").click()
        wait.until(lambda d: "403" in d.find_element(By.ID, "analyze-status").text)
        ssrf_text = driver.find_element(By.ID, "analyze-status").text
        hist_rows_after_ssrf = len(driver.find_elements(By.CSS_SELECTOR, "#history-tbody tr"))
        record(
            "TC-E03",
            "Блокування SSRF (169.254.169.254) у вебінтерфейсі без зміни історії (UC-03 / FR-04)",
            ("403" in ssrf_text and "SSRF Blocked" in ssrf_text and hist_rows_after_ssrf == 2),
            f"status='{ssrf_text}', history_rows_unchanged={hist_rows_after_ssrf}",
        )

        # E2E-04: Direct server-side RBAC check using user1's live session cookie (admin panel hidden is not proof!)
        sess_cookie = driver.get_cookie("ra_session")
        admin_hidden = "hidden" in driver.find_element(By.ID, "admin-section").get_attribute("class")
        st_audit, _ = http_request_with_cookie(f"{APP_URL}/api/admin/audit", "GET", sess_cookie["value"])
        st_bl, _ = http_request_with_cookie(
            f"{APP_URL}/api/admin/blacklist",
            "POST",
            sess_cookie["value"],
            {"entry": "203.0.113.0/24", "entry_type": "cidr", "reason": "unauthorized"},
        )
        record(
            "TC-E04",
            "Серверна заборона адмін-API для ролі user (прямий HTTP-запит, не лише відсутність UI)",
            (admin_hidden and st_audit == 403 and st_bl == 403),
            f"admin_ui_hidden={admin_hidden}, GET /api/admin/audit={st_audit}, POST /api/admin/blacklist={st_bl}",
        )

        # E2E-05: Admin login -> blacklist CRUD + audit verification
        driver.find_element(By.ID, "logout-btn").click()
        wait.until(EC.visibility_of_element_located((By.ID, "login-section")))
        driver.find_element(By.ID, "login-username").clear()
        driver.find_element(By.ID, "login-username").send_keys("admin1")
        driver.find_element(By.ID, "login-password").clear()
        driver.find_element(By.ID, "login-password").send_keys("AdminPass123!")
        driver.find_element(By.ID, "login-submit").click()
        wait.until(EC.visibility_of_element_located((By.ID, "admin-section")))

        driver.find_element(By.ID, "bl-entry").send_keys("203.0.113.0/24")
        driver.find_element(By.ID, "bl-reason").send_keys("E2E test block")
        driver.find_element(By.ID, "bl-add-btn").click()
        wait.until(lambda d: len(d.find_elements(By.CSS_SELECTOR, "#blacklist-tbody tr")) == 1)

        audit_text = driver.find_element(By.ID, "audit-tbody").text
        has_ssrf_audit = "SSRF_ATTEMPT_BLOCKED" in audit_text
        has_rbac_audit = "ADMIN_ACCESS_DENIED" in audit_text

        # Delete the test blacklist rule via UI button
        driver.find_element(By.CSS_SELECTOR, "#blacklist-tbody button").click()
        wait.until(lambda d: len(d.find_elements(By.CSS_SELECTOR, "#blacklist-tbody tr")) == 0)

        record(
            "TC-E05",
            "Адміністративний шлях: керування чорним списком IP/CIDR та перегляд аудиту (FR-11, FR-12)",
            (has_ssrf_audit and has_rbac_audit),
            f"ssrf_audit_visible={has_ssrf_audit}, rbac_audit_visible={has_rbac_audit}, rule_added_and_deleted=True",
        )
    except Exception as exc:
        try:
            st_txt = driver.find_element(By.ID, "analyze-status").text
            lg_txt = driver.find_element(By.ID, "login-error").text
            print(f"DIAGNOSTIC on error: url={driver.current_url} analyze-status={st_txt!r} login-error={lg_txt!r}")
            for entry in driver.get_log("browser"):
                print("BROWSER LOG:", entry)
        except Exception:
            pass
        raise
    finally:
        driver.quit()

    summary = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "app_url": APP_URL,
        "mock_url": MOCK_URL,
        "total": len(results),
        "passed": sum(1 for r in results if r["passed"]),
        "failed": sum(1 for r in results if not r["passed"]),
        "cases": results,
    }
    os.makedirs(os.path.dirname(OUT_JSON), exist_ok=True)
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    print(f"E2E Summary: {summary['passed']}/{summary['total']} passed -> {OUT_JSON}")
    if summary["failed"] > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_suite()
