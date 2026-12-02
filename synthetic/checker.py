"""Synthetic monitoring of the webmail (course: Monitoring, L6).

Every INTERVAL_SECONDS a real headless browser (Playwright/Chromium) runs the
critical business journey of the webmail, like a user would:

    open login page -> sign in -> search -> send an email -> read it -> delete it -> sign out

Design choices taken from the course:
  * user-facing locators (labels, roles, visible text) + auto-waiting + explicit assertions
  * double success criterion: a step FAILS if its function breaks OR if it exceeds its time budget
  * noise reduction: one automatic retry before a run is declared failed
  * hygiene: dedicated test account, synthetic traffic tagged with a header and a User-Agent,
    test data deleted at the end of the run, credentials from environment variables
  * metrics with the exact names of the course, exposed on :9105 for Prometheus
"""
import json
import os
import sys
import time
import traceback

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import expect, sync_playwright
from prometheus_client import Counter, Gauge, start_http_server

TARGET = os.environ.get("TARGET_URL", "http://webmail-prod:8000").rstrip("/")
USER = os.environ.get("SYNTHETIC_USER", "synthetic")
PASSWORD = os.environ["SYNTHETIC_PASSWORD"]
INTERVAL = int(os.environ.get("INTERVAL_SECONDS", "60"))
JOURNEY = "webmail_core"
CHROME = os.environ.get("CHROME_PATH")  # only for running outside the container

# Time budget per step, in seconds (functional AND performance criteria).
BUDGET = {
    "open_login": 3.0,
    "sign_in": 3.0,
    "search": 3.0,
    "send_email": 4.0,
    "read_email": 3.0,
    "delete_email": 3.0,
    "sign_out": 3.0,
}

RUNS = Counter("synthetic_check_runs", "Total synthetic runs started", ["journey"])
FAILURES = Counter("synthetic_check_failures", "Total synthetic runs that failed", ["journey"])
SUCCESS = Gauge("synthetic_check_success", "Result of the last run (1 = success, 0 = failure)", ["journey"])
DURATION = Gauge("synthetic_check_duration_seconds", "Duration of the whole journey", ["journey"])
STEP_DURATION = Gauge("synthetic_step_duration_seconds", "Duration of each step", ["journey", "step"])
STEP_SUCCESS = Gauge("synthetic_step_success", "Result of each step in the last run", ["journey", "step"])
LAST_SUCCESS = Gauge("synthetic_check_last_success_timestamp_seconds",
                     "Unix time of the last successful run", ["journey"])


def log(level, msg, **fields):
    print(json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "level": level,
                      "service": "synthetic", "journey": JOURNEY, "msg": msg, **fields}), flush=True)


class StepFailed(Exception):
    pass


def run_journey(browser):
    """One full journey. Returns {step: seconds}. Raises StepFailed on the first failure."""
    timings = {}
    context = browser.new_context(
        user_agent="SyntheticMonitor/1.0 (Playwright; +webmail-devsecops)",
        extra_http_headers={"Synthetic-Monitoring": "true"},
        viewport={"width": 1280, "height": 800},
    )
    context.set_default_timeout(8000)
    page = context.new_page()
    subject = f"[synthetic] check {int(time.time())}"

    def step(name, action):
        t0 = time.perf_counter()
        try:
            action()
        except (PlaywrightError, AssertionError) as exc:
            timings[name] = time.perf_counter() - t0
            raise StepFailed(f"{name}: {type(exc).__name__}: {str(exc).splitlines()[0][:200]}") from exc
        elapsed = time.perf_counter() - t0
        timings[name] = elapsed
        if elapsed > BUDGET[name]:
            raise StepFailed(f"{name}: too slow ({elapsed:.2f}s > budget {BUDGET[name]}s)")

    try:
        def open_login():
            page.goto(f"{TARGET}/login")
            expect(page.get_by_role("heading", name="Sign in")).to_be_visible()

        def sign_in():
            page.get_by_label("Username").fill(USER)
            page.get_by_label("Password").fill(PASSWORD)
            page.get_by_role("button", name="Sign in").click()
            expect(page.get_by_role("heading", name="Inbox")).to_be_visible()

        def search():
            page.get_by_label("Search mail").fill("Welcome")
            page.get_by_label("Search mail").press("Enter")
            expect(page.get_by_role("heading", name="Search")).to_be_visible()
            expect(page.get_by_text("Welcome to SecureMail").first).to_be_visible()

        def send_email():
            page.get_by_role("link", name="New message").click()
            page.get_by_label("To").fill(USER)  # send to itself: no other mailbox is touched
            page.get_by_label("Subject").fill(subject)
            page.get_by_label("Message").fill("Automated synthetic monitoring check. Safe to ignore.")
            page.get_by_role("button", name="Send").click()
            expect(page.get_by_text("Message sent.")).to_be_visible()

        def read_email():
            page.get_by_role("link", name="Inbox").click()
            page.get_by_role("link", name=subject).first.click()
            expect(page.get_by_role("heading", name=subject)).to_be_visible()

        def delete_email():
            # Data hygiene: remove the test message from the inbox and from Sent.
            page.get_by_role("button", name="Delete").click()
            expect(page.get_by_text("Message deleted.")).to_be_visible()
            page.get_by_role("link", name="Sent").click()
            sent = page.get_by_role("link", name=subject)
            if sent.count():
                sent.first.click()
                page.get_by_role("button", name="Delete").click()
                expect(page.get_by_text("Message deleted.")).to_be_visible()

        def sign_out():
            page.get_by_role("button", name="Sign out").click()
            expect(page.get_by_role("heading", name="Sign in")).to_be_visible()

        for name, fn in (("open_login", open_login), ("sign_in", sign_in), ("search", search),
                         ("send_email", send_email), ("read_email", read_email),
                         ("delete_email", delete_email), ("sign_out", sign_out)):
            step(name, fn)
        return timings
    finally:
        context.close()


def record(timings, ok):
    """Every step that ran succeeded, except the last one when the run failed."""
    names = list(timings)
    failed_step = None if ok or not names else names[-1]
    for name in BUDGET:
        if name in timings:
            STEP_DURATION.labels(JOURNEY, name).set(round(timings[name], 4))
        STEP_SUCCESS.labels(JOURNEY, name).set(0 if name == failed_step or name not in timings else 1)
    DURATION.labels(JOURNEY).set(round(sum(timings.values()), 4))
    SUCCESS.labels(JOURNEY).set(1 if ok else 0)
    if ok:
        LAST_SUCCESS.labels(JOURNEY).set(time.time())


def main():
    start_http_server(9105)
    log("INFO", "synthetic checker started", target=TARGET, interval=INTERVAL)
    with sync_playwright() as pw:
        launch = {"headless": True}
        if CHROME:
            launch["executable_path"] = CHROME
        browser = pw.chromium.launch(**launch)
        while True:
            started = time.time()
            RUNS.labels(JOURNEY).inc()
            ok, timings, error = False, {}, None
            for attempt in (1, 2):  # retry once before declaring a failure
                try:
                    timings = run_journey(browser)
                    ok = True
                    break
                except StepFailed as exc:
                    error = str(exc)
                    log("WARN", "journey attempt failed", attempt=attempt, error=error)
                except Exception as exc:  # browser crash etc.
                    error = f"checker error: {exc}"
                    log("ERROR", "checker error", attempt=attempt, error=traceback.format_exc()[-500:])
                    try:
                        browser.close()
                    except Exception:
                        pass
                    browser = pw.chromium.launch(**launch)
                time.sleep(3)
            record(timings, ok)
            if ok:
                log("INFO", "journey ok", duration_s=round(sum(timings.values()), 3),
                    steps={k: round(v, 3) for k, v in timings.items()})
            else:
                FAILURES.labels(JOURNEY).inc()
                log("ERROR", "journey failed after retry", error=error)
            if os.environ.get("RUN_ONCE"):
                sys.exit(0 if ok else 1)
            time.sleep(max(5, INTERVAL - (time.time() - started)))


if __name__ == "__main__":
    main()
