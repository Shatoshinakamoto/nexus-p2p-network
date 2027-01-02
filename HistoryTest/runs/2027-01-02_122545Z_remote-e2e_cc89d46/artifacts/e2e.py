# Drives the /remote page in headless Chrome while the real p2pai CLI acts as the host.
import os, re, subprocess, sys, time
from playwright.sync_api import sync_playwright, expect
d = "/tmp/n9e2e"
url, key = open(d + "/env").read().split()
url = url.replace("127.0.0.1", "localhost")  # Chrome keeps Secure cookies on http://localhost
env = dict(os.environ, P2P_AI_URL=url, P2P_AI_KEY=key, NO_PROXY="localhost", no_proxy="localhost")
def cli(*a):
    out = subprocess.run([d + "/p2pai", "remote", *a], env=env, capture_output=True, text=True, check=True).stdout
    return out
def ok(s): print("PASS", s)
with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-proxy-server"])
    page = b.new_page(viewport={"width": 390, "height": 800})
    errors, dialogs = [], []
    page.on("console", lambda m: m.type == "error" and errors.append(m.text))
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("dialog", lambda x: (dialogs.append(x.message), x.dismiss()))
    page.goto(url + "/remote")
    expect(page.locator("#claim")).to_be_visible(); ok("page loads under the CSP and asks for a code")
    out = cli("pair")
    code = re.search(r"Code: (\S+)", out).group(1); pid = re.search(r"confirm (rdv_\w+)", out).group(1)
    page.fill("#code", code.lower()); page.click("#claimForm button")
    expect(page.locator("#check")).to_have_text(re.compile(r"^\d{6}$")); ok("code entered, number shown")
    check = page.inner_text("#check")
    page.click("#confirmBtn")
    expect(page.locator("#msg")).to_have_text("Waiting for the host to confirm.")
    assert not page.locator("#home").is_visible(); ok("phone alone does not pair")
    assert cli("confirm", pid, check).strip() == "paired"; ok("host confirm pairs")
    expect(page.locator("#home")).to_be_visible(timeout=8000); expect(page.locator("#msg")).to_have_text("")
    expect(page.locator(".run pre")).to_contain_text("onerror", timeout=8000)
    assert page.locator(".run img").count() == 0 and not dialogs; ok("hostile arguments shown as text")
    assert "paired\tfiles-only\tphone" in cli("list"); ok("list shows the device")
    page.screenshot(path=d + "/phone.png", full_page=True)
    page.get_by_role("button", name="Approve").click()
    for _ in range(100):
        if os.path.exists(d + "/ran"): break
        time.sleep(0.1)
    assert os.path.exists(d + "/ran"); ok("approval from the phone ran the held write once")
    page.reload(); expect(page.locator("#home")).to_be_visible(); ok("session survives a reload")
    assert page.evaluate("document.cookie") == ""; ok("cookie is not readable by script")
    cli("revoke", pid)
    expect(page.locator("#claim")).to_be_visible(timeout=8000); ok("revoke sends the phone back to the code screen")
    expected = [e for e in errors if "401" not in e]
    assert not expected, expected; ok("no script or CSP errors")
    b.close()
open(d + "/done", "w").write("1")
