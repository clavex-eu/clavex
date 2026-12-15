"""Drive the running, loopback-only Go test fixture using two cookie jars."""
import json
import os
import sys
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

base, email, password, new_password = json.load(sys.stdin)
origin = urlsplit(base)
assert origin.scheme == "https" and origin.hostname == "127.0.0.1"
login = base + "/login"


def sign_in(page, secret):
    assert page.goto(login).status == 200
    page.wait_for_load_state("networkidle")
    page.locator("#email").fill(email)
    page.locator("#password").fill(secret)
    page.locator('button[type="submit"]').click()
    page.wait_for_url(base)
    page.locator("#current_password").wait_for()


with sync_playwright() as pw:
    browser = pw.chromium.launch(
        executable_path=os.environ["CHROME"], args=["--disable-background-networking"]
    )
    try:
        first, other = [browser.new_page(ignore_https_errors=True) for _ in range(2)]
        for page in (first, other):
            page.route("**/*", lambda route: route.continue_()
                       if route.request.url.startswith(f"https://{origin.netloc}/") else route.abort())
            sign_in(page, password)
        first.locator("#current_password").fill(password)
        first.locator("#new_password").fill(new_password)
        first.locator("#confirm_password").fill(new_password)
        first.locator('form[action$="/account/password"] button[type="submit"]').click()
        first.wait_for_url(login)
        assert other.goto(base).status == 200
        other.wait_for_url(login)
        sign_in(first, new_password)
        assert other.goto(base).status == 200
        other.wait_for_url(login)
        print("Chromium", browser.version, "two contexts reauthentication verified")
    finally:
        browser.close()
