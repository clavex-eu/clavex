"""Loopback-only Playwright driver for the Go access review fixture."""
import os
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright

with sync_playwright() as pw:
    browser = pw.chromium.launch(
        executable_path=os.environ["CHROME"], args=["--disable-background-networking"]
    )
    page = browser.new_page(ignore_https_errors=True)
    url = input()
    origin = urlsplit(url)
    assert origin.scheme == "https" and origin.hostname == "127.0.0.1"
    page.route("**/*", lambda route: route.continue_()
               if route.request.url.startswith(f"https://{origin.netloc}/") else route.abort())
    assert page.goto(url).status == 200
    button = page.get_by_role("button", name="Confirm removal of direct role")
    for width in (1280, 360):
        page.set_viewport_size({"width": width, "height": 800})
        assert button.is_visible()
        assert button.evaluate("b => getComputedStyle(b).backgroundColor") == "rgb(163, 45, 45)"
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    print(browser.version, flush=True)
    assert input() == "continue"
    with page.expect_navigation() as result:
        button.click()
    assert result.value.status == 200 and "Decision recorded." in page.inner_text("body")
    browser.close()
