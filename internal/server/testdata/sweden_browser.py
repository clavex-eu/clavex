"""Owned Chromium flow. Only the loopback Clavex origin uses real HTTPS."""
import html
import json
import re
import sys
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import Error, sync_playwright


def run(settings):
    acs = settings["acs"]
    seen = {"cross_site": False, "application": False, "post_status": 0, "origin_approved": False, "cross_site_header": False}
    starts = []
    esc = html.escape

    def record(response):
        if response.url == settings["start"] and response.status == 302:
            starts.append(response.headers.get("location", ""))
        if response.url == acs:
            seen["post_status"] = response.status
        if response.url == acs and response.status == 302:
            dest = urlsplit(response.all_headers().get("location", ""))
            args = parse_qs(dest.query)
            seen["application"] = (
                dest.netloc == "synthetic-rp.example.test"
                and dest.path == "/cb"
                and bool(args.get("code"))
                and args.get("state") == [settings["state"]]
            )

    def observe(request):
        if request.url == acs and request.method == "POST":
            headers = request.all_headers()
            seen["origin_approved"] = headers.get("origin") == "https://synthetic-idp.example.test"
            seen["cross_site_header"] = headers.get("sec-fetch-site") == "cross-site"
            seen["cross_site"] = seen["origin_approved"] and settings["acs"].split("/")[2] != "synthetic-idp.example.test"

    def dispatch(route):
        request = route.request
        url = urlsplit(request.url)
        if url.netloc != "synthetic-idp.example.test" or url.path != "/sso":
            route.abort()
            return
        print(json.dumps({"request": request.url}), flush=True)
        response = json.loads(sys.stdin.readline())
        form = (f'<form action="{esc(acs)}" method="post">'
                f'<input type="hidden" name="SAMLResponse" value="{esc(response["response"])}">'
                f'<input type="hidden" name="RelayState" value="{esc(response["state"])}">'
                '<button type="submit">Continue to Clavex</button></form>')
        route.fulfill(status=200, content_type="text/html", body=form)

    with sync_playwright() as p:
        browser = p.chromium.launch(args=[
            "--ignore-certificate-errors-spki-list=" + settings["tls_pin"],
            "--host-resolver-rules=MAP *.example.test ~NOTFOUND",
        ])
        try:
            page = browser.new_page()
            page.on("request", observe)
            page.on("response", record)
            # Playwright interception is not called for some server-issued
            # redirect chains. Capture the real redirect, then open exactly
            # that IdP URL in the same browser context as a fresh navigation.
            try:
                page.goto(settings["start"], wait_until="commit", timeout=8000)
            except Error:
                if not starts:
                    raise
            if len(starts) != 1 or urlsplit(starts[0]).netloc != "synthetic-idp.example.test":
                raise ValueError("unexpected authentication redirect")
            page.route("https://synthetic-idp.example.test/**", dispatch)
            page.goto(starts[0], wait_until="networkidle", timeout=10000)
            if page.evaluate("location.origin") != "https://synthetic-idp.example.test":
                raise ValueError("synthetic IdP document origin changed")
            page.get_by_role("button", name="Continue to Clavex").click(timeout=8000, no_wait_after=True)
            # The RP is a reserved fixture host. The actual Clavex 302
            # demonstrates handoff, with the URL held only in page memory.
            for _ in range(50):
                if seen["application"]:
                    break
                page.wait_for_timeout(50)
        finally:
            browser.close()
    print(json.dumps(seen), flush=True)


try:
    run(json.loads(sys.stdin.readline()))
except Exception as exc:
    net = re.search(r"net::ERR_[A-Z_]+", str(exc))
    print(json.dumps({"fixture_error": net[0] if net else type(exc).__name__}), flush=True)
    sys.exit(1)
