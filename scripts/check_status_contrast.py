"""Run with Python Playwright and Chromium. No DNS service or upstream is needed."""

import os
from pathlib import Path

from playwright.sync_api import sync_playwright

WEB = Path(__file__).resolve().parents[1] / "pkg/status/web"
GRAPH = {
    "entries": [{"server": "dns_udp", "type": "udp_server", "target": "main"}],
    "plugins": {
        "main": {
            "type": "sequence",
            "rules": [
                {"action": "cache"},
                {"action": "accept", "matches": ["has_resp"]},
                {"action": "forward", "upstreams": ["local_dns"]},
            ],
        }
    },
}
TRACE = {
    "name": "example.test.",
    "rcode": "SERVFAIL",
    "elapsedMs": 1,
    "events": [
        {"kind": "rule", "plugin": "main", "index": 0, "result": "match"},
        {"kind": "cache", "plugin": "main.r0", "result": "miss"},
        {"kind": "rule", "plugin": "main", "index": 1, "result": "skip"},
        {"kind": "rule", "plugin": "main", "index": 2, "result": "match"},
        {"kind": "upstream", "plugin": "main.r2", "index": 0, "tag": "local_dns"},
        {"kind": "rule", "plugin": "main", "index": 2, "result": "error"},
    ],
}


def serve(route):
    path = route.request.url.removeprefix("http://status.test/status/")
    if path == "graph":
        return route.fulfill(json=GRAPH)
    if path == "trace":
        return route.fulfill(json=TRACE)
    if path in ("", "style.css", "app.js", "flow.js"):
        return route.fulfill(path=WEB / (path or "index.html"))
    route.abort()


# Use actual SVG fills after the CSS cascade, and account for the viewBox scale.
MEASURE = r"""texts => {
    function luminance(color) {
        const rgb = color.match(/[0-9.]+/g).map(v => v / 255)
            .map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
        return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
    }
    return texts.map(text => {
        const shape = text.parentNode.querySelector('.shape, rect');
        const fg = luminance(getComputedStyle(text).fill) + 0.05;
        const bg = luminance(getComputedStyle(shape).fill) + 0.05;
        const size = parseFloat(getComputedStyle(text).fontSize) * text.getScreenCTM().a;
        return [text.textContent, Math.max(fg / bg, bg / fg), size];
    });
}"""


def check(page):
    backgrounds = set()
    for theme in ("light", "dark"):
        page.emulate_media(color_scheme=theme)
        backgrounds.add(page.locator("#graph").evaluate("el => getComputedStyle(el).backgroundColor"))
        labels = page.locator("#graph text").evaluate_all(MEASURE)
        assert labels
        for text, contrast, size in labels:
            assert contrast >= 4.5, (theme, text, contrast)
            assert size >= 11.99, (theme, text, size)
    assert len(backgrounds) == 2


if __name__ == "__main__":
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.getenv("CHROMIUM"))
        page = browser.new_page(viewport={"width": 360, "height": 800}, is_mobile=True, has_touch=True)
        page.route("**/*", serve)
        page.goto("http://status.test/status/")
        page.locator("#graph .node").first.wait_for()
        check(page)
        page.fill("#domain", "example.test")
        page.click("#run")
        page.locator(".node.failed").wait_for()
        check(page)
        page.check("#only")
        check(page)
        browser.close()
