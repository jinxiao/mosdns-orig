"""Run with Python Playwright, Chromium and Pillow. No DNS service or upstream is needed."""

import os
from io import BytesIO
from pathlib import Path

from PIL import Image
from playwright.sync_api import sync_playwright

WEB = Path(__file__).resolve().parents[1] / "pkg/status/web"
GRAPH = {
    "entries": [{"server": "dns_udp", "type": "udp_server", "target": "main"}],
    "plugins": {
        "main": {
            "type": "sequence",
            "rules": [
                {"action": "cache"},
                {"action": "accept", "matches": ["qname $connectivity"]},
                {"action": "forward", "upstreams": ["local_dns"]},
            ],
        }
    },
}
TRACE = {
    "name": "example.test.",
    "rcode": "SERVFAIL",
    "type": "A",
    "source": {"kind": "entry"},
    "records": [],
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


# Some mobile browsers lighten SVG backgrounds independently of the text.
# Simulate that failure and check painted pixels, including any browser overrides.
PALE_FILLS = "#graph svg rect, #graph svg .shape { fill: #adc6db !important }"


def luminance(rgb):
    def linear(channel):
        value = channel / 255
        return value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4

    r, g, b = map(linear, rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(label):
    # Capture the text box alone, excluding node borders and icons. The most
    # common color is the background. Ignore isolated antialiased pixels.
    image = Image.open(BytesIO(label.screenshot())).convert("RGB")
    colors = image.getcolors(maxcolors=image.width * image.height)
    background = luminance(max(colors)[1]) + 0.05
    ratios = [(luminance(rgb) + 0.05) / background for count, rgb in colors if count >= 3]
    return max(max(ratios), 1 / min(ratios))


def check(page):
    backgrounds = set()
    for theme in ("light", "dark"):
        page.emulate_media(color_scheme=theme)
        backgrounds.add(page.locator("#graph").evaluate("el => getComputedStyle(el).backgroundColor"))
        scale = page.locator(".drawing").evaluate("el => new DOMMatrix(getComputedStyle(el).transform).a")
        labels = page.locator("#graph :is(.node-title span, .note, .caption)").all()
        assert labels
        ratios = []
        for label in labels:
            text = label.text_content()
            size = label.evaluate("el => parseFloat(getComputedStyle(el).fontSize)") * scale
            assert size >= 11.99, (theme, text, size)
            ratio = contrast(label)
            assert ratio >= 4.5, (theme, text, ratio)
            ratios.append(ratio)
        print(f"{theme}: {len(labels)} labels, minimum contrast {min(ratios):.2f}:1")
    assert len(backgrounds) == 2


if __name__ == "__main__":
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.getenv("CHROMIUM"))
        page = browser.new_page(viewport={"width": 360, "height": 800}, is_mobile=True, has_touch=True, device_scale_factor=3)
        page.route("**/*", serve)
        page.goto("http://status.test/status/")
        page.locator("#graph .node").first.wait_for()
        page.add_style_tag(content=PALE_FILLS)
        assert page.locator(".condition .node-title").inner_text() == "域名匹配\n$connectivity？"
        assert set(page.locator(".caption").all_text_contents()) == {"是", "否"}
        check(page)
        page.fill("#domain", "example.test")
        page.click("#run")
        page.locator(".node.failed").wait_for()
        assert "入口返回" in page.locator("#summary").inner_text()
        assert page.locator("#records").inner_text() == "解析失败"
        check(page)
        page.check("#only")
        check(page)
        assert page.locator("button.node").count() == 0
        GRAPH["details"] = True
        rules = GRAPH["plugins"]["main"]["rules"]
        rules[1]["conditions"] = ["qname $connectivity"]
        patterns = ["domain:example.test", "full:login.test", "keyword:apple", r"regexp:^cdn\.", "x" * 70 + ".test"]
        GRAPH["domainRules"] = {"connectivity": patterns}
        rules[1]["domainSets"] = [{"tag": "connectivity", "geosite": ["cn"], "explicit": len(patterns)}]
        rules[2]["endpoints"] = [{"tag": "local_dns", "address": "udp://127.0.0.1:53"}]
        page.reload()
        page.locator("button.condition").wait_for()
        requests = []
        page.on("request", lambda req: requests.append(req.url))
        page.tap("button.condition")
        panel = page.locator("#inspector")
        assert "5 条显式域名规则" in panel.inner_text()
        expected = patterns[:-1] + ["domain:" + patterns[-1]]
        assert panel.locator(".rule-list code").all_text_contents() == expected
        assert panel.evaluate("e => e.scrollWidth <= e.clientWidth")
        page.tap("#closeInspector")
        page.locator("#inspector").wait_for(state="hidden")
        page.set_viewport_size({"width": 1280, "height": 900})
        page.locator("button.condition").press("Enter")
        panel.evaluate("e => Promise.all(e.getAnimations().map(a => a.finished))")
        assert panel.evaluate("e => Math.abs(e.getBoundingClientRect().bottom - innerHeight) < 1")
        assert panel.locator(".rule-list code").all_text_contents() == expected
        assert page.locator("#nodeFields").bounding_box()["x"] < page.locator("#domainRules").bounding_box()["x"]
        page.keyboard.press("Escape")
        page.emulate_media(reduced_motion="reduce")
        page.locator("button.forward").press("Enter")
        assert panel.evaluate("e => getComputedStyle(e).animationName") == "none"
        assert page.locator("#domainRules").is_hidden()
        assert not panel.locator(".rule-list").count()
        assert "udp://127.0.0.1:53" in page.locator("#inspector").inner_text()
        page.keyboard.press("Escape")
        page.locator("#inspector").wait_for(state="hidden")
        assert not requests, requests
        alias = "x" * 63 + ".example.test."
        TRACE.update(
            rcode="NOERROR",
            source={"kind": "upstream", "plugin": "main.r2", "tag": "local_dns", "index": 0},
            records=[
                {"name": "example.test.", "type": "CNAME", "value": alias, "ttl": 300},
                {"name": alias, "type": "A", "value": "192.0.2.2", "ttl": 60},
            ],
            events=TRACE["events"][:-1] + [{"kind": "selected", "plugin": "main.r2", "tag": "local_dns", "index": 0}],
        )
        assert page.input_value("#type") == "A"
        assert page.locator("#type option").all_text_contents() == ["A", "AAAA", "CNAME", "NS"]
        page.fill("#domain", "example.test")
        page.press("#domain", "Enter")
        page.locator("#records table").wait_for()
        assert page.locator("#summary strong").inner_text() == "local_dns"
        assert page.locator(".rr-type").all_text_contents() == ["CNAME", "A"]
        assert page.locator(".owner").all_text_contents() == ["example.test.", alias]
        assert page.locator(".answer").all_text_contents() == [alias, "192.0.2.2"]
        assert page.locator(".ttl").all_text_contents() == ["300 s", "60 s"]
        for width in (1280, 360):
            page.set_viewport_size({"width": width, "height": 800})
            assert page.locator("#records").evaluate("e => e.scrollWidth <= e.clientWidth")
            for theme in ("light", "dark"):
                page.emulate_media(color_scheme=theme)
                for badge in page.locator(".rr-type").all():
                    assert contrast(badge) >= 4.5
        page.select_option("#type", "NS")
        assert page.locator("#result").is_hidden()
        browser.close()
