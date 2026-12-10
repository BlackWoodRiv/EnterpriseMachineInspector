"""Static regression checks for synthetic EMI report HTML; not a browser or sanitizer."""

import argparse
import base64
import hashlib
from html import escape
from html.parser import HTMLParser
from pathlib import Path
import re
import sys
import unittest


MAX_BYTES = 4 * 1024 * 1024
SAFE_TAGS = frozenset("""
    a article aside b bdi body br button caption code col colgroup dd details div dl dt em footer
    h1 h2 h3 h4 h5 h6 head header hr html input label li main meta meter nav ol option
    p pre script section select small span strong style summary table tbody td tfoot
    th thead time title tr ul
""".split())
SAFE_ATTRIBUTES = frozenset("""
    autocomplete charset class colspan content datetime dir disabled for hidden href
    http-equiv id lang maxlength name open role rowspan scope selected tabindex type value
""".split())
CSS_RESOURCE_MARKUP = re.compile(r"url\s*\(|@(?:import|font-face)\b|(?:-webkit-)?image-set\s*\(", re.IGNORECASE)
LOCAL_FRAGMENT = re.compile(r"#[a-zA-Z0-9][a-zA-Z0-9_.:-]*\Z")
UTC_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{7}\+00:00\Z")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256_source(source):
    digest = hashlib.sha256(source.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


class PolicyParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.head = False
        self.policy = None
        self.inline = {}
        self.raw_tag = None
        self.raw_chunks = []
        self.text = []
        self.icon_depth = 0

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        require(len(attrs) == len(attributes), "Duplicate markup attribute")
        if tag == "svg":
            require(self.policy and self.icon_depth == 0 and attrs == {
                "class": "report-icon", "viewbox": "0 0 24 24", "aria-hidden": "true", "focusable": "false"
            }, "Only static decorative report icons are allowed")
            self.icon_depth = 1
            return
        if tag == "path":
            require(self.icon_depth == 1 and set(attrs) == {"d"} and
                    re.fullmatch(r"[Mm][MmLlHhVvCcSsQqTtAaZz0-9., +\-]{1,400}", attrs.get("d") or ""),
                    "Only local SVG path geometry is allowed")
            self.icon_depth = 2
            return
        require(not self.icon_depth and tag in SAFE_TAGS, "Unexpected or active markup element")
        require(all(name in SAFE_ATTRIBUTES or name.startswith(("aria-", "data-")) or
                    (tag == "meter" and name in ("min", "max") and re.fullmatch(r"[0-9]+", attrs[name] or ""))
                    for name in attrs),
                "Unexpected, resource-bearing or executable markup attribute")
        require("href" not in attrs or (tag == "a" and LOCAL_FRAGMENT.fullmatch(attrs["href"] or "")),
                "Only local fragment anchor links are allowed")
        require("datetime" not in attrs or (tag == "time" and UTC_TIMESTAMP.fullmatch(attrs["datetime"] or "")),
                "Only canonical UTC timestamps are allowed on time elements")
        if tag == "head":
            self.head = True
        if tag == "meta" and "http-equiv" in attrs:
            require(self.head and self.policy is None and not self.inline
                    and (attrs["http-equiv"] or "").lower() == "content-security-policy"
                    and bool(attrs.get("content")), "Expected one early CSP meta element and no other HTTP-equivalent meta")
            self.policy = attrs["content"]
        elif tag in ("style", "script"):
            require(self.policy is not None and tag not in self.inline and not self.raw_tag and not attrs,
                    "Expected exactly one attribute-free inline style and script after CSP")
            self.raw_tag = tag
            self.raw_chunks = []

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in ("svg", "path"):
            self.handle_endtag(tag)
        require(tag not in ("head", "style", "script"), "Unexpected self-closing policy markup")

    def handle_endtag(self, tag):
        if tag in ("svg", "path"):
            require(self.icon_depth == (2 if tag == "path" else 1), "Unpaired icon markup")
            self.icon_depth -= 1
            return
        if tag == "head":
            self.head = False
        if tag in ("style", "script"):
            require(tag == self.raw_tag, "Unpaired inline code block")
            self.inline[tag] = "".join(self.raw_chunks)
            self.raw_tag = None
            self.raw_chunks = []

    def handle_data(self, data):
        if self.raw_tag:
            self.raw_chunks.append(data)
        else:
            self.text.append(data)


def verify_html_policy(raw_html, expected_text=None):
    """Validate bounded UTF-8 bytes from a synthetic report without following links."""
    require(isinstance(raw_html, bytes) and 0 < len(raw_html) <= MAX_BYTES, "Expected bounded HTML fixture bytes")
    try:
        html = raw_html.decode("utf-8")
    except UnicodeError as error:
        raise ValueError("Invalid UTF-8 fixture") from error

    parser = PolicyParser()
    parser.feed(html)
    parser.close()
    require(parser.policy is not None and not parser.icon_depth and set(parser.inline) == {"style", "script"} and not parser.raw_tag,
            "Missing CSP or inline script and style")
    directives = {}
    for part in parser.policy.split(";"):
        tokens = part.split()
        if tokens:
            name, *sources = tokens
            require(name not in directives, "Duplicate CSP directive")
            directives[name] = sources
    css, script = parser.inline["style"], parser.inline["script"]
    require("\r" not in css and "\r" not in script, "Inline fixture bytes must use LF for deterministic hashes")
    require(directives == {
        "default-src": ["'none'"],
        "base-uri": ["'none'"],
        "form-action": ["'none'"],
        "style-src": [sha256_source(css)],
        "script-src": [sha256_source(script)],
    }, "CSP is not the expected default-deny policy with exact emitted inline hashes")
    require(not CSS_RESOURCE_MARKUP.search(css), "CSS contains resource-loading markup")
    if expected_text is not None:
        require(expected_text in "".join(parser.text) and
                expected_text not in css and expected_text not in script,
                "Synthetic escaping sentinel is missing from visible text or leaked into inline code")
        if any(character in expected_text for character in "<>&"):
            require(expected_text not in html, "Synthetic escaping sentinel appears unescaped in source")


SENTINEL = '<img src="https://fixture.invalid/probe" onerror="fixtureMarker()"> & review'


def make_fixture(css="body{color:black}\n", script="document.title = 'fixture';\n", body=None):
    if body is None:
        body = '<p id="main">' + escape(SENTINEL) + '</p><a href="#main">Overview</a>'
    policy = ("default-src 'none'; base-uri 'none'; form-action 'none'; "
              "style-src " + sha256_source(css) + "; script-src " + sha256_source(script))
    return ('<!doctype html><html><head><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="' + policy + '">'
            '<style>' + css + '</style></head><body>' + body + '<script>' + script +
            '</script></body></html>').encode("utf-8")


class ReportHtmlPolicyTests(unittest.TestCase):
    def test_exact_hashes_and_escaped_visible_text(self):
        verify_html_policy(make_fixture(), SENTINEL)

    def test_decorative_icons_do_not_allow_active_markup(self):
        svg = '<svg class="report-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">'
        verify_html_policy(make_fixture(body=svg + '<path d="M3 3h7v7H3z"></path></svg>'))
        for body in (svg + '<use href="#external"></use></svg>',
                     svg + '<path d="M3 3" onload="bad()"></path></svg>',
                     svg + '<path d="url(http://example.invalid/x)"></path></svg>',
                     '<path d="M3 3"></path>'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                verify_html_policy(make_fixture(body=body))

    def test_native_meter_accepts_numeric_bounds_without_active_attributes(self):
        verify_html_policy(make_fixture(body='<meter min="0" max="100" value="75" aria-label="Used"></meter>'))
        for markup in ('<meter max="invalid"></meter>', '<meter onclick="f()"></meter>',
                       '<span max="100"></span>'):
            with self.assertRaises(ValueError):
                verify_html_policy(make_fixture(body=markup))

    def test_local_grid_semantics_do_not_allow_active_markup(self):
        verify_html_policy(make_fixture(body='<table><colgroup><col class="evidence-value"></colgroup>'
            '<tbody><tr data-value-status="Present"><td><time datetime="2026-12-10T01:02:03.0000000+00:00">'
            '2026-12-10</time></td></tr></tbody></table>'))
        for body in ('<time datetime="https://fixture.invalid/x">time</time>',
                     '<div datetime="2026-12-10T01:02:03.0000000+00:00">time</div>',
                     '<col src="https://fixture.invalid/x">'):
            with self.subTest(body=body), self.assertRaises(ValueError):
                verify_html_policy(make_fixture(body=body))

    def test_hash_changes_and_crlf_are_rejected(self):
        fixture = make_fixture()
        for mutation in (fixture.replace(b"black", b"white"),
                         fixture.replace(b"document.title", b"document.URL"),
                         make_fixture(css="body{color:black}\r\n")):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                verify_html_policy(mutation)

    def test_loose_duplicate_or_missing_policy_is_rejected(self):
        fixture = make_fixture()
        for mutation in (b"img-src https:; default-src 'none'", b"default-src *",
                         b"default-src 'none'; default-src 'none'", b"style-src 'unsafe-inline'; default-src 'none'",
                         b"default-source 'none'"):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                verify_html_policy(fixture.replace(b"default-src 'none'", mutation))
        with self.assertRaises(ValueError):
            verify_html_policy(fixture.replace(b"Content-Security-Policy", b"refresh"))

    def test_external_and_executable_markup_is_rejected(self):
        for body in ('<script src="https://fixture.invalid/x"></script>',
                     '<img src="https://fixture.invalid/x">', '<a href="//fixture.invalid/x">link</a>',
                     '<a href="jav&#97;script:void(0)">link</a>', '<a ping="/track" href="#local">link</a>',
                     '<p onclick="fixtureMarker()">text</p>', '<div style="background:url(x)">text</div>',
                     '<form action="/upload"><button>Go</button></form>',
                     '<iframe srcdoc="inline"></iframe>', '<link rel="preload" href="/x">',
                     '<meta http-equiv="refresh" content="0;url=/x">', SENTINEL):
            with self.subTest(body=body), self.assertRaises(ValueError):
                verify_html_policy(make_fixture(body=body))
        with self.assertRaises(ValueError):
            verify_html_policy(make_fixture(css='@import "https://fixture.invalid/theme";'))

    def test_escaped_text_omission_or_script_leak_is_rejected(self):
        with self.assertRaises(ValueError):
            verify_html_policy(make_fixture(body="<p>omitted</p>"), SENTINEL)
        with self.assertRaises(ValueError):
            verify_html_policy(make_fixture(script="/*" + SENTINEL + "*/"), SENTINEL)

    def test_late_missing_or_extra_inline_block_is_rejected(self):
        fixture = make_fixture()
        for mutation in (fixture.replace(b"<head>", b"<head><script></script>"),
                         fixture.replace(b"</body>", b"<script>extra</script></body>"),
                         fixture.replace(b"<style>body{color:black}\n</style>", b"")):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                verify_html_policy(mutation)

    def test_size_and_utf8_bounds(self):
        for fixture in (b"", b" " * (MAX_BYTES + 1), b"\xff"):
            with self.assertRaises(ValueError):
                verify_html_policy(fixture)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--html", required=True, type=Path, help="Local synthetic report HTML")
    parser.add_argument("--expected-text", help="Optional synthetic sentinel that must remain visible as escaped text")
    args = parser.parse_args()
    try:
        with args.html.open("rb") as stream:
            verify_html_policy(stream.read(MAX_BYTES + 1), args.expected_text)
    except OSError:
        print("Could not read the synthetic report fixture.", file=sys.stderr)
        return 1
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 1
    print("Synthetic report HTML policy passed (static checks only).")
    return 0


if __name__ == "__main__":
    if "--html" in sys.argv[1:]:
        raise SystemExit(main())
    unittest.main()
