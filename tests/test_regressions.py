"""Regression tests for scan scope, request encoding and detector edge cases."""
from urllib.parse import parse_qs, urlparse

import responses

from webscan import browser_crawler, crawler
from webscan.checks.active.mass_assignment import MassAssignmentCheck
from webscan.checks.active.xss import ReflectedXssCheck
from webscan.http_client import HttpClient
from webscan.models import InjectionPoint


def test_external_form_and_non_default_port_are_out_of_scope():
    html = '<form action="https://evil.test/login"><input name="q"></form><a href="https://t.test:444/x">x</a>'
    points = crawler.discover(HttpClient(), "https://t.test", html, max_pages=1)
    assert points == []


def test_get_form_preserves_action_query():
    form = crawler._Form(action="/search?lang=en", method="get", fields={"q": "test"})
    points = crawler._points_from_form(form, "https://t.test/")
    assert points[0].params == {"lang": "en", "q": "test"}


def test_browser_post_query_uses_post_and_preserves_form_query():
    points = browser_crawler.records_to_points(
        [{"resource_type": "xhr", "method": "POST", "url": "https://t.test/api?id=5"}], [], "t.test", "https://t.test"
    )
    assert points[0].method == "POST"
    points = browser_crawler.records_to_points([], [{"action": "https://t.test/search?lang=en", "method": "get", "fields": ["q"]}], "t.test", "https://t.test")
    assert points[0].params == {"lang": "en", "q": "test"}


@responses.activate
def test_static_svg_is_not_xss():
    responses.add(responses.GET, "https://t.test/?q=marker", body="<svg/onload=static()>", status=200)
    # A marker must be reflected for the detector to continue.
    assert ReflectedXssCheck().test(InjectionPoint(method="GET", url="https://t.test/", param="q", params={"q": "1"}), HttpClient()) == []


@responses.activate
def test_existing_role_field_is_overwritten():
    def callback(request):
        return 200, {}, str(parse_qs(request.body).get("role", [""])[0])
    responses.add_callback(responses.POST, "https://t.test/user", callback=callback)
    point = InjectionPoint(method="POST", url="https://t.test/user", param="name", params={"name": "a", "role": "user"})
    assert MassAssignmentCheck().test(point, HttpClient())


@responses.activate
def test_redirect_does_not_forward_authorization():
    responses.add(responses.GET, "https://t.test/", status=302, headers={"Location": "https://evil.test/"})
    resp = HttpClient(headers={"Authorization": "secret"}).get("https://t.test/")
    assert resp.status_code == 302 and resp.url == "https://t.test/"


@responses.activate
def test_preencoded_payload_is_not_double_encoded():
    seen = []
    def callback(request):
        seen.append(request.url)
        return 200, {}, "ok"
    responses.add_callback(responses.GET, "https://t.test/p", callback=callback)
    from webscan.checks.active.path_traversal import PathTraversalCheck
    point = InjectionPoint(method="GET", url="https://t.test/p", param="file", params={"file": "home"})
    PathTraversalCheck().test(point, HttpClient())
    assert any("..%2f..%2f..%2f..%2f..%2fetc%2fpasswd" in url.lower() for url in seen)


@responses.activate
def test_escaped_reflection_with_static_svg_is_not_xss():
    def callback(request):
        value = parse_qs(urlparse(request.url).query)["q"][0]
        import html
        return 200, {}, "<svg/onload=1>" + html.escape(value)
    responses.add_callback(responses.GET, "https://t.test/p", callback=callback)
    from webscan.checks.active.xss import ReflectedXssCheck
    point = InjectionPoint(method="GET", url="https://t.test/p", param="q", params={"q": "1"})
    assert ReflectedXssCheck().test(point, HttpClient()) == []


@responses.activate
def test_static_file_signatures_are_not_firm_findings():
    from webscan.checks.active.lfi import LfiCheck
    from webscan.checks.active.path_traversal import PathTraversalCheck
    responses.add(responses.GET, "https://t.test/p", body="unrelated PD9waHA text", status=200)
    point = InjectionPoint(method="GET", url="https://t.test/p", param="file", params={"file": "home"})
    assert LfiCheck().test(point, HttpClient()) == []
    assert PathTraversalCheck().test(point, HttpClient()) == []


@responses.activate
def test_static_passwd_text_is_not_file_disclosure():
    from webscan.checks.active.path_traversal import PathTraversalCheck
    responses.add(responses.GET, "https://t.test/p", body="documentation root:x:0:0:root", status=200)
    point = InjectionPoint(method="GET", url="https://t.test/p", param="file", params={"file": "home"})
    assert PathTraversalCheck().test(point, HttpClient()) == []


@responses.activate
def test_ssrf_requires_both_canary_signatures():
    from webscan.checks.active.ssrf import SsrfCheck
    responses.add(responses.GET, "https://t.test/p", body="Example Domain", status=200)
    point = InjectionPoint(method="GET", url="https://t.test/p", param="url", params={"url": "http://a"})
    assert SsrfCheck().test(point, HttpClient()) == []


@responses.activate
def test_response_limit_is_enforced():
    responses.add(responses.GET, "https://t.test/", body="x" * 100, status=200)
    response = HttpClient(max_response_bytes=10).get("https://t.test/")
    assert response.content == b"x" * 10


def test_template_string_path_budget_and_body():
    from webscan.http_client import BudgetExceeded
    from webscan.models import Severity
    from webscan.templates_engine import Template, run_template
    class FullClient:
        def request(self, *args, **kwargs):
            raise BudgetExceeded()
    template = Template(id="x", name="x", severity=Severity.HIGH, requests=[{"path": "/x"}])
    try:
        run_template(template, "https://t.test", FullClient())
    except BudgetExceeded:
        pass
    else:
        raise AssertionError("request budget was swallowed")


def test_html_report_includes_escaped_details():
    from webscan.models import Finding, ScanResult, Severity
    from webscan.report import render_html
    result = ScanResult(target="https://t.test/<x>")
    result.add(Finding(check="x", title="t", severity=Severity.HIGH, description="<b>", remediation="<i>", url="https://t.test/?a=1&b=2"))
    output = render_html(result)
    assert "&lt;b&gt;" in output and "&lt;i&gt;" in output and "a=1&amp;b=2" in output


def test_xss_raw_reflection_requires_exact_payload():
    from webscan.payloads import xss_reflected_raw
    assert not xss_reflected_raw('wvsabc"><svg/onload=alert(123)>', "abc")
    assert xss_reflected_raw('wvsabc"><svg/onload=1>', "abc")


@responses.activate
def test_baseline_suppresses_static_passwd_signature():
    from webscan.checks.active.path_traversal import PathTraversalCheck
    from webscan.scanner import Scanner
    def cb(request):
        return 200, {}, "root:x:0:0:root:/root:/bin/bash\n"
    responses.add_callback(responses.GET, "https://t.test/p", callback=cb)
    scanner = Scanner(passive_checks=[], active_checks=[PathTraversalCheck()])
    result = scanner.scan("https://t.test/p?file=home")
    assert all(f.check != "path-traversal" for f in result.findings)


@responses.activate
def test_scope_module_handles_default_ports_and_schemes():
    from webscan.scope import same_origin
    assert same_origin("https://a.test/x", "https://a.test:443/y")
    assert same_origin("http://a.test:80/x", "http://a.test/y")
    assert not same_origin("http://a.test/x", "https://a.test/x")
    assert not same_origin("https://a.test:444/x", "https://a.test/y")
    assert not same_origin("https://evil.test/x", "https://a.test/y")


@responses.activate
def test_baseline_suppresses_static_sql_error():
    from webscan.checks.active.sqli import SqlInjectionCheck
    from webscan.scanner import Scanner
    def cb(request):
        return 200, {}, "You have an error in your SQL syntax"
    responses.add_callback(responses.GET, "https://t.test/p", callback=cb)
    scanner = Scanner(passive_checks=[], active_checks=[SqlInjectionCheck()])
    result = scanner.scan("https://t.test/p?id=1")
    assert all(f.check != "sqli" for f in result.findings)
