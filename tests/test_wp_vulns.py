import json
import unittest

from backend import wp_vulns
from backend.wp_vulns import affects, assess, discover, parse_version


def api_payload(vulns, name="Contact Form 7"):
    return json.dumps({"error": 0, "data": {"name": name, "closed": 0, "vulnerability": vulns}})


def vuln(max_v=None, max_op="lt", min_v=None, min_op=None, unfixed="0", sev="high", score="8.1", cve="CVE-2020-0001"):
    return {
        "name": "x", "operator": {"min_version": min_v, "min_operator": min_op, "max_version": max_v,
                                  "max_operator": max_op, "unfixed": unfixed},
        "source": [{"id": cve, "name": cve}, {"id": "abc", "name": "Plugin < x - Arbitrary File Upload"}],
        "impact": {"cvss3": {"score": score, "severity": sev}, "cwe": [{"cwe": "CWE-434"}]},
    }


class FakeWeb:
    """Routes the target site and the vulnerability API to canned responses."""
    def __init__(self, site=None, api=None):
        self.site, self.api, self.calls = site or {}, api or {}, []

    def __call__(self, url):
        self.calls.append(url)
        for prefix, table in ((wp_vulns.API, self.api), ("", self.site)):
            if url.startswith(prefix) and url in table:
                return 200, table[url]
        return 404, ""


class TestVersionRanges(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_version("5.3.2"), (5, 3, 2))
        self.assertEqual(parse_version("6.0-beta1"), (6, 0, 1))
        self.assertEqual(parse_version("trunk"), ())

    def test_upper_bounds(self):
        self.assertTrue(affects("5.3.1", {"max_version": "5.3.2", "max_operator": "lt"}))
        self.assertFalse(affects("5.3.2", {"max_version": "5.3.2", "max_operator": "lt"}))
        self.assertTrue(affects("5.3.2", {"max_version": "5.3.2", "max_operator": "le"}))
        self.assertFalse(affects("5.10", {"max_version": "5.9", "max_operator": "le"}))  # numeric, not lexical

    def test_lower_bounds_and_unfixed(self):
        op = {"min_version": "2.0", "min_operator": "ge", "max_version": "2.5", "max_operator": "lt"}
        self.assertFalse(affects("1.9", op))
        self.assertTrue(affects("2.0", op))
        self.assertTrue(affects("9.9", {"unfixed": "1"}))
        self.assertFalse(affects("9.9", {"unfixed": "0"}))
        self.assertFalse(affects("", {"max_version": "1.0", "max_operator": "lt"}))


class TestDiscoveryAndAssessment(unittest.TestCase):
    BODY = ('<link href="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=6.4">'
            '<script src="/wp-content/plugins/elementor/assets/app.js?ver=3.1.0"></script>'
            '<link href="/wp-content/themes/astra/style.css?ver=6.4">')

    def test_discover(self):
        self.assertEqual(discover(self.BODY), (["contact-form-7", "elementor"], ["astra"]))

    def test_end_to_end_scan(self):
        wp_vulns._cache.clear()
        web = FakeWeb(
            site={
                "https://shop.vn/wp-content/plugins/contact-form-7/readme.txt": "=== CF7 ===\nStable tag: 5.3.1\n",
                "https://shop.vn/wp-content/themes/astra/style.css": "/*\nTheme Name: Astra\nVersion: 4.0.0\n*/",
            },
            api={
                f"{wp_vulns.API}/plugin/contact-form-7/": api_payload([
                    vuln("5.3.2", sev="critical", score="10.0", cve="CVE-2020-35489"),
                    vuln("5.0.0", cve="CVE-2018-1"),           # older range: must not match 5.3.1
                ]),
                f"{wp_vulns.API}/plugin/elementor/": api_payload([vuln("3.2.0")], name="Elementor"),
                f"{wp_vulns.API}/theme/astra/": api_payload([vuln("3.0.0")], name="Astra"),
                f"{wp_vulns.API}/core/6.4/": api_payload([], name="WordPress"),
            },
        )
        comps = {c["slug"]: c for c in wp_vulns.scan("https://shop.vn", self.BODY, "6.4", web)}

        cf7 = comps["contact-form-7"]
        self.assertEqual((cf7["version"], cf7["version_source"]), ("5.3.1", "readme.txt"))
        self.assertEqual([v["cve"] for v in cf7["vulnerabilities"]], ["CVE-2020-35489"])
        self.assertEqual((cf7["severity"], cf7["fixed_in"]), ("critical", "5.3.2"))

        # Asset ?ver= differs from core version, so it is used as a weak signal
        self.assertEqual((comps["elementor"]["version"], comps["elementor"]["version_source"]), ("3.1.0", "asset version"))
        self.assertEqual(len(comps["elementor"]["vulnerabilities"]), 1)

        self.assertEqual(comps["astra"]["vulnerabilities"], [])          # 4.0.0 is past the fix
        self.assertEqual(comps["wordpress"]["name"], "WordPress core")

    def test_unknown_version_is_never_reported(self):
        wp_vulns._cache.clear()
        body = '<link href="/wp-content/plugins/akismet/x.css?ver=6.4">'  # ver equals core: ignored
        web = FakeWeb(api={f"{wp_vulns.API}/plugin/akismet/": api_payload([vuln(unfixed="1")], name="Akismet")})
        comp = wp_vulns.scan("https://shop.vn", body, "6.4", web)[-1]
        self.assertIsNone(comp["version"])
        self.assertEqual(comp["vulnerabilities"], [])

    def test_core_records_apply_to_the_queried_version(self):
        wp_vulns._cache.clear()
        record = {"name": "6.4.1", "source": [{"id": "CVE-2024-1", "name": "WP &lt; 6.4.3 - XSS"}],
                  "impact": {"cvss3": {"score": "6.1", "severity": "medium"}}}
        web = FakeWeb(api={f"{wp_vulns.API}/core/6.4.1/": api_payload([record], name="WordPress")})
        comp = assess("core", "6.4.1", "6.4.1", web)
        self.assertEqual(len(comp["vulnerabilities"]), 1)
        self.assertEqual(comp["vulnerabilities"][0]["title"], "WP < 6.4.3 - XSS")

    def test_failed_lookup_is_not_reported_as_clean(self):
        for answer in [(503, ""), (-1, "Connection Error"), (200, "<html>maintenance</html>"), (200, '{"error": 1, "data": null}')]:
            wp_vulns._cache.clear()
            comp = assess("plugin", "contact-form-7", "5.3.1", lambda url: answer)
            self.assertFalse(comp["checked"], answer)
            # The failure must not be remembered: the next lookup succeeds
            web = FakeWeb(api={f"{wp_vulns.API}/plugin/contact-form-7/": api_payload([vuln("5.3.2")])})
            comp = assess("plugin", "contact-form-7", "5.3.1", web)
            self.assertTrue(comp["checked"])
            self.assertEqual(len(comp["vulnerabilities"]), 1)

    def test_component_unknown_to_the_service_counts_as_checked(self):
        wp_vulns._cache.clear()
        payload = '{"error":0,"message":null,"data":{"name":null,"plugin":"my-own","vulnerability":null}}'
        comp = assess("plugin", "my-own", "1.0", lambda url: (200, payload))
        self.assertTrue(comp["checked"])
        self.assertEqual(comp["vulnerabilities"], [])

    def test_unfixed_vulnerability_has_no_fixed_version(self):
        wp_vulns._cache.clear()
        web = FakeWeb(api={f"{wp_vulns.API}/plugin/old/": api_payload([vuln(unfixed="1", max_v=None)])})
        comp = assess("plugin", "old", "1.0", web)
        self.assertEqual(len(comp["vulnerabilities"]), 1)
        self.assertIsNone(comp["fixed_in"])


if __name__ == "__main__":
    unittest.main()
