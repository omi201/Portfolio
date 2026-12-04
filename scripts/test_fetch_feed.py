"""Offline check for fetch_feed.py: fake sources, no network. Run: python scripts/test_fetch_feed.py"""
import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch_feed as ff

RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>
<item><title>Canadian agency confirms data breach after hack</title><link>https://example.org/b</link><pubDate>Wed, 02 Dec 2026 14:00:00 GMT</pubDate></item>
<item><title>How to secure your home router</title><link>https://example.org/c</link><pubDate>Wed, 02 Dec 2026 13:00:00 GMT</pubDate></item>
<item><title>Hackers leak data &amp; &lt;script&gt;x</title><link>javascript:alert(1)</link><pubDate>Wed, 02 Dec 2026 11:00:00 GMT</pubDate></item>
</channel></rss>"""
HIBP = json.dumps([{"Name": "Shop", "Title": "Shop", "PwnCount": 42, "DataClasses": ["Emails"], "AddedDate": "2026-12-01T10:00:00Z", "IsVerified": True}]).encode()
KEV = json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-0001", "vulnerabilityName": "x", "dateAdded": "2026-12-01", "dueDate": "2026-12-22"}]}).encode()


def run(fetch):
    ff.fetch = fetch
    ff.main()
    return json.load(open(ff.OUT))


os.chdir(tempfile.mkdtemp())
ff.OUT = "feed.json"

# 1. normal run: only real incidents, never a javascript: link, one dead source reported
def ok(url, accept="*/*"):
    if "haveibeenpwned" in url: return HIBP
    if "cisa.gov" in url: return KEV
    if "krebs" in url: raise TimeoutError()
    return RSS
d = run(ok)
titles = [i["title"] for i in d["incidents"]]
assert titles == ["Canadian agency confirms data breach after hack"], titles
assert all(i["url"].startswith("https://") for i in d["incidents"])
assert d["breaches"][0]["accounts"] == 42 and d["kev"][0]["cve"] == "CVE-2026-0001"
assert any("Krebs" in e for e in d["errors"])

# 2. every source down: the old file stays exactly as it was (no fake "updated" time)
before = open(ff.OUT).read()
def down(url, accept="*/*"): raise TimeoutError()
run(down)
assert open(ff.OUT).read() == before, "feed.json changed although every source failed"

print("fetch_feed: all checks passed")
