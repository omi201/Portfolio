#!/usr/bin/env python3
"""
Live threat wire for the portfolio.

Runs daily in GitHub Actions and writes feed.json next to index.html:
  - incidents: recent hack / breach / ransomware headlines from trusted security news (headline + link only)
  - breaches:  newest breaches added to Have I Been Pwned (CC BY 4.0, attributed on the site)
  - kev:       newest entries in CISA's Known Exploited Vulnerabilities catalog
Each incident is tagged with a country (for the globe) and a category (which city district it hits).

Standard library only. If every source fails, the previous feed.json is kept untouched.
"""
import html
import json
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

OUT = os.environ.get("FEED_OUT", "feed.json")
UA = "saumya-desai-portfolio-threat-wire/1.0 (+https://omi201.github.io/Portfolio/)"
TIMEOUT = 25

RSS_SOURCES = [
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Record", "https://therecord.media/feed"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("DataBreaches.net", "https://databreaches.net/feed/"),
]
HIBP_URL = "https://haveibeenpwned.com/api/v3/breaches"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Only keep headlines about something actually happening to someone.
INCIDENT = re.compile(
    r"\b(breach(ed|es)?|hack(ed|ers?|ing)?|ransomware|leak(ed|s)?|cyber ?attack(s|ed)?|attack(s|ed)? on|"
    r"stolen|steal(s|ing)?|compromis(e|ed|es)|exposed|extortion|data theft|outage after|"
    r"ddos|wiper|espionage|intrusion|exploited|zero-day|0-day|phishing campaign|scam ring)\b",
    re.I,
)
# Skip how-to / product / opinion pieces.
NOISE = re.compile(r"\b(how to|webinar|deal|sponsored|review|podcast|week in|weekly|best |sale|discount)\b", re.I)

# Category → which district in the 3D city gets hit.
CATEGORIES = [
    ("backup", re.compile(r"ransomware|extortion|encrypt|wiper", re.I)),
    ("ai", re.compile(r"\bAI\b|LLM|chatbot|ChatGPT|Copilot|Gemini|deepfake|machine learning|prompt injection", re.I)),
    ("cicd", re.compile(r"supply.chain|npm|PyPI|GitHub|GitLab|package|dependency|CI/CD|open.source", re.I)),
    ("cloud", re.compile(r"cloud|AWS|Azure|S3 bucket|Google Cloud|misconfigur|Snowflake|Salesforce|SaaS", re.I)),
    ("identity", re.compile(r"credential|password|login|SSO|Okta|account takeover|MFA|identity|session token", re.I)),
    ("laptop", re.compile(r"phishing|malware|infostealer|trojan|spyware|backdoor|exploit", re.I)),
    ("db", re.compile(r"breach|leak|exposed|stolen|data", re.I)),
]

# Country names and demonyms → (code, label, lat, lon). Order matters: longer names first.
COUNTRIES = [
    ("South Korea|South Korean|Korean", "KR", "South Korea", 36.5, 127.9),
    ("North Korea|North Korean", "KP", "North Korea", 40.3, 127.5),
    ("United States|U\\.S\\.|US-based|American|Pentagon|White House", "US", "United States", 39.5, -98.4),
    ("Canada|Canadian|Ontario|Quebec|Alberta|British Columbia|Toronto|Ottawa|Vancouver", "CA", "Canada", 56.1, -106.3),
    ("United Kingdom|U\\.K\\.|UK|British|Britain|England|Scotland|London|NHS", "GB", "United Kingdom", 54.0, -2.5),
    ("Australia|Australian|Sydney|Melbourne", "AU", "Australia", -25.3, 133.8),
    ("New Zealand", "NZ", "New Zealand", -41.3, 174.8),
    ("Germany|German|Berlin", "DE", "Germany", 51.2, 10.4),
    ("France|French|Paris", "FR", "France", 46.6, 2.2),
    ("Italy|Italian|Rome", "IT", "Italy", 42.8, 12.6),
    ("Spain|Spanish|Madrid", "ES", "Spain", 40.4, -3.7),
    ("Portugal|Portuguese", "PT", "Portugal", 39.6, -8.0),
    ("Netherlands|Dutch|Amsterdam", "NL", "Netherlands", 52.1, 5.3),
    ("Belgium|Belgian|Brussels", "BE", "Belgium", 50.5, 4.5),
    ("Switzerland|Swiss", "CH", "Switzerland", 46.8, 8.2),
    ("Austria|Austrian", "AT", "Austria", 47.5, 14.6),
    ("Sweden|Swedish", "SE", "Sweden", 60.1, 18.6),
    ("Norway|Norwegian", "NO", "Norway", 60.5, 8.5),
    ("Denmark|Danish", "DK", "Denmark", 56.3, 9.5),
    ("Finland|Finnish", "FI", "Finland", 61.9, 25.7),
    ("Ireland|Irish", "IE", "Ireland", 53.4, -8.2),
    ("Poland|Polish", "PL", "Poland", 51.9, 19.1),
    ("Czech", "CZ", "Czechia", 49.8, 15.5),
    ("Romania|Romanian", "RO", "Romania", 45.9, 24.9),
    ("Ukraine|Ukrainian|Kyiv", "UA", "Ukraine", 48.4, 31.2),
    ("Russia|Russian|Moscow", "RU", "Russia", 61.5, 105.3),
    ("Turkey|Turkish|Türkiye", "TR", "Türkiye", 39.0, 35.2),
    ("Israel|Israeli", "IL", "Israel", 31.0, 34.9),
    ("Iran|Iranian", "IR", "Iran", 32.4, 53.7),
    ("Saudi Arabia|Saudi", "SA", "Saudi Arabia", 23.9, 45.1),
    ("United Arab Emirates|UAE|Dubai", "AE", "UAE", 23.4, 53.8),
    ("India|Indian|Mumbai|Delhi|Bengaluru", "IN", "India", 20.6, 79.0),
    ("Pakistan|Pakistani", "PK", "Pakistan", 30.4, 69.3),
    ("China|Chinese|Beijing", "CN", "China", 35.9, 104.2),
    ("Hong Kong", "HK", "Hong Kong", 22.3, 114.2),
    ("Taiwan|Taiwanese", "TW", "Taiwan", 23.7, 121.0),
    ("Japan|Japanese|Tokyo", "JP", "Japan", 36.2, 138.3),
    ("Singapore", "SG", "Singapore", 1.35, 103.8),
    ("Malaysia|Malaysian", "MY", "Malaysia", 4.2, 102.0),
    ("Indonesia|Indonesian", "ID", "Indonesia", -0.8, 113.9),
    ("Philippines|Philippine|Filipino", "PH", "Philippines", 12.9, 121.8),
    ("Vietnam|Vietnamese", "VN", "Vietnam", 14.1, 108.3),
    ("Thailand|Thai", "TH", "Thailand", 15.9, 100.9),
    ("Brazil|Brazilian", "BR", "Brazil", -14.2, -51.9),
    ("Mexico|Mexican", "MX", "Mexico", 23.6, -102.6),
    ("Argentina|Argentine", "AR", "Argentina", -38.4, -63.6),
    ("Chile|Chilean", "CL", "Chile", -35.7, -71.5),
    ("Colombia|Colombian", "CO", "Colombia", 4.6, -74.3),
    ("Peru|Peruvian", "PE", "Peru", -9.2, -75.0),
    ("South Africa|South African", "ZA", "South Africa", -30.6, 22.9),
    ("Nigeria|Nigerian", "NG", "Nigeria", 9.1, 8.7),
    ("Kenya|Kenyan", "KE", "Kenya", -0.0, 37.9),
    ("Egypt|Egyptian", "EG", "Egypt", 26.8, 30.8),
]
COUNTRY_RES = [(re.compile(r"(?<![A-Za-z])(?:%s)(?![A-Za-z])" % pat), code, label, lat, lon) for pat, code, label, lat, lon in COUNTRIES]


def fetch(url, accept="*/*"):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return r.read()


def clean(text, limit=220):
    text = html.unescape(re.sub(r"<[^>]+>", " ", text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_date(s):
    if not s:
        return None
    s = s.strip()
    try:
        return parsedate_to_datetime(s)
    except Exception:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
        try:
            d = datetime.strptime(s.replace("Z", "+0000") if fmt.endswith("%z") else s, fmt)
            return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
        except Exception:
            continue
    return None


ATTACKER_AFTER = re.compile(r"^\W*(?:\w+\W+){0,2}?(hackers?|APTs?|state[- ]sponsored|state[- ]backed|threat actors?|spies|cybercriminals?|gang|group|operatives?|intelligence)\b", re.I)


def country_of(text):
    """Best guess at WHERE something was hit. A country named as the attacker
    ("Russian hackers breach Polish utility") is skipped in favour of the victim."""
    hits = []
    for rx, code, label, lat, lon in COUNTRY_RES:
        for m in rx.finditer(text):
            attacker = bool(ATTACKER_AFTER.match(text[m.end():]))
            hits.append((m.start(), attacker, code, label, lat, lon))
    hits.sort()
    for start, attacker, code, label, lat, lon in hits:
        if not attacker:
            return {"cc": code, "country": label, "lat": lat, "lon": lon}
    return None


def category_of(text):
    for cat, rx in CATEGORIES:
        if rx.search(text):
            return cat
    return "db"


def safe_url(u):
    u = (u or "").strip()
    return u if u.startswith("https://") else None


def read_rss(source, url):
    root = ET.fromstring(fetch(url, "application/rss+xml, application/xml"))
    items = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
    out = []
    for it in items[:40]:
        get = lambda tag: (it.findtext(tag) or it.findtext("{http://www.w3.org/2005/Atom}" + tag) or "")
        title = clean(get("title"), 180)
        link = get("link")
        if not link:
            l = it.find("{http://www.w3.org/2005/Atom}link")
            link = l.get("href") if l is not None else ""
        desc = clean(get("description") or get("summary"), 400)
        when = parse_date(get("pubDate") or get("published") or get("updated"))
        link = safe_url(link)
        if not title or not link or not when:
            continue
        if not INCIDENT.search(title) or NOISE.search(title):
            continue
        blob = title + " " + desc
        item = {"title": title, "source": source, "url": link, "time": iso(when), "cat": category_of(blob)}
        c = country_of(title) or country_of(desc)
        if c:
            item.update(c)
        out.append(item)
    return out


def read_hibp():
    data = json.loads(fetch(HIBP_URL, "application/json"))
    data = [b for b in data if b.get("IsVerified") and not b.get("IsSpamList")]
    data.sort(key=lambda b: b.get("AddedDate", ""), reverse=True)
    out = []
    for b in data[:10]:
        out.append({
            "title": clean(b.get("Title"), 80),
            "domain": clean(b.get("Domain"), 80),
            "accounts": int(b.get("PwnCount") or 0),
            "data": [clean(x, 40) for x in (b.get("DataClasses") or [])[:5]],
            "breachDate": b.get("BreachDate"),
            "added": b.get("AddedDate"),
            "url": "https://haveibeenpwned.com/Breach/" + re.sub(r"[^A-Za-z0-9_-]", "", b.get("Name", "")),
        })
    return out


def read_kev():
    data = json.loads(fetch(KEV_URL, "application/json"))
    vulns = sorted(data.get("vulnerabilities", []), key=lambda v: v.get("dateAdded", ""), reverse=True)
    out = []
    for v in vulns[:10]:
        cve = re.sub(r"[^A-Z0-9-]", "", v.get("cveID", ""))
        out.append({
            "cve": cve,
            "vendor": clean(v.get("vendorProject"), 60),
            "product": clean(v.get("product"), 60),
            "name": clean(v.get("vulnerabilityName"), 140),
            "added": v.get("dateAdded"),
            "due": v.get("dueDate"),
            "ransomware": v.get("knownRansomwareCampaignUse") == "Known",
            "url": "https://nvd.nist.gov/vuln/detail/" + cve,
        })
    return out


def main():
    old = {}
    if os.path.exists(OUT):
        try:
            old = json.load(open(OUT, encoding="utf-8"))
        except Exception:
            old = {}

    incidents, errors = [], []
    for source, url in RSS_SOURCES:
        try:
            incidents += read_rss(source, url)
        except Exception as e:
            errors.append(f"{source}: {e.__class__.__name__}")
    # newest first, drop duplicate headlines across outlets
    incidents.sort(key=lambda x: x["time"], reverse=True)
    seen, unique = set(), []
    for it in incidents:
        key = re.sub(r"[^a-z0-9]", "", it["title"].lower())[:60]
        if key in seen:
            continue
        seen.add(key)
        unique.append(it)
    incidents = unique[:30]

    fresh = bool(incidents)   # did any source answer this run? old data doesn't count
    try:
        breaches = read_hibp()
        fresh = True
    except Exception as e:
        breaches, errors = old.get("breaches", []), errors + [f"HIBP: {e.__class__.__name__}"]
    try:
        kev = read_kev()
        fresh = True
    except Exception as e:
        kev, errors = old.get("kev", []), errors + [f"CISA KEV: {e.__class__.__name__}"]

    if not fresh:
        print("All sources failed; keeping previous feed.json", errors, file=sys.stderr)
        return 0
    if not incidents:
        incidents = old.get("incidents", [])

    feed = {
        "updated": iso(datetime.now(timezone.utc)),
        "incidents": incidents,
        "breaches": breaches,
        "kev": kev,
        "sources": [s for s, _ in RSS_SOURCES] + ["Have I Been Pwned", "CISA KEV"],
        "errors": errors,
    }
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(feed, f, ensure_ascii=False, indent=1)
    print(f"wrote {OUT}: {len(incidents)} incidents, {len(breaches)} breaches, {len(kev)} KEV; errors={errors}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
