#!/usr/bin/env python3
"""
Basic web form fuzzer (non-destructive).
- Crawls the page, finds forms, sends payload list, and logs responses showing reflection or errors.
Usage:
  python fuzzer.py https://example.com/login --payloads common_payloads.txt
Notes:
  - Use only on systems you have permission to test.
  - Default payload list includes XSS-like and SQL-like probes but does not attempt exploitation.
"""
import argparse
import requests
from bs4 import BeautifulSoup
import urllib.parse
import time

DEFAULT_PAYLOADS = [
    "' OR '1'='1", "<script>alert(1)</script>", "<img src=x onerror=alert(1)>",
    "../../../../etc/passwd", "'; DROP TABLE users; --", "%3cscript%3ealert(1)%3c/script%3e"
]

def find_forms(html):
    soup = BeautifulSoup(html, "html.parser")
    return soup.find_all("form")

def get_inputs(form):
    inputs = {}
    for inp in form.find_all(["input","textarea","select"]):
        name = inp.get("name")
        if not name: continue
        val = inp.get("value","")
        inputs[name] = val
    return inputs

def fuzz_form(url, form, session, payloads, delay=0.5):
    action = form.get("action") or url
    method = (form.get("method") or "get").lower()
    target = urllib.parse.urljoin(url, action)
    base_inputs = get_inputs(form)
    results = []
    for p in payloads:
        data = {k: p for k in base_inputs.keys()}
        try:
            if method == "get":
                r = session.get(target, params=data, timeout=10)
            else:
                r = session.post(target, data=data, timeout=10)
        except Exception as e:
            results.append((p, "error", str(e)))
            continue
        # detect reflection or error message
        if p.lower() in r.text.lower():
            results.append((p, "reflected", r.status_code))
        elif "error" in r.text.lower() or "exception" in r.text.lower():
            results.append((p, "error_indicator", r.status_code))
        else:
            results.append((p, "no_echo", r.status_code))
        time.sleep(delay)
    return target, results

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("--payloads", help="file with payloads (one per line)")
    args = parser.parse_args()
    session = requests.Session()
    r = session.get(args.url, timeout=10)
    forms = find_forms(r.text)
    payloads = DEFAULT_PAYLOADS
    if args.payloads:
        with open(args.payloads, "r", encoding="utf-8") as fh:
            payloads = [l.strip() for l in fh if l.strip()]
    print(f"Found {len(forms)} forms on {args.url}")
    for form in forms:
        target, res = fuzz_form(args.url, form, session, payloads)
        print("Form target:", target)
        for p, status, info in res:
            print("  ", p[:80].ljust(40), status, info)
        print("-"*40)

if __name__ == "__main__":
    main()
