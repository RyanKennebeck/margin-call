#!/usr/bin/env python3
"""
Margin Call — Operational Contagion (Tier 4) cyber data fetcher.

Runs AFTER fetch_data.py in the daily GitHub Action. Pulls live cyber
signals that bear on the finance thesis — the moment balance-sheet stress
shows up as a security event — and writes them into the same data.json.

Decoupled from fetch_data.py on purpose: if a cyber endpoint changes or
goes down, the finance board keeps working untouched.

Live sources (all free, no key except an SEC User-Agent):
  • CISA Known Exploited Vulnerabilities catalog  (JSON, no auth)
  • SEC EDGAR full-text search, 8-K Item 1.05       (JSON, UA header required)
  • ransomware.live recent victims                  (JSON; may need a free key
                                                     if the public endpoint has moved)

Env:
  SEC_UA     — required by the SEC, e.g. "Margin Call monitor you@email.com"
  NTFY_TOPIC — optional; reuses the same push topic as fetch_data.py
"""

import json
import os
import urllib.request
from datetime import datetime, timedelta, timezone

HERE      = os.path.dirname(__file__)
DATA_FILE = os.path.join(HERE, "..", "data.json")

SEC_UA     = os.environ.get("SEC_UA", "Margin Call monitor set-SEC_UA@example.com")
NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "")

# ── indicator definitions ────────────────────────────────────────────────
# fetcher: name of the live-fetch function, or None for manual rows.
CYBER = {
    "cisa_kev_additions": {
        "name": "Actively-Exploited Vulns (CISA KEV, 30d)",
        "fetcher": "cisa_kev", "window_days": 30, "unit": "CVEs",
        "description": "Flaws that attackers are actively using, newly added to CISA's "
                       "catalog over the last 30 days. A bank that is cutting costs and "
                       "putting off maintenance gets to these last.",
        "tier": 4, "tier_label": "Operational Contagion",
        "direction": "higher_is_worse",
        "thresholds": {"safe": 15, "watch": 25, "danger": 40, "critical": 60},
        "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    },
    "sec_cyber_8k": {
        "name": "SEC Material Cyber-Incident Filings (90d)",
        "fetcher": "sec_8k", "window_days": 90, "unit": "filings",
        "description": "Material cybersecurity incidents that public companies had to "
                       "report to the SEC on an 8-K over the last 90 days. These are the "
                       "breaches big enough to move a stock.",
        "tier": 4, "tier_label": "Operational Contagion",
        "direction": "higher_is_worse",
        "thresholds": {"safe": 12, "watch": 20, "danger": 30, "critical": 45},
        "source_url": "https://efts.sec.gov/LATEST/search-index?q=%22Material+Cybersecurity+Incidents%22&forms=8-K",
    },
    "fs_ransomware_victims": {
        "name": "Financial-Sector Ransomware Victims (90d)",
        "fetcher": "ransomware_fs", "window_days": 90, "unit": "orgs",
        "description": "Banks, insurers, and financial firms newly named on ransomware "
                       "leak sites in the last 90 days. A distracted, cash-strapped firm "
                       "is an easier target.",
        "tier": 4, "tier_label": "Operational Contagion",
        "direction": "higher_is_worse",
        "thresholds": {"safe": 10, "watch": 20, "danger": 35, "critical": 50},
        "source_url": "https://www.ransomware.live/recentvictims",
    },

    # ── manual rows (quarterly human update; preserved, never overwritten) ──
    "fs_breach_disclosures": {
        "name": "Financial-sector breach disclosures (90d)",
        "fetcher": None, "unit": "filings",
        "description": "Breach and ransomware notices filed by banks and their "
                       "vendors with state AGs over the trailing 90 days.",
        "tier": 4, "tier_label": "Operational Contagion",
        "direction": "higher_is_worse",
        "thresholds": {"safe": 15, "watch": 30, "danger": 50, "critical": 75},
        "source_url": "https://oag.ca.gov/privacy/databreach/list",
        "manual_instructions": "Count financial-sector entries across the CA / WA / ME "
                               "AG and HHS breach registries for the last 90 days.",
        "manual_source": "https://oag.ca.gov/privacy/databreach/list",
        "update_frequency_days": 90,
    },
    "core_provider_outages": {
        "name": "Core-provider & regional-bank outages (90d)",
        "fetcher": None, "unit": "outages",
        "description": "Serious IT outages at the big core banking providers (FIS, "
                       "Fiserv, Jack Henry) and the regionals we watch. When banks stop "
                       "modernizing, it shows up here first.",
        "tier": 4, "tier_label": "Operational Contagion",
        "direction": "higher_is_worse",
        "thresholds": {"safe": 2, "watch": 4, "danger": 7, "critical": 10},
        "source_url": "https://downdetector.com",
        "manual_instructions": "Count reported material outages at core providers and "
                               "watched regionals over 90 days from status pages / press.",
        "manual_source": "https://downdetector.com",
        "update_frequency_days": 90,
    },
    "forced_consolidations": {
        "name": "Distressed bank consolidations (YTD)",
        "fetcher": None, "unit": "deals",
        "description": "Forced or assisted mergers of U.S. banks this year. Every one "
                       "jams two security setups together into a bigger attack surface, "
                       "right when everyone is distracted.",
        "tier": 4, "tier_label": "Operational Contagion",
        "direction": "higher_is_worse",
        "thresholds": {"safe": 2, "watch": 5, "danger": 10, "critical": 20},
        "source_url": "https://www.fdic.gov/bank-failures/failed-bank-list",
        "manual_instructions": "Count assisted or distressed bank mergers and failures "
                               "YTD from the FDIC failed-bank list and M&A press.",
        "manual_source": "https://www.fdic.gov/bank-failures/failed-bank-list",
        "update_frequency_days": 90,
    },
}

# ── helpers ──────────────────────────────────────────────────────────────
def http_get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": SEC_UA})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read().decode("utf-8")

def _d(s):
    """Parse a date/datetime string to a date, forgivingly."""
    if not s:
        return None
    s = str(s).strip().replace("Z", "")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(s[:len(fmt)+2].strip(), fmt).date()
        except ValueError:
            continue
    return None

def cutoff(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).date()

# ── live fetchers ────────────────────────────────────────────────────────
def cisa_kev(window_days):
    cat = json.loads(http_get(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"))
    c = cutoff(window_days)
    recent = [v for v in cat.get("vulnerabilities", [])
              if (_d(v.get("dateAdded")) and _d(v["dateAdded"]) >= c)]
    ransom = sum(1 for v in recent
                 if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known")
    return {"value": len(recent), "date": cat.get("dateReleased"),
            "detail": {"catalog_total": cat.get("count"), "ransomware_linked": ransom}}

def sec_8k(window_days):
    end = datetime.now(timezone.utc).date()
    start = end - timedelta(days=window_days)
    url = ('https://efts.sec.gov/LATEST/search-index?'
           'q=%22Material+Cybersecurity+Incidents%22&forms=8-K'
           f'&startdt={start.isoformat()}&enddt={end.isoformat()}')
    d = json.loads(http_get(url, headers={"User-Agent": SEC_UA}))
    total = d.get("hits", {}).get("total", {}).get("value")
    return {"value": int(total) if total is not None else None, "date": end.isoformat()}

def ransomware_fs(window_days):
    arr = json.loads(http_get("https://api.ransomware.live/recentvictims"))
    if isinstance(arr, dict):                      # some versions wrap in {"data":[...]}
        arr = arr.get("data") or arr.get("victims") or []
    c = cutoff(window_days)
    kw = ("financ", "bank", "insur", "capital", "credit union",
          "fintech", "asset manage", "broker", "wealth", "lending")
    def is_fin(v):
        s = f"{v.get('activity','')} {v.get('sector','')}".lower()
        return any(k in s for k in kw)
    def disc(v):
        return v.get("discovered") or v.get("published") or v.get("attackdate")
    recent = [v for v in arr if is_fin(v) and (_d(disc(v)) and _d(disc(v)) >= c)]
    return {"value": len(recent), "date": datetime.now(timezone.utc).date().isoformat()}

FETCHERS = {"cisa_kev": cisa_kev, "sec_8k": sec_8k, "ransomware_fs": ransomware_fs}

# ── threshold eval (all cyber indicators are higher_is_worse) ─────────────
def status_for(ind, value):
    if value is None:
        return "unknown"
    t = ind["thresholds"]
    if value >= t["critical"]: return "critical"
    if value >= t["danger"]:   return "danger"
    if value >= t["watch"]:    return "watch"
    return "safe"

def ntfy(title, message, priority="default"):
    if not NTFY_TOPIC:
        print(f"[ntfy skip] {title} — {message}")
        return
    body = json.dumps({"topic": NTFY_TOPIC, "title": title,
                       "message": message, "priority": priority}).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(
            "https://ntfy.sh", data=body,
            headers={"Content-Type": "application/json"}, method="POST"), timeout=10)
    except Exception as e:
        print(f"[ntfy error] {e}")

# ── main ─────────────────────────────────────────────────────────────────
def main():
    with open(DATA_FILE) as f:
        data = json.load(f)
    data.setdefault("indicators", {})
    now = datetime.now(timezone.utc).isoformat()

    for key, ind in CYBER.items():
        existing = data["indicators"].get(key, {})

        if ind["fetcher"] is None:
            # Manual row — create scaffold once, otherwise preserve the human value.
            if key not in data["indicators"]:
                data["indicators"][key] = {
                    "value": None, "status": "unknown", "manual": True,
                    "last_updated": None, "unit": ind["unit"], "name": ind["name"],
                    "description": ind["description"], "tier": ind["tier"],
                    "tier_label": ind["tier_label"], "source_url": ind["source_url"],
                    "thresholds": ind["thresholds"], "direction": ind["direction"],
                    "manual_instructions": ind.get("manual_instructions", ""),
                    "manual_source": ind.get("manual_source", ""),
                }
            else:
                v = existing.get("value")
                if v is not None:
                    existing["status"] = status_for(ind, v)
            print(f"  · {ind['name']}: manual, preserved")
            continue

        # Live fetch — never let one bad endpoint wipe the row.
        prev = existing.get("value")
        try:
            res = FETCHERS[ind["fetcher"]](ind["window_days"])
            val = res.get("value")
        except Exception as e:
            print(f"  · {ind['name']}: fetch failed ({e}) — keeping last value")
            if key in data["indicators"]:
                data["indicators"][key]["fetch_error"] = str(e)
            continue

        st = status_for(ind, val)
        row = {
            "value": val, "previous_value": prev, "status": st, "manual": False,
            "last_updated": now, "date": res.get("date"), "unit": ind["unit"],
            "name": ind["name"], "description": ind["description"],
            "tier": ind["tier"], "tier_label": ind["tier_label"],
            "source_url": ind["source_url"], "thresholds": ind["thresholds"],
            "direction": ind["direction"],
        }
        if res.get("detail"):
            row["detail"] = res["detail"]
        data["indicators"][key] = row
        print(f"  · {ind['name']}: {val} {ind['unit']} → {st.upper()}")

        if st in ("danger", "critical"):
            ntfy(f"{'🚨' if st=='critical' else '⚠️'} {st.upper()}: {ind['name']}",
                 f"{val} {ind['unit']} — {ind['description']}",
                 priority="urgent" if st == "critical" else "high")

    data["meta"] = data.get("meta", {})
    data["meta"]["total_indicators"] = len(data["indicators"])
    data["meta"]["cyber_indicators"] = len(CYBER)
    data["last_updated"] = now

    with open(DATA_FILE, "w") as f:
        json.dump(data, f, indent=2)
    print(f"✅ Cyber tier updated — {len(CYBER)} indicators, "
          f"{len(data['indicators'])} total.")

if __name__ == "__main__":
    main()
