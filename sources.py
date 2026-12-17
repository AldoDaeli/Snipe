"""Klien API threat intel. Setiap fungsi mengembalikan dict hasil yang seragam."""
import base64
import os
from concurrent.futures import ThreadPoolExecutor

import requests

TIMEOUT = 12
UA = {"User-Agent": "SNIPE-threat-intel/1.0"}

NAMES = {
    "abuseipdb": "AbuseIPDB",
    "virustotal": "VirusTotal",
    "otx": "AlienVault OTX",
    "urlhaus": "URLhaus",
    "malwarebazaar": "MalwareBazaar",
}

# Sumber yang dipakai untuk tiap jenis IOC
PLAN = {
    "ip": ["abuseipdb", "virustotal", "otx", "urlhaus"],
    "domain": ["virustotal", "otx", "urlhaus"],
    "url": ["virustotal", "urlhaus", "otx"],
    "hash": ["virustotal", "malwarebazaar", "otx"],
}


def _key(name):
    return os.getenv(name, "").strip()


def _res(source, status, score=0, detail="", link=None):
    if link and not str(link).startswith("https://"):
        link = None  # hanya tautan https yang aman ditampilkan
    return {
        "source": source,
        "name": NAMES[source],
        "status": status,  # ok | error | skip
        "score": max(0, min(100, int(score))),
        "detail": detail,
        "link": link,
    }


def _err(source, exc):
    if isinstance(exc, requests.Timeout):
        return _res(source, "error", detail="Timeout, sumber lambat merespons")
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        code = exc.response.status_code
        if code in (401, 403):
            return _res(source, "error", detail="API key ditolak, cek lagi key-nya")
        if code == 429:
            return _res(source, "error", detail="Kuota API habis, coba lagi nanti")
        return _res(source, "error", detail=f"Error HTTP {code}")
    return _res(source, "error", detail="Gagal menghubungi sumber")


# ---------- AbuseIPDB (IP) ----------
def abuseipdb(ioc_type, value):
    key = _key("ABUSEIPDB_KEY")
    if not key:
        return _res("abuseipdb", "skip", detail="ABUSEIPDB_KEY belum diisi")
    r = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={**UA, "Key": key, "Accept": "application/json"},
        params={"ipAddress": value, "maxAgeInDays": 90},
        timeout=TIMEOUT,
    )
    r.raise_for_status()
    d = r.json()["data"]
    score = d.get("abuseConfidenceScore", 0)
    reports = d.get("totalReports", 0)
    detail = f"Skor {score}, {reports} laporan dalam 90 hari"
    if d.get("countryCode"):
        detail += f" · {d['countryCode']}"
    if d.get("isp"):
        detail += f" · {d['isp']}"
    return _res("abuseipdb", "ok", score, detail, f"https://www.abuseipdb.com/check/{value}")


# ---------- VirusTotal (semua jenis) ----------
def _vt_path(ioc_type, value):
    if ioc_type == "ip":
        return f"ip_addresses/{value}", f"ip-address/{value}"
    if ioc_type == "domain":
        return f"domains/{value}", f"domain/{value}"
    if ioc_type == "hash":
        return f"files/{value}", f"file/{value}"
    url_id = base64.urlsafe_b64encode(value.encode()).decode().strip("=")
    return f"urls/{url_id}", f"url/{url_id}"


def virustotal(ioc_type, value):
    key = _key("VT_KEY")
    if not key:
        return _res("virustotal", "skip", detail="VT_KEY belum diisi")
    api_path, gui_path = _vt_path(ioc_type, value)
    link = f"https://www.virustotal.com/gui/{gui_path}"
    r = requests.get(
        f"https://www.virustotal.com/api/v3/{api_path}",
        headers={**UA, "x-apikey": key},
        timeout=TIMEOUT,
    )
    if r.status_code == 404:
        return _res("virustotal", "ok", 0, "Belum pernah dilihat VirusTotal", link)
    r.raise_for_status()
    stats = r.json()["data"]["attributes"].get("last_analysis_stats", {})
    mal = stats.get("malicious", 0)
    sus = stats.get("suspicious", 0)
    total = sum(stats.values()) or 0
    score = mal * 12 + sus * 5
    detail = f"{mal} engine menandai berbahaya, {sus} mencurigakan"
    if total:
        detail += f" (dari {total})"
    return _res("virustotal", "ok", score, detail, link)


# ---------- AlienVault OTX ----------
def otx(ioc_type, value):
    key = _key("OTX_KEY")
    if not key:
        return _res("otx", "skip", detail="OTX_KEY belum diisi")
    if ioc_type == "ip":
        section = "IPv6" if ":" in value else "IPv4"
        gui = "ip"
    elif ioc_type == "domain":
        section = "hostname" if value.count(".") > 1 else "domain"
        gui = section
    elif ioc_type == "hash":
        section, gui = "file", "file"
    else:
        section, gui = "url", "url"
    r = requests.get(
        f"https://otx.alienvault.com/api/v1/indicators/{section}/{requests.utils.quote(value, safe='')}/general",
        headers={**UA, "X-OTX-API-KEY": key},
        timeout=TIMEOUT,
    )
    if r.status_code == 404:
        return _res("otx", "ok", 0, "Tidak ada di pulse OTX")
    r.raise_for_status()
    count = r.json().get("pulse_info", {}).get("count", 0)
    # Pulse OTX bisa berisi indikator yang tidak jahat, jadi bobotnya kecil
    score = min(60, count * 10)
    detail = f"Masuk {count} pulse" if count else "Tidak ada di pulse OTX"
    link = f"https://otx.alienvault.com/indicator/{gui}/{requests.utils.quote(value, safe='')}"
    return _res("otx", "ok", score, detail, link)


# ---------- URLhaus (abuse.ch) ----------
def urlhaus(ioc_type, value):
    key = _key("ABUSECH_KEY")
    if not key:
        return _res("urlhaus", "skip", detail="ABUSECH_KEY belum diisi")
    headers = {**UA, "Auth-Key": key}
    if ioc_type == "url":
        r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": value}, headers=headers, timeout=TIMEOUT)
        r.raise_for_status()
        d = r.json()
        if d.get("query_status") != "ok":
            return _res("urlhaus", "ok", 0, "Tidak ada di URLhaus")
        status = d.get("url_status", "unknown")
        score = 100 if status == "online" else 80
        detail = f"Tercatat sebagai {d.get('threat') or 'malware'}, status {status}"
        return _res("urlhaus", "ok", score, detail, d.get("urlhaus_reference"))

    r = requests.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": value}, headers=headers, timeout=TIMEOUT)
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") != "ok":
        return _res("urlhaus", "ok", 0, "Tidak ada di URLhaus")
    count = int(d.get("url_count") or 0)
    online = sum(1 for u in d.get("urls", []) if u.get("url_status") == "online")
    score = 95 if online else (75 if count else 0)
    detail = f"{count} URL malware dari host ini, {online} masih online"
    return _res("urlhaus", "ok", score, detail, d.get("urlhaus_reference"))


# ---------- MalwareBazaar (hash) ----------
def malwarebazaar(ioc_type, value):
    key = _key("ABUSECH_KEY")
    if not key:
        return _res("malwarebazaar", "skip", detail="ABUSECH_KEY belum diisi")
    r = requests.post(
        "https://mb-api.abuse.ch/api/v1/",
        data={"query": "get_info", "hash": value},
        headers={**UA, "Auth-Key": key},
        timeout=TIMEOUT,
    )
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") != "ok" or not d.get("data"):
        return _res("malwarebazaar", "ok", 0, "Tidak ada di MalwareBazaar")
    info = d["data"][0]
    name = info.get("signature") or "malware"
    detail = f"Sampel {name} ({info.get('file_type') or 'file'})"
    return _res("malwarebazaar", "ok", 100, detail, f"https://bazaar.abuse.ch/sample/{info.get('sha256_hash', value)}/")


FUNCS = {
    "abuseipdb": abuseipdb,
    "virustotal": virustotal,
    "otx": otx,
    "urlhaus": urlhaus,
    "malwarebazaar": malwarebazaar,
}


def _safe(name, ioc_type, value):
    try:
        return FUNCS[name](ioc_type, value)
    except Exception as exc:  # satu sumber gagal tidak boleh menggagalkan semuanya
        return _err(name, exc)


def lookup_all(ioc_type, value):
    """Cek semua sumber yang cocok secara paralel."""
    names = PLAN[ioc_type]
    with ThreadPoolExecutor(max_workers=len(names)) as pool:
        return list(pool.map(lambda n: _safe(n, ioc_type, value), names))


def recent_feed(limit=6):
    """Daftar URL malware terbaru dari URLhaus."""
    key = _key("ABUSECH_KEY")
    if not key:
        return []
    try:
        r = requests.get(
            f"https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{int(limit)}/",
            headers={**UA, "Auth-Key": key},
            timeout=5,  # feed cuma pelengkap, jangan bikin halaman Cek lama
        )
        r.raise_for_status()
        items = r.json().get("urls", [])
    except Exception:
        return []
    return [
        {
            "url": u.get("url", ""),
            "threat": u.get("threat") or "malware",
            "tags": u.get("tags") or [],
            "date_added": u.get("date_added"),
        }
        for u in items
    ]
