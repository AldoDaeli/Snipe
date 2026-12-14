"""Gabungkan hasil semua sumber jadi satu skor, vonis, dan saran tindakan."""
import ioc as iocmod

# Sumber yang datanya langsung menandai sesuatu jahat. OTX dianggap sinyal lemah.
STRONG = {"abuseipdb", "virustotal", "urlhaus", "malwarebazaar"}

BAHAYA = 70
CURIGA = 25

LABEL = {
    "berbahaya": "Berbahaya",
    "mencurigakan": "Mencurigakan",
    "aman": "Aman",
    "tidak_diketahui": "Tidak diketahui",
}


def nilai(results):
    """Kembalikan (skor 0-100, vonis)."""
    ok = [r for r in results if r["status"] == "ok"]
    if not ok:
        return 0, "tidak_diketahui"
    strong = [r["score"] for r in ok if r["source"] in STRONG]
    weak = [r["score"] for r in ok if r["source"] not in STRONG]
    score = max(strong, default=0)
    if score < CURIGA and weak:
        score = max(score, min(max(weak), 30))
    if score >= BAHAYA:
        verdict = "berbahaya"
    elif score >= CURIGA:
        verdict = "mencurigakan"
    else:
        verdict = "aman"
    return score, verdict


def status_sumber(score):
    if score >= BAHAYA:
        return "berbahaya"
    if score >= CURIGA:
        return "mencurigakan"
    return "aman"


def ringkasan(results, verdict):
    ok = [r for r in results if r["status"] == "ok"]
    flagged = [r for r in ok if r["score"] >= CURIGA]
    if not ok:
        return "Belum ada sumber yang bisa dicek. Isi API key di file .env dulu."
    teks = f"{len(flagged)} dari {len(ok)} sumber menandai indikator ini."
    if verdict == "berbahaya":
        teks += " Sebaiknya diblokir."
    elif verdict == "mencurigakan":
        teks += " Pantau dan cek lognya."
    else:
        teks += " Belum ada temuan, tapi tetap waspada."
    return teks


def langkah(ioc_type, value, verdict):
    """Saran tindakan dan contoh perintah. value sudah tervalidasi oleh ioc.detect."""
    if verdict in ("aman", "tidak_diketahui"):
        return {
            "langkah": [
                "Belum ada tindakan wajib.",
                "Kalau indikator ini muncul dari alert, tetap cek konteksnya di log.",
                "Cek ulang beberapa hari lagi, reputasi bisa berubah.",
            ],
            "perintah": None,
        }

    host = iocmod.host_of(ioc_type, value)
    if ioc_type == "ip":
        tool = "ip6tables" if ":" in value else "iptables"
        return {
            "langkah": [
                "Blokir IP ini di firewall atau WAF.",
                "Cari IP ini di log server 7 hari terakhir.",
                "Kalau ada koneksi berhasil, periksa akun dan sesi yang dipakai.",
            ],
            "perintah": f"sudo {tool} -A INPUT -s {value} -j DROP",
            "cari_log": f"sudo grep -rF '{value}' /var/log/",
        }
    if ioc_type in ("domain", "url"):
        return {
            "langkah": [
                f"Blokir domain {host} di DNS, proxy, atau firewall.",
                "Cari di log proxy atau DNS siapa yang pernah mengaksesnya.",
                "Kalau ada yang mengunduh file dari sini, periksa perangkatnya.",
            ],
            "perintah": f"echo '0.0.0.0 {host}' | sudo tee -a /etc/hosts",
            "cari_log": f"sudo grep -rF '{host}' /var/log/",
        }
    # hash
    algo = iocmod.hash_kind(value)
    return {
        "langkah": [
            "Cari file dengan hash ini di server dan laptop.",
            "Kalau ketemu, isolasi perangkatnya dan hapus filenya.",
            "Tambahkan hash ke daftar blokir antivirus atau EDR.",
        ],
        "perintah": f"sudo find / -type f -size -50M -exec {algo}sum {{}} + 2>/dev/null | grep -i {value}",
        "cari_log": None,
    }
