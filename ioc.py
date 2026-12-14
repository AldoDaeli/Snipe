"""Deteksi dan normalisasi IOC (IP, domain, URL, hash)."""
import ipaddress
import re
from urllib.parse import urlsplit

HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
HEX_RE = re.compile(r"^[a-f0-9]+$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
MAX_LEN = 2048


class IOCError(ValueError):
    """Input bukan IOC yang dikenali."""


def refang(raw: str) -> str:
    """Ubah IOC yang di-defang (hxxp, [.]) kembali ke bentuk asli."""
    s = raw.strip()
    s = re.sub(r"^hxxp", "http", s, flags=re.IGNORECASE)
    for a, b in (("[.]", "."), ("(.)", "."), ("{.}", "."), ("[:]", ":"), ("[://]", "://")):
        s = s.replace(a, b)
    return s


def detect(raw: str) -> tuple[str, str]:
    """Kembalikan (jenis, nilai). Jenis: ip, domain, url, hash."""
    if not raw or not raw.strip():
        raise IOCError("Isi dulu IP, domain, URL, atau hash.")
    if len(raw) > MAX_LEN:
        raise IOCError("Input terlalu panjang.")

    s = refang(raw)
    if any(c.isspace() for c in s):
        raise IOCError("Satu IOC saja, tanpa spasi.")

    # IP
    try:
        ip = ipaddress.ip_address(s.strip("[]"))
        return "ip", str(ip)
    except ValueError:
        pass

    # Hash
    low = s.lower()
    if len(low) in HASH_TYPES and HEX_RE.match(low):
        return "hash", low

    # URL
    if re.match(r"^[a-z][a-z0-9+.-]*://", low):
        parts = urlsplit(s)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise IOCError("URL harus diawali http:// atau https://.")
        return "url", s

    # Domain
    dom = low.rstrip(".")
    if DOMAIN_RE.match(dom):
        return "domain", dom

    raise IOCError("Format tidak dikenali. Contoh: 8.8.8.8, example.com, https://example.com/a, atau hash SHA256.")


def hash_kind(value: str) -> str:
    return HASH_TYPES.get(len(value), "hash")


def is_private_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    return not ip.is_global


def host_of(ioc_type: str, value: str) -> str | None:
    """Host (domain atau IP) dari sebuah IOC, untuk sumber yang mencari per host."""
    if ioc_type in ("ip", "domain"):
        return value
    if ioc_type == "url":
        return urlsplit(value).hostname
    return None


def defang(value: str) -> str:
    """Versi aman untuk ditampilkan: tidak bisa diklik tidak sengaja."""
    return re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE).replace(".", "[.]")
