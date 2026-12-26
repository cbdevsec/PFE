import csv, hashlib, hmac, ipaddress, os, re

KEY = os.environ["ANON_KEY"].encode()
KNOWN = {}  

def token(kind, value):
    digest = hmac.new(KEY, str(value).lower().encode(), hashlib.sha256).hexdigest()
    return f"{kind}_{digest[:12]}"

def load_known(path):
    with open(path, encoding="utf-8-sig") as f:
        for row in csv.reader(f):
            if row:
                text, kind, canonical = (x.strip() for x in row)
                KNOWN[text.lower()] = (kind, canonical)

def entity(value, kind):
    kind, canonical = KNOWN.get(str(value).lower(), (kind, value))
    return token(kind, canonical)

def ip_token(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return token("IP", value)
    prefix = 24 if ip.version == 4 else 64
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return f"{token('NET', net)}.{token('IP', ip)}"

PATTERNS = [
    ("KEYBLOCK", r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"),
    ("SECRET", r"(?i)(?:password|passwd|pwd|token|secret|api_key|mot de passe)\s*[=:]\s*\S+"),
    ("EMAIL", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
    ("MAC", r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
    ("IP", r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    ("PHONE", r"(?<![\w+])(?:\+\d{1,3}|0)(?:[ .-]?\d){8,11}(?!\w)"),
]

def scrub(text):
    for kind, rx in PATTERNS:
        def repl(m, kind=kind):
            return ip_token(m[0]) if kind == "IP" else token(kind, m[0])
        text = re.sub(rx, repl, text, flags=re.S)
    if KNOWN:
        names = "|".join(re.escape(n) for n in sorted(KNOWN, key=len, reverse=True))
        text = re.sub(rf"(?<!\w)(?:{names})(?!\w)",
                      lambda m: entity(m[0], "NAME"), text, flags=re.I)
    return text
