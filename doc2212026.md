# Anonymising Zabbix, GLPI and Wazuh data for AI training

## 1. What you are building

```
Zabbix ─┐
GLPI  ──┼─> raw/ ──> pipeline.py ──> clean/ ──> leak checks ──> training set
Wazuh ──┘              ▲
                 known.csv + secret key
```

Strictly, this is **pseudonymisation**: whoever holds the key and a list of real names can reverse the tokens by guessing. Treat the output as confidential, and as personal data if your law says so.

### Key ideas

| Idea | Meaning |
|---|---|
| Allow-list | Only the fields you list are kept. Everything else is dropped. |
| Keyed token (HMAC) | `srv-ad01` always becomes the same `HOST_…` value. Without the key it cannot be recomputed. |
| Aliases | `srv-ad01`, `srv-ad01.corp.local` and `SRV-AD01$` get one token, so the three tools still line up. |
| Network-preserving IPs | Addresses in the same /24 share a `NET_…` prefix. |

## 2. Before you start

- [ ] Written approval from the data owner, with the purpose of the model stated
- [ ] Check of the data protection law that applies to you
- [ ] An isolated, encrypted machine with Python 3.9+
- [ ] Read-only accounts for the exports
- [ ] A defined date for deleting the raw exports

## 3. Set up

```bash
mkdir -p anon/raw anon/clean && cd anon
chmod 700 . raw
python3 -m venv venv && source venv/bin/activate
pip install requests
openssl rand -hex 32 > anon.key && chmod 600 anon.key
export ANON_KEY="$(cat anon.key)"
```

Create the key **once**. A new key gives new tokens. Back it up in a password vault, never next to the clean data.

## 4. Export the data

Every file in `raw/` holds one JSON object per line.

### Wazuh

On the Wazuh manager, as root:

```bash
cp /var/ossec/logs/alerts/alerts.json raw/wazuh.jsonl
```

Older alerts are compressed in the year and month subfolders of `/var/ossec/logs/alerts/`.

### Zabbix and GLPI (`export.py`)

```python
import json, os, requests

def save(path, rows):
    with open(path, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

def zabbix():
    r = requests.post(
        os.environ["ZABBIX_URL"],  # https://host/zabbix/api_jsonrpc.php
        headers={"Authorization": "Bearer " + os.environ["ZABBIX_TOKEN"]},
        json={"jsonrpc": "2.0", "method": "event.get", "id": 1, "params": {
            "output": ["eventid", "clock", "name", "severity"],
            "selectHosts": ["host"], "source": 0, "value": 1,
            "sortfield": ["eventid"], "sortorder": "DESC", "limit": 5000}},
        timeout=60)
    r.raise_for_status()
    save("raw/zabbix.jsonl", r.json()["result"])

def glpi():
    base = os.environ["GLPI_URL"]  # https://host/glpi/apirest.php
    s = requests.Session()
    s.headers["App-Token"] = os.environ["GLPI_APP_TOKEN"]
    r = s.get(f"{base}/initSession", timeout=60,
              headers={"Authorization": "user_token " + os.environ["GLPI_USER_TOKEN"]})
    r.raise_for_status()
    s.headers["Session-Token"] = r.json()["session_token"]

    def pages(itemtype):
        start = 0
        while True:
            r = s.get(f"{base}/{itemtype}", params={"range": f"{start}-{start + 99}"}, timeout=60)
            if r.status_code == 400 and "ERROR_RANGE_EXCEED_TOTAL" in r.text:
                return
            r.raise_for_status()
            rows = r.json()
            yield from rows
            if len(rows) < 100:
                return
            start += 100

    solutions = {}
    for x in pages("ITILSolution"):
        if x["itemtype"] == "Ticket":
            solutions[x["items_id"]] = x["content"]
    save("raw/glpi.jsonl", (dict(t, solution=solutions.get(t["id"])) for t in pages("Ticket")))
    s.get(f"{base}/killSession", timeout=60)

zabbix()
glpi()
```

Set the five environment variables, then run `python export.py`. Notes:

- The Bearer header is for recent Zabbix versions (6.4 and later). Older ones pass the token differently.
- This exports the latest 5,000 Zabbix problem events. Adjust `limit` or filter by `time_from` and `time_till`.
- GLPI needs its REST API enabled. The script uses the `apirest.php` API.

## 5. Build the list of known names

`known.csv` has three columns: **text to find, type, canonical name**.

```
srv-ad01,HOST,srv-ad01
srv-ad01.corp.local,HOST,srv-ad01
j.doe,USER,j.doe
Jane Doe,USER,j.doe
Acme Corp,ORG,acme
```

Fill it from your directory, GLPI inventory and Zabbix host list. Include your company name, sites, domains and project names. Avoid very short or common words.

## 6. The anonymiser (`anonymise.py`)

```python
import csv, hashlib, hmac, ipaddress, os, re

KEY = os.environ["ANON_KEY"].encode()
KNOWN = {}  # lowercase text -> (type, canonical)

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
```

## 7. The pipeline (`pipeline.py`)

```python
import html, json, re
from anonymise import load_known, token, entity, ip_token, scrub

load_known("known.csv")

# field -> treatment. Any field not listed is dropped.
RULES = {
    "wazuh": {"timestamp": "keep", "rule.id": "keep", "rule.level": "keep",
              "rule.mitre.id": "keep", "rule.description": "text",
              "agent.name": "HOST", "agent.ip": "IP", "data.srcip": "IP",
              "data.srcuser": "USER", "data.dstuser": "USER", "full_log": "text"},
    "zabbix": {"clock": "keep", "severity": "keep", "name": "text", "hosts": "HOSTS"},
    "glpi": {"date": "keep", "priority": "keep", "status": "keep",
             "itilcategories_id": "keep", "name": "text", "content": "text",
             "solution": "text"},
}

def get(obj, path):
    for part in path.split("."):
        obj = obj.get(part) if isinstance(obj, dict) else None
    return obj

def clean(value, how):
    if how == "keep":
        return value
    if how == "HOSTS":
        return [entity(h["host"], "HOST") for h in value]
    if how == "IP":
        return ip_token(str(value))
    if how == "text":
        plain = re.sub(r"</?[a-zA-Z][^<>@]*>", " ", html.unescape(str(value)))
        return scrub(plain)
    return entity(value, how)

for source, rules in RULES.items():
    seen = set()
    with open(f"raw/{source}.jsonl", encoding="utf-8", errors="replace") as src, \
         open(f"clean/{source}.jsonl", "w", encoding="utf-8") as dst:
        for line in src:
            record = json.loads(line)
            out = {p: clean(get(record, p), how)
                   for p, how in rules.items() if get(record, p) not in (None, "")}
            row = json.dumps(out, ensure_ascii=False, sort_keys=True)
            if row not in seen:
                seen.add(row)
                dst.write(row + "\n")
    print(source, len(seen), "records")
```

Run `python pipeline.py`.

**Windows alerts** keep users and addresses under `data.win.eventdata` (for example `targetUserName` and `ipAddress`). Add the ones you need to `RULES`.

## 8. Check for leaks

```bash
cut -d, -f1 known.csv | grep -iwFf - clean/*.jsonl
grep -E "([0-9]{1,3}\.){3}[0-9]{1,3}" clean/*.jsonl
grep -iE "password|passwd|mot de passe|BEGIN .*KEY|@" clean/*.jsonl
```

Review every hit. No output does **not** prove the data is clean.

Then sample at least 300 random records and read them by hand. Look for unknown names, nicknames, serial numbers, file paths, URLs and descriptions such as "the director's laptop". For each leak, add a name or pattern and run the pipeline again.

For many unknown names in ticket text, add [Microsoft Presidio](https://github.com/microsoft/presidio), configured with a model for each language in your tickets.

## 9. Prepare the training data

Pick one task first:

| Task | Input | Target |
|---|---|---|
| Alert triage | rule description, log | level or analyst verdict |
| Ticket routing | title, content | category |
| Resolution help | title, content | solution |

- Do not leave the answer in the input. For triage, remove `rule.level` from the input if you predict it.
- Split by time: oldest 80% for training, next 10% for validation, newest 10% for testing.
- Remove near-duplicates and balance rare classes in the training part only.
- Train on local infrastructure where possible.
- After training, prompt the model to complete partial records and check that it does not reproduce sensitive strings.

## 10. Final checklist

- [ ] Only needed fields are kept
- [ ] Leak checks run and manual sample reviewed
- [ ] Key, `known.csv` and `raw/` are kept away from the training data
- [ ] Raw exports deleted on the agreed date
- [ ] Version of the rules and dataset recorded
- [ ] Data owner signed off

## Troubleshooting

| Problem | Likely cause |
|---|---|
| `KeyError: 'ANON_KEY'` | Run `export ANON_KEY="$(cat anon.key)"` |
| Same host has two tokens | Add the variant to `known.csv` with the same canonical name |
| Zabbix `KeyError: 'result'` | The API returned an error. Print `r.json()` |
| `JSONDecodeError` | A line is cut off or the file is not one object per line |
| Useful words are replaced | A `known.csv` entry is too common |
