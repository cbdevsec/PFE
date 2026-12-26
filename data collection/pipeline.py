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
