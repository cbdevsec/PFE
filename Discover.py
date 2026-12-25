import csv, json

FIELDS = {
    "wazuh": {"agent.name": "HOST", "predecoder.hostname": "HOST",
              "data.srcuser": "USER", "data.dstuser": "USER",
              "data.win.eventdata.targetUserName": "USER"},
    "zabbix": {"hosts": "HOST"},
}
SKIP = {"root", "admin", "administrator", "system", "guest"}
found = {}

def add(value, kind):
    text = str(value).strip()
    short = text.split("\\")[-1].rstrip("$")
    if kind == "HOST" and not short.replace(".", "").isdigit():
        short = short.split(".")[0]
    for variant in (text, short):
        if len(variant) >= 3 and variant.lower() not in SKIP:
            found[variant.lower()] = (variant, kind, short.lower())

for source, fields in FIELDS.items():
    with open(f"raw/{source}.jsonl", encoding="utf-8", errors="replace") as f:
        for line in f:
            record = json.loads(line)
            for path, kind in fields.items():
                value = record
                for part in path.split("."):
                    value = value.get(part) if isinstance(value, dict) else None
                if isinstance(value, list):
                    for host in value:
                        add(host["host"], kind)
                elif value:
                    add(value, kind)

with open("known_candidates.csv", "w", newline="", encoding="utf-8") as f:
    csv.writer(f).writerows(sorted(found.values()))
print(len(found), "candidates")
