import collections, json

def walk(obj, prefix=""):
    for k, v in obj.items():
        if isinstance(v, dict):
            yield from walk(v, prefix + k + ".")
        else:
            yield prefix + k, v

for source in ("wazuh", "zabbix", "glpi"):
    count, example, total = collections.Counter(), {}, 0
    with open(f"raw/{source}.jsonl", encoding="utf-8", errors="replace") as f:
        for line in f:
            total += 1
            for path, v in walk(json.loads(line)):
                if v not in (None, "", []):
                    count[path] += 1
                    example.setdefault(path, str(v)[:60])
    print(f"\n== {source}: {total} records")
    for path, n in count.most_common():
        print(f"{path:45} {n:7}  {example[path]}")
