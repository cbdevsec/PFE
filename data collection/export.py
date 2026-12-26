import json, os, requests

def save(path, rows):
    with open(path, "w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

def zabbix():
    r = requests.post(
        os.environ["ZABBIX_URL"],
        headers={"Authorization": "Bearer " + os.environ["ZABBIX_TOKEN"]},
        json={"jsonrpc": "2.0", "method": "event.get", "id": 1, "params": {
            "output": ["eventid", "clock", "name", "severity"],
            "selectHosts": ["host"], "source": 0, "value": 1,
            "sortfield": ["eventid"], "sortorder": "DESC", "limit": 5000}},
        timeout=60)
    r.raise_for_status()
    save("raw/zabbix.jsonl", r.json()["result"])

def glpi():
    base = os.environ["GLPI_URL"]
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
