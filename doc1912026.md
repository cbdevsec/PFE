# Data Collection Guide: Wazuh, Zabbix and GLPI for Machine Learning

A step-by-step guide to **collect, store, clean and shape** data from three sources (Wazuh = security events, Zabbix = performance/availability monitoring, GLPI = asset inventory and tickets) into a dataset ready for **training and testing** a machine learning model.

> Version notes: table and field names below match Wazuh 4.x, Zabbix 6.x/7.x and GLPI 10.x. Always confirm against your own schema (`\d table` in PostgreSQL, `DESCRIBE table;` in MySQL) before running anything.

---

## Table of contents

1. [Big picture and pipeline](#1-big-picture-and-pipeline)
2. [Step 0: Preparation, access and rules](#2-step-0-preparation-access-and-rules)
3. [Step 1: Define the ML problem first](#3-step-1-define-the-ml-problem-first)
4. [Step 2: Environment setup](#4-step-2-environment-setup)
5. [Step 3: Collect from Wazuh](#5-step-3-collect-from-wazuh)
6. [Step 4: Collect from Zabbix](#6-step-4-collect-from-zabbix)
7. [Step 5: Collect from GLPI](#7-step-5-collect-from-glpi)
8. [Step 6: Store the data (raw, staging, curated)](#8-step-6-store-the-data-raw-staging-curated)
9. [Step 7: Clean the data](#9-step-7-clean-the-data)
10. [Step 8: Unify the three sources (entity resolution)](#10-step-8-unify-the-three-sources-entity-resolution)
11. [Step 9: Shape the data for ML](#11-step-9-shape-the-data-for-ml)
12. [Step 10: Labeling](#12-step-10-labeling)
13. [Step 11: Train/validation/test split](#13-step-11-trainvalidationtest-split)
14. [Step 12: Validation checks and documentation](#14-step-12-validation-checks-and-documentation)
15. [Common pitfalls](#15-common-pitfalls)
16. [Final checklist](#16-final-checklist)

---

## 1. Big picture and pipeline

Each tool answers a different question about the same machines:

| Source | Question it answers | Where the data lives | Nature |
|---|---|---|---|
| **Wazuh** | What suspicious/security events happened? | Wazuh **indexer** (OpenSearch/Elasticsearch), plus Wazuh **API** for inventory | Event logs (semi-structured JSON) |
| **Zabbix** | How is the system behaving over time? | Relational DB (PostgreSQL or MySQL/MariaDB) | Time series (metrics) + events |
| **GLPI** | What is this asset and what incidents did it have? | Relational DB (MySQL/MariaDB) | Inventory (slow-changing) + tickets |

```
 Wazuh indexer ──┐
 Zabbix DB ──────┼──► RAW (Parquet, untouched) ──► STAGING (cleaned, typed)
 GLPI DB ────────┘                                      │
                                                        ▼
                                        CURATED (joined, windowed, features + label)
                                                        │
                                                        ▼
                                          train.parquet / val.parquet / test.parquet
```

**Golden rule:** never modify raw data. Every later step must be reproducible from the raw layer by running a script.

---

## 2. Step 0: Preparation, access and rules

Before touching any database:

1. **Get written authorization** from the system owner for the data extraction. Security and monitoring data is sensitive.
2. **Create read-only accounts** for each source. Never use admin/root credentials for extraction.
   - Wazuh indexer: a role with `read` on `wazuh-alerts-*` (and `wazuh-archives-*` only if needed).
   - Zabbix DB: a user with `SELECT` only.
   - GLPI DB: a user with `SELECT` only.
3. **Prefer a replica or a dump** over the production database. Large queries on `history` tables can slow down monitoring.
4. **Run heavy extractions off-peak** (night/weekend) and in time chunks.
5. **Plan anonymization.** Pseudonymize usernames, emails, IPs and ticket free text if the dataset will leave the secure environment (see section 9).
6. **Note the timezone** of each system. Wazuh uses UTC (ISO 8601); Zabbix stores Unix epoch (UTC); GLPI stores local datetime strings. This is the most common source of misaligned data.

Example SQL for read-only users:

```sql
-- MySQL / MariaDB (GLPI, or Zabbix on MySQL)
CREATE USER 'ml_reader'@'%' IDENTIFIED BY 'CHANGE_ME_STRONG';
GRANT SELECT ON glpi.* TO 'ml_reader'@'%';
FLUSH PRIVILEGES;

-- PostgreSQL (Zabbix)
CREATE ROLE ml_reader LOGIN PASSWORD 'CHANGE_ME_STRONG';
GRANT CONNECT ON DATABASE zabbix TO ml_reader;
GRANT USAGE ON SCHEMA public TO ml_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO ml_reader;
```

---

## 3. Step 1: Define the ML problem first

Decide this **before** collecting, because it defines the time range, granularity and label.

| Possible task | Unit of one row | Typical label | Main sources |
|---|---|---|---|
| Anomaly detection (unsupervised) | host + time window | none (or known incidents for evaluation) | Zabbix + Wazuh |
| Incident / failure prediction | host + time window | "incident in next N hours" (0/1) | All three |
| Alert triage (true vs false positive) | one Wazuh alert | analyst verdict / linked ticket | Wazuh + GLPI |
| Asset risk scoring | one asset | compromised / not, or risk level | All three |

Write down these decisions in a `config.yaml`:

```yaml
time_range:
  start: "2026-01-01T00:00:00Z"
  end:   "2026-06-30T23:59:59Z"
window: "1h"            # aggregation window for features
prediction_horizon: "24h"   # only for predictive tasks
entity: "host"          # one host = one entity
timezone_output: "UTC"
```

Collect at least several weeks to months so the data contains **normal behavior and rare events**. If incidents are very rare, plan for class imbalance (section 11).

---

## 4. Step 2: Environment setup

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install pandas pyarrow sqlalchemy psycopg2-binary pymysql requests \
            python-dotenv pyyaml duckdb scikit-learn tqdm urllib3
```

Project structure:

```
ml-dataset/
├── config.yaml
├── .env                  # credentials (never commit!)
├── data/
│   ├── raw/
│   │   ├── wazuh/        # alerts_YYYY-MM-DD.parquet
│   │   ├── zabbix/       # history_*.parquet, events.parquet, items.parquet ...
│   │   └── glpi/         # computers.parquet, tickets.parquet ...
│   ├── staging/
│   └── curated/
├── src/
│   ├── collect_wazuh.py
│   ├── collect_zabbix.py
│   ├── collect_glpi.py
│   ├── clean.py
│   ├── unify.py
│   └── build_features.py
├── docs/
│   └── data_dictionary.md
└── manifest.json         # what was collected, when, row counts, checksums
```

`.env`:

```
WAZUH_INDEXER_URL=https://wazuh-indexer:9200
WAZUH_INDEXER_USER=ml_reader
WAZUH_INDEXER_PASS=...
WAZUH_API_URL=https://wazuh-manager:55000
WAZUH_API_USER=...
WAZUH_API_PASS=...

ZABBIX_DB_URL=postgresql+psycopg2://ml_reader:...@zabbix-db:5432/zabbix
GLPI_DB_URL=mysql+pymysql://ml_reader:...@glpi-db:3306/glpi
```

---

## 5. Step 3: Collect from Wazuh

### 5.1 Understand where Wazuh data is

Wazuh does **not** keep alerts in a classic SQL database. The data you want is in the **Wazuh indexer** (OpenSearch-based):

| Index pattern | Content |
|---|---|
| `wazuh-alerts-4.x-YYYY.MM.DD` | Alerts (events that matched a rule). **Start here.** |
| `wazuh-archives-4.x-*` | All events (only if archiving is enabled; very large) |
| `wazuh-monitoring-*` | Agent connection status over time (version dependent) |

Asset/inventory data (installed packages, OS, ports, processes) comes from the **Wazuh API** (syscollector endpoints), not from the indexer alerts.

### 5.2 Important alert fields

| Field | Meaning | Use in ML |
|---|---|---|
| `@timestamp` / `timestamp` | Event time (UTC) | Time axis |
| `agent.id`, `agent.name`, `agent.ip` | Source host | Join key |
| `rule.id`, `rule.level` (0-15), `rule.description` | Triggered rule and severity | Core features |
| `rule.groups` | Categories (`authentication_failed`, `syscheck`...) | Category counts |
| `rule.mitre.id`, `rule.mitre.tactic` | MITRE ATT&CK mapping | Threat features |
| `rule.firedtimes` | How many times the rule fired | Frequency |
| `data.srcip`, `data.dstuser`, `data.srcuser` | Network/user info (varies per decoder) | Entity features (pseudonymize) |
| `syscheck.path`, `syscheck.event` | File integrity events | FIM features |
| `location`, `decoder.name` | Log origin | Source type |
| `full_log` | Raw log line | Text features (careful: sensitive) |

Fields under `data.*` differ by decoder, so expect many null columns.

### 5.3 Collect alerts from the indexer (time-chunked, paginated)

Use `search_after` with a sort on `@timestamp` + a tiebreaker. Process **one day at a time** to keep memory and load under control.

```python
# src/collect_wazuh.py
import os, json, time
from datetime import datetime, timedelta, timezone
import requests, pandas as pd
from dotenv import load_dotenv
import urllib3

load_dotenv()
urllib3.disable_warnings()  # Prefer proper CA verification: verify="/path/ca.pem"

URL  = os.environ["WAZUH_INDEXER_URL"]
AUTH = (os.environ["WAZUH_INDEXER_USER"], os.environ["WAZUH_INDEXER_PASS"])
INDEX = "wazuh-alerts-4.x-*"
PAGE = 5000
OUT_DIR = "data/raw/wazuh"
os.makedirs(OUT_DIR, exist_ok=True)

FIELDS = [
    "@timestamp", "agent.id", "agent.name", "agent.ip",
    "rule.id", "rule.level", "rule.description", "rule.groups",
    "rule.firedtimes", "rule.mitre.id", "rule.mitre.tactic",
    "decoder.name", "location", "manager.name",
    "data.srcip", "data.srcuser", "data.dstuser", "data.win.system.eventID",
    "syscheck.path", "syscheck.event", "full_log",
]

def fetch_day(day_start: datetime):
    day_end = day_start + timedelta(days=1)
    body = {
        "size": PAGE,
        "_source": FIELDS,
        "sort": [{"@timestamp": "asc"}, {"_id": "asc"}],
        "query": {"range": {"@timestamp": {
            "gte": day_start.isoformat(), "lt": day_end.isoformat()}}},
    }
    rows, search_after = [], None
    while True:
        if search_after:
            body["search_after"] = search_after
        r = requests.post(f"{URL}/{INDEX}/_search", auth=AUTH, json=body,
                          verify=False, timeout=120)
        r.raise_for_status()
        hits = r.json()["hits"]["hits"]
        if not hits:
            break
        for h in hits:
            doc = h["_source"]
            doc["_id"] = h["_id"]
            rows.append(doc)
        search_after = hits[-1]["sort"]
        time.sleep(0.2)  # be gentle with the cluster
    return rows

def main(start: str, end: str):
    d = datetime.fromisoformat(start).replace(tzinfo=timezone.utc)
    stop = datetime.fromisoformat(end).replace(tzinfo=timezone.utc)
    while d < stop:
        path = f"{OUT_DIR}/alerts_{d:%Y-%m-%d}.parquet"
        if os.path.exists(path):          # resume support
            d += timedelta(days=1); continue
        rows = fetch_day(d)
        if rows:
            df = pd.json_normalize(rows)  # flattens nested JSON: rule.level etc.
            # lists (rule.groups) -> JSON string so Parquet stays simple
            for c in df.columns:
                if df[c].map(lambda x: isinstance(x, list)).any():
                    df[c] = df[c].map(lambda x: json.dumps(x) if isinstance(x, list) else x)
            df.to_parquet(path, index=False)
        print(f"{d:%Y-%m-%d}: {len(rows)} alerts")
        d += timedelta(days=1)

if __name__ == "__main__":
    main("2026-01-01", "2026-07-01")
```

Notes:
- `search_after` is more reliable than deep `from/size` paging, which is capped (default 10,000).
- If the indexer is configured with a different user/port or uses certificates, adapt `verify=` and `AUTH`.
- A quick sanity check in Dev Tools or curl: `GET wazuh-alerts-4.x-*/_count`.

### 5.4 Collect asset inventory from the Wazuh API (optional but valuable)

```python
# Authenticate and get a JWT
import requests, os
API = os.environ["WAZUH_API_URL"]
tok = requests.post(f"{API}/security/user/authenticate?raw=true",
                    auth=(os.environ["WAZUH_API_USER"], os.environ["WAZUH_API_PASS"]),
                    verify=False).text
H = {"Authorization": f"Bearer {tok}"}

# List agents
agents = requests.get(f"{API}/agents?limit=500&select=id,name,ip,os.name,os.version,status,version,group,dateAdd,lastKeepAlive",
                      headers=H, verify=False).json()["data"]["affected_items"]

# Per agent: installed packages, OS, hardware, open ports
for a in agents:
    pk = requests.get(f"{API}/syscollector/{a['id']}/packages?limit=1000", headers=H, verify=False).json()
    # Also: /syscollector/{id}/os, /hardware, /ports, /processes, /netiface
    # Paginate with offset if total_affected_items > limit
```

Also collect **vulnerability** and **SCA (configuration assessment)** data if available in your version (`/vulnerability/{agent_id}` in older 4.x, `/sca/{agent_id}` for compliance scores). These give strong static features (number of critical vulnerabilities, SCA pass %).

---

## 6. Step 4: Collect from Zabbix

### 6.1 Understand the schema

| Table | Content |
|---|---|
| `hosts` | Hosts (`hostid`, `host`, `name`, `status`, `flags`) |
| `hstgrp`, `hosts_groups` | Host groups |
| `interface` | IP/DNS of hosts (`hostid`, `ip`, `dns`) |
| `items` | Metric definitions (`itemid`, `hostid`, `name`, `key_`, `value_type`, `units`, `delay`) |
| `history` | Raw **float** values (`itemid`, `clock`, `value`, `ns`) |
| `history_uint` | Raw **integer** values |
| `history_str`, `history_text`, `history_log` | Text values / logs |
| `trends`, `trends_uint` | **Hourly** aggregates (`num`, `value_min`, `value_avg`, `value_max`) |
| `triggers`, `functions` | Alert rules and which item they use |
| `events` | Event log (`source`, `object`, `objectid`, `clock`, `value`, `severity`, `name`) |
| `problems` | Problems with `clock` (start) and `r_clock` (resolved) |

`items.value_type`: `0` = float, `1` = character, `2` = log, `3` = unsigned integer, `4` = text.

`clock` is **Unix epoch in UTC** (seconds).

### 6.2 Decide which items matter

Do not export every item. Pick 10-30 relevant metrics. Explore first:

```sql
-- Hosts you actually monitor (status 0 = enabled, flags 0 = regular host, not template/discovered prototype)
SELECT hostid, host, name, status
FROM hosts
WHERE status = 0 AND flags = 0;

-- Most common item keys across hosts
SELECT key_, value_type, units, COUNT(*) AS n_hosts
FROM items i
JOIN hosts h ON h.hostid = i.hostid
WHERE h.status = 0 AND h.flags = 0 AND i.status = 0
GROUP BY key_, value_type, units
ORDER BY n_hosts DESC
LIMIT 100;
```

Good starting metrics (key names depend on your templates):

| Category | Example item keys |
|---|---|
| CPU | `system.cpu.util`, `system.cpu.load[all,avg1]`, `system.cpu.switches` |
| Memory | `vm.memory.utilization` (or `vm.memory.size[available]`), `system.swap.size[,pfree]` |
| Disk | `vfs.fs.size[/,pused]`, `vfs.dev.read.await`, `vfs.dev.write.await` |
| Network | `net.if.in[eth0]`, `net.if.out[eth0]`, `net.if.in[eth0,errors]` |
| Availability | `agent.ping`, `icmpping`, `icmppingsec` |
| Processes | `proc.num[]`, `system.uptime` |
| SNMP/OT devices | Interface counters, temperature, status OIDs |

### 6.3 Extract the item catalogue and selected history

```sql
-- 1) Item catalogue (export to data/raw/zabbix/items.parquet)
SELECT i.itemid, i.hostid, h.host, h.name AS host_name, i.name AS item_name,
       i.key_, i.value_type, i.units, i.delay
FROM items i
JOIN hosts h ON h.hostid = i.hostid
WHERE h.status = 0 AND h.flags = 0 AND i.status = 0
  AND (i.key_ LIKE 'system.cpu.util%'
    OR i.key_ LIKE 'vm.memory.%'
    OR i.key_ LIKE 'vfs.fs.size[%,pused]'
    OR i.key_ LIKE 'net.if.%'
    OR i.key_ IN ('agent.ping','icmpping','system.uptime'));
```

```sql
-- 2) Hostname/IP mapping (needed to join with Wazuh/GLPI)
SELECT h.hostid, h.host, h.name, hi.ip, hi.dns
FROM hosts h
LEFT JOIN interface hi ON hi.hostid = h.hostid AND hi.main = 1
WHERE h.status = 0 AND h.flags = 0;
```

```sql
-- 3) Events / problems (labels for incidents!)
SELECT p.eventid, p.objectid AS triggerid, p.clock AS start_clock,
       p.r_clock AS end_clock, p.name, p.severity, p.acknowledged
FROM problems p
WHERE p.source = 0 AND p.object = 0
  AND p.clock BETWEEN EXTRACT(EPOCH FROM TIMESTAMP '2026-01-01') AND EXTRACT(EPOCH FROM TIMESTAMP '2026-07-01');
-- MySQL equivalent: UNIX_TIMESTAMP('2026-01-01')
```

```sql
-- 4) History for ONE value type and ONE time chunk (loop over days/itemid batches in Python)
SELECT itemid, clock, value
FROM history            -- or history_uint for integer items
WHERE itemid IN (:itemids)
  AND clock >= :t0 AND clock < :t1
ORDER BY itemid, clock;
```

### 6.4 Python extraction loop (chunked)

```python
# src/collect_zabbix.py
import os, pandas as pd
from sqlalchemy import create_engine, text
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
load_dotenv()
eng = create_engine(os.environ["ZABBIX_DB_URL"])
OUT = "data/raw/zabbix"; os.makedirs(OUT, exist_ok=True)

items = pd.read_sql(open("sql/zabbix_items.sql").read(), eng)
items.to_parquet(f"{OUT}/items.parquet", index=False)

def ids_for(value_type):
    return items.loc[items.value_type == value_type, "itemid"].tolist()

def export_history(table, itemids, start, end, batch=200):
    d = start
    while d < end:
        t0, t1 = int(d.timestamp()), int((d + timedelta(days=1)).timestamp())
        path = f"{OUT}/{table}_{d:%Y-%m-%d}.parquet"
        if os.path.exists(path):
            d += timedelta(days=1); continue
        frames = []
        for i in range(0, len(itemids), batch):
            ids = itemids[i:i+batch]
            q = text(f"SELECT itemid, clock, value FROM {table} "
                     f"WHERE itemid IN :ids AND clock >= :t0 AND clock < :t1")
            q = q.bindparams(__import__('sqlalchemy').bindparam("ids", expanding=True))
            frames.append(pd.read_sql(q, eng, params={"ids": ids, "t0": t0, "t1": t1}))
        df = pd.concat(frames, ignore_index=True)
        df["ts"] = pd.to_datetime(df["clock"], unit="s", utc=True)
        df.to_parquet(path, index=False)
        print(table, d.date(), len(df))
        d += timedelta(days=1)

start = datetime(2026, 1, 1, tzinfo=timezone.utc)
end   = datetime(2026, 7, 1, tzinfo=timezone.utc)
export_history("history",      ids_for(0), start, end)
export_history("history_uint", ids_for(3), start, end)
```

### 6.5 Zabbix-specific traps

- **Housekeeping**: old `history` rows may already be deleted (default retention ~ 90 days for history, 365 days for trends). If you need older data, use `trends`/`trends_uint` (hourly `value_avg/min/max`).
- **Counters** (`net.if.in`, etc.): if the item uses "Delta (speed per second)" in preprocessing, values are already rates; otherwise compute the rate yourself (section 9).
- **Gaps** are normal (host down, network issue). Do not blindly fill them: a gap can itself be a signal.
- **Partitioned/huge DBs**: always filter by `clock` and `itemid`, never `SELECT *`.
- **Alternative**: use the Zabbix API (`history.get`, `trend.get`, `event.get`, `problem.get`) when you have no DB access. It is slower but safer for production.

---

## 7. Step 5: Collect from GLPI

### 7.1 Understand the schema

| Table | Content |
|---|---|
| `glpi_computers` | Computers (name, serial, model, type, manufacturer, location, state, user, dates) |
| `glpi_networkequipments` | Switches, routers, firewalls |
| `glpi_peripherals`, `glpi_printers`, `glpi_phones` | Other asset types |
| `glpi_computertypes`, `glpi_computermodels`, `glpi_manufacturers` | Lookup tables |
| `glpi_locations`, `glpi_states`, `glpi_entities` | Location, lifecycle state, entity |
| `glpi_items_operatingsystems` + `glpi_operatingsystems` (+ `...versions`) | OS per asset |
| `glpi_items_softwareversions`, `glpi_softwareversions`, `glpi_softwares` | Installed software |
| `glpi_networkports`, `glpi_networknames`, `glpi_ipaddresses` | MAC/IP info |
| `glpi_tickets` | Incidents/requests |
| `glpi_items_tickets` | Link between tickets and assets (`itemtype`, `items_id`, `tickets_id`) |
| `glpi_itilcategories` | Ticket categories |
| `glpi_logs` | Change history of items (who changed what, when) |

Always exclude deleted and template rows: `is_deleted = 0 AND is_template = 0`.

### 7.2 Extraction queries

```sql
-- 1) Assets (computers)
SELECT c.id AS asset_id, 'Computer' AS itemtype, c.name, c.serial, c.otherserial AS inventory_no,
       ct.name AS type, cm.name AS model, m.name AS manufacturer,
       l.completename AS location, s.name AS state,
       os.name AS os_name, osv.name AS os_version,
       c.date_creation, c.date_mod
FROM glpi_computers c
LEFT JOIN glpi_computertypes   ct ON ct.id = c.computertypes_id
LEFT JOIN glpi_computermodels  cm ON cm.id = c.computermodels_id
LEFT JOIN glpi_manufacturers   m  ON m.id  = c.manufacturers_id
LEFT JOIN glpi_locations       l  ON l.id  = c.locations_id
LEFT JOIN glpi_states          s  ON s.id  = c.states_id
LEFT JOIN glpi_items_operatingsystems ios
       ON ios.items_id = c.id AND ios.itemtype = 'Computer'
LEFT JOIN glpi_operatingsystems        os  ON os.id  = ios.operatingsystems_id
LEFT JOIN glpi_operatingsystemversions osv ON osv.id = ios.operatingsystemversions_id
WHERE c.is_deleted = 0 AND c.is_template = 0;
```

```sql
-- 2) Network equipment (same idea; adapt joins)
SELECT n.id AS asset_id, 'NetworkEquipment' AS itemtype, n.name, n.serial,
       nm.name AS model, m.name AS manufacturer, l.completename AS location, s.name AS state,
       n.date_creation, n.date_mod
FROM glpi_networkequipments n
LEFT JOIN glpi_networkequipmentmodels nm ON nm.id = n.networkequipmentmodels_id
LEFT JOIN glpi_manufacturers m ON m.id = n.manufacturers_id
LEFT JOIN glpi_locations l ON l.id = n.locations_id
LEFT JOIN glpi_states s ON s.id = n.states_id
WHERE n.is_deleted = 0 AND n.is_template = 0;
```

```sql
-- 3) IP addresses per asset (useful join key to Wazuh/Zabbix)
SELECT np.items_id AS asset_id, np.itemtype, np.mac, ip.name AS ip
FROM glpi_networkports np
JOIN glpi_networknames nn ON nn.items_id = np.id AND nn.itemtype = 'NetworkPort'
JOIN glpi_ipaddresses  ip ON ip.items_id = nn.id AND ip.itemtype = 'NetworkName'
WHERE np.is_deleted = 0 AND ip.is_deleted = 0;
```

```sql
-- 4) Installed software count and list
SELECT isv.items_id AS asset_id, sw.name AS software, sv.name AS version
FROM glpi_items_softwareversions isv
JOIN glpi_softwareversions sv ON sv.id = isv.softwareversions_id
JOIN glpi_softwares sw        ON sw.id = sv.softwares_id
WHERE isv.itemtype = 'Computer' AND isv.is_deleted = 0;
```

```sql
-- 5) Tickets linked to assets (incident history and potential labels)
SELECT t.id AS ticket_id, t.date AS opened_at, t.solvedate, t.closedate,
       t.status, t.urgency, t.impact, t.priority, t.type,
       cat.completename AS category, it.itemtype, it.items_id AS asset_id,
       t.name AS title
       -- , t.content   -- free text: sensitive; include only if you will anonymize
FROM glpi_tickets t
JOIN glpi_items_tickets it ON it.tickets_id = t.id
LEFT JOIN glpi_itilcategories cat ON cat.id = t.itilcategories_id
WHERE t.is_deleted = 0
  AND t.date >= '2026-01-01' AND t.date < '2026-07-01';
```

`t.status`: 1 new, 2 assigned, 3 planned, 4 pending, 5 solved, 6 closed. `type`: 1 incident, 2 request.

### 7.3 GLPI collection script

```python
# src/collect_glpi.py
import os, pandas as pd
from sqlalchemy import create_engine
from dotenv import load_dotenv
load_dotenv()
eng = create_engine(os.environ["GLPI_DB_URL"])
OUT = "data/raw/glpi"; os.makedirs(OUT, exist_ok=True)

queries = {
    "computers":   "sql/glpi_computers.sql",
    "network_eq":  "sql/glpi_network_equipment.sql",
    "ip_addresses":"sql/glpi_ip.sql",
    "software":    "sql/glpi_software.sql",
    "tickets":     "sql/glpi_tickets.sql",
}
for name, path in queries.items():
    df = pd.read_sql(open(path).read(), eng)
    df.to_parquet(f"{OUT}/{name}.parquet", index=False)
    print(name, len(df))
```

### 7.4 GLPI-specific traps

- **Snapshot vs history**: GLPI tables show the *current* state. If you need "what was the OS version in March", use `glpi_logs` or take **periodic snapshots** (e.g., monthly exports) and store them with a `snapshot_date` column.
- **Duplicates**: the same machine can exist twice (manual entry + agent inventory). Deduplicate by serial number.
- **Data quality**: names are typed by humans (`PC-01`, `pc01`, `PC 01`). Normalize before joining.
- **Alternative**: the GLPI REST API (`/apirest.php/Computer`, `/Ticket`) works if you lack DB access. Enable it in Setup > General > API and use an app token + user token.

---

## 8. Step 6: Store the data (raw, staging, curated)

### 8.1 Three layers

| Layer | Content | Format | Rule |
|---|---|---|---|
| **raw** | Exact extraction output | Parquet (one file per source/table/day) | Immutable, never edited |
| **staging** | Cleaned and typed, one table per source | Parquet | Rebuilt from raw by script |
| **curated** | Joined, windowed, features + label | Parquet (+ optional DuckDB/PostgreSQL) | Final ML input |

**Why Parquet?** Columnar, compressed, keeps data types, fast with pandas/DuckDB. CSV loses types and is slow/large.

### 8.2 Querying stored files with DuckDB

```python
import duckdb
con = duckdb.connect("data/ml.duckdb")
con.sql("CREATE OR REPLACE VIEW wazuh_raw AS SELECT * FROM read_parquet('data/raw/wazuh/*.parquet', union_by_name=true)")
con.sql("SELECT rule_level, COUNT(*) FROM wazuh_raw GROUP BY 1 ORDER BY 1").show()
```

(After `json_normalize`, columns have dots such as `rule.level`; rename them to `rule_level` in staging. In DuckDB you can quote them: `"rule.level"`.)

### 8.3 Manifest file

After each extraction, record what you collected so the dataset is traceable:

```python
import json, hashlib, glob, os, datetime
def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1<<20), b""): h.update(chunk)
    return h.hexdigest()

manifest = {"created_at": datetime.datetime.utcnow().isoformat()+"Z", "files": []}
for p in glob.glob("data/raw/**/*.parquet", recursive=True):
    manifest["files"].append({"path": p, "bytes": os.path.getsize(p), "sha256": sha256(p)})
json.dump(manifest, open("manifest.json","w"), indent=2)
```

### 8.4 Security of stored data

- Store on an encrypted disk, restrict permissions (`chmod 700 data/`).
- Keep `.env` and `data/` in `.gitignore`.
- Keep a mapping table (real value to pseudonym) separate and protected, or destroy it if re-identification is not needed.

---

## 9. Step 7: Clean the data

Do cleaning **per source first** (staging), then unify.

### 9.1 Universal rules

1. **Rename columns** to `snake_case` (`rule.level` to `rule_level`).
2. **Parse all timestamps to UTC** timezone-aware datetimes.
3. **Cast types** explicitly (ints, floats, categories, booleans).
4. **Drop exact duplicates** and duplicates by natural key.
5. **Handle missing values** deliberately (see 9.5).
6. **Remove or flag test/noise data** (lab hosts, decommissioned assets, known scanners).
7. **Log every cleaning step** with before/after row counts.

### 9.2 Wazuh cleaning

```python
import pandas as pd, json, glob

df = pd.concat((pd.read_parquet(p) for p in sorted(glob.glob("data/raw/wazuh/alerts_*.parquet"))),
               ignore_index=True)
df.columns = [c.replace(".", "_").replace("@", "") for c in df.columns]

df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
df = df.dropna(subset=["timestamp", "agent_name", "rule_id"])
df = df.drop_duplicates(subset=["_id"])                   # unique doc id
df["rule_level"] = pd.to_numeric(df["rule_level"], errors="coerce").astype("Int8")
df["rule_id"] = df["rule_id"].astype(str)

# Lists stored as JSON strings -> real lists
df["rule_groups"] = df["rule_groups"].map(lambda s: json.loads(s) if isinstance(s, str) else [])

# Normalize host name (used as join key)
df["host_key"] = (df["agent_name"].str.lower().str.strip()
                    .str.replace(r"\..*$", "", regex=True))   # drop domain suffix

# Pseudonymize sensitive fields (example: keyed hash)
import hashlib, os
SALT = os.environ.get("PSEUDO_SALT", "change-me")
def pseudo(x):
    return None if pd.isna(x) else hashlib.sha256((SALT + str(x)).encode()).hexdigest()[:12]
for col in ["data_srcip", "data_srcuser", "data_dstuser"]:
    if col in df: df[col] = df[col].map(pseudo)

df = df.drop(columns=["full_log"], errors="ignore")       # drop raw logs unless you need NLP
df.to_parquet("data/staging/wazuh_alerts.parquet", index=False)
```

Things to check: alert storms (one rule firing 100k times from a misconfiguration) distort counts. Detect with `df.groupby("rule_id").size().sort_values()` and decide to cap, log-transform or exclude.

### 9.3 Zabbix cleaning

```python
import pandas as pd, glob
items = pd.read_parquet("data/raw/zabbix/items.parquet")
hist = pd.concat([pd.read_parquet(p) for p in glob.glob("data/raw/zabbix/history*_*.parquet")],
                 ignore_index=True)

hist["ts"] = pd.to_datetime(hist["clock"], unit="s", utc=True)
hist = hist.drop_duplicates(subset=["itemid", "clock"])
hist = hist.merge(items[["itemid", "host", "key_", "units"]], on="itemid", how="left")
hist["host_key"] = hist["host"].str.lower().str.strip().str.replace(r"\..*$", "", regex=True)
hist["value"] = pd.to_numeric(hist["value"], errors="coerce")

# Sanity rules per metric (examples; adapt!)
rules = {
    "system.cpu.util":      (0, 100),
    "vm.memory.utilization":(0, 100),
}
for k, (lo, hi) in rules.items():
    m = hist["key_"].str.startswith(k)
    hist.loc[m & ((hist["value"] < lo) | (hist["value"] > hi)), "value"] = pd.NA

# Counter-to-rate if the raw item is a cumulative counter
# (skip if the item already has 'Change per second' preprocessing)
def to_rate(g):
    g = g.sort_values("ts")
    dt = g["ts"].diff().dt.total_seconds()
    r = g["value"].diff() / dt
    r[r < 0] = pd.NA                # counter reset (reboot)
    return g.assign(value=r)
is_counter = hist["key_"].str.startswith(("net.if.in", "net.if.out"))
# hist.loc[is_counter] = hist[is_counter].groupby("itemid", group_keys=False).apply(to_rate)

hist.to_parquet("data/staging/zabbix_history.parquet", index=False)
```

Checks: look at the share of missing points per host/item, detect flatlined metrics (constant for weeks, usually a broken collector), and unit consistency (bytes vs bits, % vs ratio).

### 9.4 GLPI cleaning

```python
import pandas as pd
pc = pd.read_parquet("data/raw/glpi/computers.parquet")
pc["host_key"] = (pc["name"].str.lower().str.strip().str.replace(r"\..*$", "", regex=True))
pc["serial"] = pc["serial"].str.strip().str.upper().replace({"": pd.NA, "N/A": pd.NA, "TO BE FILLED BY O.E.M.": pd.NA})
pc = pc.sort_values("date_mod").drop_duplicates(subset="host_key", keep="last")

for c in ["manufacturer", "model", "os_name", "state", "location", "type"]:
    pc[c] = pc[c].fillna("unknown").str.strip().str.lower()

t = pd.read_parquet("data/raw/glpi/tickets.parquet")
for c in ["opened_at", "solvedate", "closedate"]:
    t[c] = pd.to_datetime(t[c], errors="coerce").dt.tz_localize("Africa/Algiers", ambiguous="NaT", nonexistent="NaT").dt.tz_convert("UTC")
# ^ GLPI datetimes are local server time: set YOUR server's timezone here.

pc.to_parquet("data/staging/glpi_assets.parquet", index=False)
t.to_parquet("data/staging/glpi_tickets.parquet", index=False)
```

### 9.5 Missing values: a decision table

| Situation | Action |
|---|---|
| Metric gap short (< 3 intervals) | Forward-fill within the host and metric |
| Metric gap long (host down) | Keep as missing + add feature `is_missing_<metric>` |
| No Wazuh alerts in a window | Count = **0** (not missing) |
| Static attribute unknown (GLPI) | Category `"unknown"` |
| Numeric static attribute unknown | Median + indicator column |
| Row has no host key / no timestamp | Drop and log |

Do **not** compute imputation statistics (median, mean) on the full dataset. Compute them on the training set only (see section 13) to avoid leakage.

### 9.6 Outliers

- Use domain limits first (CPU 0-100%).
- For heavy-tailed counts (alerts per hour), prefer `log1p` over deleting.
- Do not delete outliers that may be **real incidents**; they are what the model must learn.

---

## 10. Step 8: Unify the three sources (entity resolution)

The three tools name the same machine differently. Build one **asset master table**.

### 10.1 Join keys, from best to weakest

| Priority | Key | Notes |
|---|---|---|
| 1 | Serial number / UUID | Most reliable (GLPI + Wazuh syscollector hardware) |
| 2 | MAC address | Good if collected |
| 3 | IP address | Changes with DHCP; use with time awareness |
| 4 | Normalized hostname (`host_key`) | Common but error-prone |

### 10.2 Build the master mapping

```python
import pandas as pd
glpi = pd.read_parquet("data/staging/glpi_assets.parquet")
zbx  = pd.read_parquet("data/raw/zabbix/hosts_map.parquet")       # hostid, host, ip
wz   = pd.read_parquet("data/raw/wazuh/agents.parquet")           # id, name, ip

for d, col in [(zbx, "host"), (wz, "name")]:
    d["host_key"] = d[col].str.lower().str.strip().str.replace(r"\..*$", "", regex=True)

master = (glpi[["asset_id", "host_key", "serial", "type", "model", "manufacturer", "os_name", "location", "state"]]
          .merge(zbx[["hostid", "host_key", "ip"]].rename(columns={"ip": "zbx_ip"}), on="host_key", how="outer")
          .merge(wz[["id", "host_key", "ip"]].rename(columns={"id": "wazuh_agent_id", "ip": "wz_ip"}), on="host_key", how="outer"))

# Report coverage
print("In all 3 sources:", master[["asset_id","hostid","wazuh_agent_id"]].notna().all(axis=1).sum())
print("Missing in GLPI :", master["asset_id"].isna().sum())
print("Missing in Zabbix:", master["hostid"].isna().sum())
print("Missing in Wazuh :", master["wazuh_agent_id"].isna().sum())

# Fallback: match leftovers by IP, then fix manually with a hand-maintained mapping CSV
master.to_parquet("data/staging/asset_master.parquet", index=False)
```

Unmatched hosts need a manual `mapping_overrides.csv` (`source, source_id, master_asset_id`). Keep it in version control. Create a stable `master_id` (e.g., integer or UUID) that all later tables use.

**Decision:** only keep entities present in the sources needed for your task, and document how many were dropped.

---

## 11. Step 9: Shape the data for ML

### 11.1 Choose the table layout

For most tasks: **one row = one entity in one time window** (e.g., host X during hour H).

```
master_id | window_start | zbx_cpu_mean | zbx_cpu_max | ... | wz_alert_count | wz_max_level | ... | glpi_model | ... | label
```

### 11.2 Build the time grid

```python
import pandas as pd
master = pd.read_parquet("data/staging/asset_master.parquet").dropna(subset=["master_id"])
windows = pd.date_range("2026-01-01", "2026-07-01", freq="1h", inclusive="left", tz="UTC")
grid = (master[["master_id"]].drop_duplicates()
        .merge(pd.DataFrame({"window_start": windows}), how="cross"))
```

A full grid ensures that "no alerts" = 0 and "no data" = missing, instead of silently losing those rows.

### 11.3 Zabbix features (metrics)

```python
h = pd.read_parquet("data/staging/zabbix_history.parquet")
h = h.merge(master[["hostid", "master_id"]], left_on="itemid_hostid", right_on="hostid")  # map via items table first
h["window_start"] = h["ts"].dt.floor("1h")

# pivot metric keys into short names
name_map = {"system.cpu.util": "cpu", "vm.memory.utilization": "mem", "vfs.fs.size[/,pused]": "disk"}
def short(k):
    for p, n in name_map.items():
        if k.startswith(p): return n
    return None
h["metric"] = h["key_"].map(short)
h = h.dropna(subset=["metric"])

zf = (h.groupby(["master_id", "window_start", "metric"])["value"]
        .agg(["mean", "max", "min", "std"]).unstack("metric"))
zf.columns = [f"zbx_{m}_{stat}" for stat, m in zf.columns]
zf = zf.reset_index()
```

Useful extra features: number of Zabbix problems opened in the window (by severity), `agent.ping` availability %, `system.uptime` resets (reboot count), % missing samples.

### 11.4 Wazuh features (security events)

```python
a = pd.read_parquet("data/staging/wazuh_alerts.parquet")
a = a.merge(master[["wazuh_agent_id", "master_id"]], left_on="agent_id", right_on="wazuh_agent_id")
a["window_start"] = a["timestamp"].dt.floor("1h")

base = a.groupby(["master_id", "window_start"]).agg(
    wz_alert_count=("rule_id", "size"),
    wz_unique_rules=("rule_id", "nunique"),
    wz_max_level=("rule_level", "max"),
    wz_mean_level=("rule_level", "mean"),
    wz_high_sev=("rule_level", lambda s: (s >= 10).sum()),
).reset_index()

# Category counts (authentication_failed, syscheck, web, ...)
ex = a.explode("rule_groups")
top_groups = ex["rule_groups"].value_counts().head(15).index
cat = (ex[ex["rule_groups"].isin(top_groups)]
       .groupby(["master_id", "window_start", "rule_groups"]).size()
       .unstack(fill_value=0).add_prefix("wz_grp_").reset_index())
wf = base.merge(cat, on=["master_id", "window_start"], how="left")
```

Ideas: MITRE tactic counts, distinct source IPs (pseudonymized), failed-login ratio, FIM change count, ratio of night-time alerts.

### 11.5 GLPI features (static and slow-changing)

- Categorical: manufacturer, model, type, OS name/version, location, state.
- Numeric: asset age (`window_start - date_creation`), number of installed software, number of past incidents (tickets before `window_start` only!).
- Ticket history features **must only use tickets opened before the window** to avoid leakage.

```python
t = pd.read_parquet("data/staging/glpi_tickets.parquet").merge(master[["asset_id","master_id"]], on="asset_id")
# example: incidents in the last 30 days before each window (use merge_asof or a rolling join)
```

### 11.6 Merge everything

```python
ds = (grid.merge(zf, on=["master_id","window_start"], how="left")
          .merge(wf, on=["master_id","window_start"], how="left")
          .merge(master[["master_id","type","model","manufacturer","os_name","location"]], on="master_id", how="left"))

# Count features: no event = 0
count_cols = [c for c in ds.columns if c.startswith("wz_")]
ds[count_cols] = ds[count_cols].fillna(0)

# Metric features: keep NaN but add missing flags
for c in [c for c in ds.columns if c.startswith("zbx_")]:
    ds[f"{c}_missing"] = ds[c].isna().astype("int8")
```

### 11.6b Temporal features (very effective)

```python
ds = ds.sort_values(["master_id", "window_start"])
g = ds.groupby("master_id")
ds["hour"] = ds["window_start"].dt.hour
ds["dow"]  = ds["window_start"].dt.dayofweek
ds["is_weekend"] = (ds["dow"] >= 5).astype("int8")
ds["wz_alert_count_roll24"] = g["wz_alert_count"].transform(lambda s: s.rolling(24, min_periods=1).sum())
ds["zbx_cpu_mean_roll6"]    = g["zbx_cpu_mean"].transform(lambda s: s.rolling(6, min_periods=1).mean())
ds["zbx_cpu_mean_lag1"]     = g["zbx_cpu_mean"].shift(1)
```

Rolling and lag features must only look **backwards** in time.

### 11.7 Encoding and scaling (do this inside a pipeline, fit on train only)

| Feature type | Technique |
|---|---|
| Low-cardinality categories (type, OS) | One-hot encoding |
| High-cardinality (model, location) | Target/frequency encoding, or group rare values as `other` |
| Cyclical time (hour, day of week) | sin/cos transform |
| Skewed counts | `log1p` |
| Numeric for distance/linear/NN models | StandardScaler or RobustScaler |
| Tree models (RF, XGBoost) | Scaling not required |

```python
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, RobustScaler
from sklearn.impute import SimpleImputer

num = [c for c in ds.columns if c.startswith(("zbx_", "wz_")) and not c.endswith("_missing")]
cat = ["type", "os_name", "manufacturer"]
pre = ColumnTransformer([
    ("num", Pipeline([("imp", SimpleImputer(strategy="median")), ("sc", RobustScaler())]), num),
    ("cat", OneHotEncoder(handle_unknown="ignore", min_frequency=20), cat),
])
```

### 11.8 Class imbalance (for classification)

Incidents are rare (often < 1%). Options: class weights (`class_weight="balanced"`), undersampling normal data, SMOTE **on the training set only**, and evaluating with precision/recall/PR-AUC rather than accuracy.

---

## 12. Step 10: Labeling

The label is the hardest part. Choose a source and write the definition down.

| Label source | Definition example | Pros | Cons |
|---|---|---|---|
| **GLPI incident tickets** | `label = 1` if an incident ticket is opened on the asset in the next 24 h | Human-confirmed | Late/missing tickets, noisy |
| **Zabbix problems** | `label = 1` if a severity >= High problem starts in the next N h | Objective, timestamped | Reflects thresholds, not necessarily real issues |
| **Wazuh high-severity alerts** | `label = 1` if rule level >= 12 in the next N h | Direct security signal | Rule-based, can be circular |
| **Manual/analyst labels** | Expert marks confirmed incidents | Best quality | Expensive; use for a sample |
| **Unsupervised** | No label; use known incidents only to evaluate | No label cost | Harder to validate |

Predictive label example:

```python
H = pd.Timedelta("24h")
inc = tickets[tickets["type"] == 1][["master_id", "opened_at"]]    # incidents
ds["label"] = 0
for mid, grp in inc.groupby("master_id"):
    for ts in grp["opened_at"]:
        mask = (ds["master_id"] == mid) & (ds["window_start"] < ts) & (ds["window_start"] >= ts - H)
        ds.loc[mask, "label"] = 1
```

(For large data, use `merge_asof` or interval joins instead of loops.)

**Avoid circular labels:** if the label is "Wazuh alert level >= 12" do not include that same alert in the features.

---

## 13. Step 11: Train/validation/test split

Time-series/operational data must **not** be split randomly. Random splits leak the future into training.

Recommended: **chronological split**

```
|------ train (70%) ------|-- val (15%) --|-- test (15%) --|
Jan                              May            Jun        Jul
```

```python
ds = ds.sort_values("window_start")
t1 = ds["window_start"].quantile(0.70)
t2 = ds["window_start"].quantile(0.85)
gap = pd.Timedelta("24h")            # = prediction horizon, prevents label overlap across sets
train = ds[ds["window_start"] < t1 - gap]
val   = ds[(ds["window_start"] >= t1) & (ds["window_start"] < t2 - gap)]
test  = ds[ds["window_start"] >= t2]

train.to_parquet("data/curated/train.parquet", index=False)
val.to_parquet("data/curated/val.parquet", index=False)
test.to_parquet("data/curated/test.parquet", index=False)
```

Extra robustness: also evaluate with a **group split by host** (some hosts entirely in test) to check generalization to unseen assets, or use `TimeSeriesSplit` for cross-validation.

Rules:
- Fit imputers, scalers, encoders and SMOTE **only on train**, then apply them to val/test.
- Touch the test set **once**, at the end.
- Make sure each split contains positive examples; if not, widen the time range.

---

## 14. Step 12: Validation checks and documentation

### 14.1 Automated checks

```python
assert ds.duplicated(["master_id", "window_start"]).sum() == 0, "duplicate rows"
assert ds["window_start"].dt.tz is not None, "timestamps must be tz-aware"
print(ds["label"].value_counts(normalize=True))
print(ds.isna().mean().sort_values(ascending=False).head(20))   # missing rate per column
print(ds.groupby("master_id").size().describe())                # rows per host (grid completeness)
```

Cross-source sanity checks:
- Total Wazuh alerts in the dataset vs. count in the indexer for the same period (should match within the filtered hosts).
- Number of hosts per source and per intersection.
- Plot a few hosts: CPU over time with Wazuh alerts and tickets overlaid, then check manually that events line up.
- Distribution of each feature in train vs. test (drift check).

### 14.2 Data dictionary (`docs/data_dictionary.md`)

For every column: name, description, source, unit, aggregation, missing-value rule. Example:

| Column | Source | Description | Unit | Missing rule |
|---|---|---|---|---|
| `zbx_cpu_mean` | Zabbix `system.cpu.util` | Mean CPU utilization in the hour | % | NaN if no samples; `_missing` flag |
| `wz_alert_count` | Wazuh alerts | Number of alerts in the hour | count | 0 if none |
| `label` | GLPI tickets | Incident ticket opened within next 24 h | 0/1 | n/a |

### 14.3 Reproducibility

- Save `config.yaml`, `manifest.json`, library versions (`pip freeze > requirements.lock`) and the git commit with the dataset.
- Version the dataset (`dataset_v1`, `v2`...) when you change windows, features or labels.

---

## 15. Common pitfalls

| Pitfall | Consequence | Fix |
|---|---|---|
| Mixed timezones (GLPI local vs UTC) | Features and labels shifted by hours | Convert everything to UTC at staging |
| Random train/test split | Inflated, unrealistic scores | Chronological split with a gap |
| Features computed with future data | Data leakage | Only backward windows; tickets before window |
| Label derived from a feature | Circular model | Remove the source events from features |
| Missing alerts treated as NaN | Lost rows, bias | Fill counts with 0 on a full grid |
| Hostname mismatches | Hosts silently dropped | Entity resolution + coverage report |
| Zabbix housekeeping removed old history | Gaps in early period | Use trends or limit range |
| Alert storms | Dominant, misleading features | Cap, log-transform, investigate source |
| Querying production without limits | Monitoring/DB slowdown | Replica, off-peak, chunked queries |
| Personal data left in dataset | Privacy/compliance risk | Pseudonymize, drop free text |
| Only normal data in training (for supervised) | No positives to learn | Extend range, relabel, or go unsupervised |
| Evaluating with accuracy on 99% negatives | Misleading metrics | PR-AUC, recall at fixed precision |

---

## 16. Final checklist

**Preparation**
- [ ] Authorization obtained, read-only accounts created
- [ ] ML task, entity, window, horizon, and label defined in `config.yaml`
- [ ] Time range and timezones documented

**Collection**
- [ ] Wazuh alerts exported day by day (Parquet) + agents/inventory from API
- [ ] Zabbix items, hosts, history (float + uint), problems exported
- [ ] GLPI assets, IPs, software, tickets exported
- [ ] `manifest.json` with row counts and checksums created

**Storage**
- [ ] Raw / staging / curated layers separated, raw never edited
- [ ] Data encrypted at rest, `.env` and `data/` excluded from git

**Cleaning**
- [ ] Timestamps in UTC, types cast, duplicates removed
- [ ] Sensitive fields pseudonymized or dropped
- [ ] Missing-value policy applied per column type
- [ ] Outlier and alert-storm review done

**Unification and shaping**
- [ ] Asset master table with coverage report
- [ ] Full entity x time grid built
- [ ] Zabbix, Wazuh, and GLPI features merged; temporal features backward-looking only
- [ ] Label defined, no circularity or leakage

**Modeling readiness**
- [ ] Chronological split with gap, preprocessing fitted on train only
- [ ] Imbalance strategy and proper metrics chosen
- [ ] Validation checks passed, data dictionary written
- [ ] Dataset versioned and reproducible by script

---

*Next step after this guide: baseline models (Isolation Forest / One-Class SVM for anomaly detection, or Random Forest / XGBoost / LightGBM for supervised prediction), then iterate on features and labels.*
