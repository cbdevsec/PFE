"""Shared by train_xgb.py and predict.py."""
import json
import pandas as pd

STEP, HORIZON = "6h", 4   # one row per host every 6 h; look 4 steps (24 h) ahead

# Edit these after reading your own Zabbix problem names (French and English)
KEYWORDS = {
    "hardware": r"disk|disque|raid|fan|ventilateur|temperature|température|power supply|alimentation|memory|mémoire|cpu|battery|batterie|smart",
    "network": r"interface|link down|unreachable|injoignable|ping|packet loss|perte de paquets|latency|latence|bandwidth|bande passante|snmp|network|réseau",
}

def read(path):
    with open(path, encoding="utf-8") as f:
        return pd.DataFrame(json.loads(line) for line in f)

def build(live=False):
    z = read("clean/zabbix.jsonl").explode("hosts").dropna(subset=["hosts"])
    z["time"] = pd.to_datetime(z["clock"].astype(int), unit="s", utc=True)
    z["severity"] = z["severity"].astype(int)
    z["host"] = z["hosts"]
    for kind, rx in KEYWORDS.items():
        z[kind] = z["name"].str.contains(rx, case=False, regex=True, na=False).astype(int)

    w = read("clean/wazuh.jsonl").dropna(subset=["agent.name"])
    w["time"] = pd.to_datetime(w["timestamp"], utc=True, format="ISO8601")
    w["host"] = w["agent.name"]
    w["level"] = w["rule.level"].astype(int)

    print("Zabbix:", z.time.min(), "->", z.time.max(), len(z))
    print("Wazuh: ", w.time.min(), "->", w.time.max(), len(w))
    print("Matched problems:", {k: int(z[k].sum()) for k in KEYWORDS})

    for df in (z, w):
        df["slot"] = df["time"].dt.floor(STEP)

    zs = z.groupby(["host", "slot"]).agg(problems=("name", "size"), max_sev=("severity", "max"),
                                         hardware=("hardware", "sum"), network=("network", "sum"))
    ws = w.groupby(["host", "slot"]).agg(alerts=("level", "size"), max_level=("level", "max"),
                                         high_alerts=("level", lambda s: int((s >= 10).sum())))

    last = max(z.slot.max(), w.slot.max()) if live else z.slot.max()
    slots = pd.date_range(z.slot.min(), last, freq=STEP)
    hosts = sorted(set(z.host))
    grid = pd.MultiIndex.from_product([hosts, slots], names=["host", "slot"])
    data = zs.join(ws, how="outer").reindex(grid).fillna(0)

    counts = ["problems", "hardware", "network", "alerts", "high_alerts"]
    by_host = data.groupby(level="host")
    for col in counts:
        for name, n in (("1d", 4), ("7d", 28)):
            data[f"{col}_{name}"] = by_host[col].transform(lambda s: s.rolling(n, min_periods=1).sum())
    features = list(data.columns)

    for kind in KEYWORDS:   # label: a problem in any of the NEXT 4 slots
        future = [by_host[kind].shift(-i) for i in range(1, HORIZON + 1)]
        data[f"y_{kind}"] = (pd.concat(future, axis=1).sum(axis=1) > 0).astype(int)
    return data, features, slots, z