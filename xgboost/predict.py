"""List machines likely to have a problem in the next 24 h. Run: python predict.py
The output contains real machine names: keep it confidential."""
import csv, json, os
import pandas as pd
import xgboost as xgb
from anonymise import KNOWN, load_known, entity
from features import build

# first matching word wins adapt these to procedures
ACTIONS = {
    "hardware": [
        (r"disk|disque|raid|smart", "Check SMART and RAID status, verify backups, free space or plan a disk replacement"),
        (r"temperature|température|fan|ventilateur", "Check fans, airflow, dust and server room cooling"),
        (r"power supply|alimentation|battery|batterie", "Check power supplies and UPS, prepare a spare"),
        (r"memory|mémoire|cpu", "Check top processes and hardware error logs, review capacity"),
    ],
    "network": [
        (r"interface|link down", "Check cable, SFP and switch port error counters"),
        (r"unreachable|injoignable|ping|packet loss|perte", "Test the path hop by hop, check the upstream switch and routes"),
        (r"latency|latence|bandwidth|bande passante", "Check link use and identify the heaviest flows"),
        (r"snmp", "Check the SNMP agent, credentials and firewall rules"),
    ],
}

load_known("known.csv")
names = {entity(c, "HOST"): c for kind, c in list(KNOWN.values()) if kind == "HOST"}
sites = {}
if os.path.exists("sites.csv"):   # optional lines: machine,location
    with open("sites.csv", encoding="utf-8-sig") as f:
        sites = {r[0].strip().lower(): r[1].strip() for r in csv.reader(f) if len(r) >= 2}

data, features, slots, z = build(live=True)
now = data[data.index.get_level_values("slot") == slots[-1]]
with open("thresholds.json") as f:
    thresholds = json.load(f)

alerts = []
for kind, threshold in thresholds.items():
    model = xgb.XGBClassifier()
    model.load_model(f"model_{kind}.json")
    scores = model.predict_proba(now[features])[:, 1]
    for (host, _), score in zip(now.index, scores):
        if score < threshold:
            continue
        recent = z[(z.host == host) & (z[kind] == 1) & (z.slot > slots[-1] - pd.Timedelta(days=7))]
        symptoms = recent["name"].value_counts().head(3)
        text = " ".join(symptoms.index)
        action = next((a for rx, a in ACTIONS[kind]
                       if pd.Series([text]).str.contains(rx, case=False).iloc[0]),
                      "No clear symptom: review this machine's recent alerts")
        name = names.get(host, host)
        alerts.append({"machine": name, "location": sites.get(name.lower(), "unknown"), "type": kind,
                       "score": round(float(score), 2),
                       "recent_symptoms": " | ".join(f"{n} (x{c})" for n, c in symptoms.items()),
                       "action": action})

print(f"Data up to the 6 h window starting {slots[-1]}")
if not alerts:
    print("No machine above the alert threshold.")
else:
    out = pd.DataFrame(alerts).sort_values("score", ascending=False)
    out.to_csv("predictions.csv", index=False, encoding="utf-8-sig")
    print(out.head(10).to_string(index=False))