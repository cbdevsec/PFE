"""
datasim.py: simulation correlée GLPI + Zabbix + Wazuh à partir de l'inventaire GLPI réel
==================================================================================================

concepte: 
    l'état de santé de chaque équipement dans le temps est simulée.
    Les trois outils la voient chacun à leur manière :
        - Zabbix : métriques (CPU, RAM, disque, température, latence...) + triggers à seuil
        - Wazuh  : alertes de logs (erreurs I/O, OOM, flapping d'interface...) + bruit de sécurité
        - GLPI   : tickets ouverts APRÈS la panne (supervision réactive) -> c'est la BASELINE

sources d'inventaire (--source)
    api   : lit l'inventaire via l'API REST de GLPI (Computer, NetworkEquipment, Infocom...)
    csv   : lit un export CSV de GLPI (--inventory-csv)
    mock  : génère un faux inventaire (pour tester le script sans GLPI)

examples
    python datasim.py --source mock --days 120 --out out_test
    python datasim.py --source api --glpi-url http://192.168.1.10/glpi \
        --app-token XXXX --user-token YYYY --days 180 --out out_glpi
    (ou variables d'environnement GLPI_URL, GLPI_APP_TOKEN, GLPI_USER_TOKEN)

DÉPENDANCES
    pip install numpy pandas requests

IMPORTANT 
    Les données sont SIMULÉES. Les résultats valident la chaîne de traitement, pas la performance
    en production. Tous les paramètres ci-dessous sont des HYPOTHÈSES à justifier / calibrer.
"""
#Imports
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import timedelta

import numpy as np
import pandas as pd

# PARAMÈTRES 
# Profils par rôle d'équipement.
#  cpu/ram/temp/lat : valeurs "normales" moyennes
#  load_sens        : sensibilité à l'activité humaine (0 = constant, 1 = suit les heures de bureau)
#  annual_fail      : taux de pannes par an et par équipement NEUF (hypothèse à calibrer !)
#  res_median_h     : durée médiane de résolution d'un ticket (heures)
#  zabbix / wazuh   : probabilité que l'équipement soit supervisé / ait un agent (à ajuster
#                     selon la couverture réelle de l'entreprise)

ROLE_PROFILES = {
    "server":      dict(cpu=35, ram=55, temp=38, lat=0.8, load_sens=0.4, annual_fail=0.12,
                        res_median_h=3.0, priority=4, zabbix=1.0, wazuh=1.0, noise_day=0.8, disk=True),
    "workstation": dict(cpu=18, ram=45, temp=34, lat=1.5, load_sens=1.0, annual_fail=0.20,
                        res_median_h=6.0, priority=3, zabbix=0.6, wazuh=0.9, noise_day=0.5, disk=True),
    "switch":      dict(cpu=8,  ram=30, temp=40, lat=0.6, load_sens=0.6, annual_fail=0.10,
                        res_median_h=4.0, priority=4, zabbix=1.0, wazuh=0.3, noise_day=0.2, disk=False),
    "router":      dict(cpu=10, ram=35, temp=42, lat=0.8, load_sens=0.6, annual_fail=0.08,
                        res_median_h=4.0, priority=5, zabbix=1.0, wazuh=0.3, noise_day=0.2, disk=False),
    "firewall":    dict(cpu=15, ram=40, temp=42, lat=0.9, load_sens=0.6, annual_fail=0.08,
                        res_median_h=3.0, priority=5, zabbix=1.0, wazuh=0.5, noise_day=0.4, disk=False),
    "ap":          dict(cpu=12, ram=35, temp=38, lat=2.0, load_sens=0.9, annual_fail=0.15,
                        res_median_h=5.0, priority=3, zabbix=0.8, wazuh=0.0, noise_day=0.0, disk=False),
    "printer":     dict(cpu=5,  ram=30, temp=32, lat=3.0, load_sens=1.0, annual_fail=0.30,
                        res_median_h=8.0, priority=2, zabbix=0.3, wazuh=0.0, noise_day=0.0, disk=False),
}
NETWORK_ROLES = ("switch", "router", "firewall", "ap")

# Mots-clés pour deviner le rôle depuis le champ "type" / "nom" / "modèle" de GLPI
ROLE_KEYWORDS = [
    ("firewall", ["firewall", "pare-feu", "pare feu", "fortigate", "pfsense", "palo alto", "asa"]),
    ("router",   ["router", "routeur"]),
    ("switch",   ["switch", "commutateur"]),
    ("ap",       ["access point", "point d'acc", "wifi", "wi-fi", "wlan", "borne"]),
    ("printer",  ["printer", "imprimante", "copieur"]),
    ("server",   ["server", "serveur", "srv", "esxi", "proxmox", "nas", "hyperv"]),
]

# Types de pannes. precursor_h = durée de la dérive AVANT la panne (heures),
# sudden_p = probabilité d'une panne SANS signe avant-coureur (impossible à prédire).
FAILURE_TYPES = {
    "disk_failure":     dict(label="Panne disque", category="Matériel > Stockage", weight=3,
                             roles=("server", "workstation"), precursor_h=(72, 240), sudden_p=0.25),
    "disk_full":        dict(label="Disque plein", category="Logiciel > Stockage", weight=2,
                             roles=("server", "workstation"), precursor_h=(120, 480), sudden_p=0.05),
    "memory_leak":      dict(label="Saturation mémoire", category="Logiciel > Performance", weight=2,
                             roles=("server", "workstation"), precursor_h=(24, 120), sudden_p=0.10),
    "overheating":      dict(label="Surchauffe", category="Matériel > Refroidissement", weight=2,
                             roles=("server", "workstation", "switch", "router", "firewall", "ap"),
                             precursor_h=(12, 72), sudden_p=0.15),
    "link_degradation": dict(label="Dégradation du lien réseau", category="Réseau > Connectivité", weight=3,
                             roles=("server", "workstation", "switch", "router", "firewall", "ap"),
                             precursor_h=(6, 72), sudden_p=0.15),
    "hardware_sudden":  dict(label="Panne matérielle (alimentation/carte)", category="Matériel > Alimentation",
                             weight=2, roles=tuple(ROLE_PROFILES), precursor_h=(0.1, 1.0), sudden_p=0.85),
}
# Catégories GLPI considérées comme "vraie panne" (à faire valider par les ingénieurs !)
FAILURE_CATEGORIES = {v["category"] for v in FAILURE_TYPES.values()} | {"Réseau > Injoignable"}

# Triggers Zabbix simulés : (nom, métrique, opérateur, seuil, nb d'échantillons consécutifs, sévérité)
ZABBIX_TRIGGERS = [
    ("CPU élevé",            "cpu_pct",         ">", 90, 3, "Average"),
    ("Mémoire élevée",       "ram_pct",         ">", 90, 3, "Average"),
    ("Espace disque faible", "disk_pct",        ">", 90, 2, "High"),
    ("Température élevée",   "temp_c",          ">", 65, 3, "High"),
    ("Latence élevée",       "latency_ms",      ">", 50, 3, "Warning"),
    ("Perte de paquets",     "packet_loss_pct", ">", 5,  3, "Warning"),
    ("Hôte injoignable",     "ping_up",         "<", 1,  1, "Disaster"),
]

SIM = dict(
    near_miss_ratio=1.0,        # dérives "faux positifs" (récupérées) par rapport au nb de vraies pannes
    p_silent=0.08,              # pannes brèves sans ticket (redémarrage automatique)
    p_detect_by_monitoring=0.4, # part des tickets issus de la supervision (sinon : utilisateur)
    # Ingénieur (oct. 2026) : réponse "instantanée" PENDANT les heures ouvrées, intervention immédiate.
    # => le délai de réaction après alerte est ~0 ; restent la détection (supervision rapide, utilisateur plus lent)
    #    et le temps de réparation (res_median_h). Valeurs ci-dessous = HYPOTHÈSES à faire valider.
    detect_median_min={"monitoring": 2, "user": 15},    # délai médian avant que quelqu'un soit au courant
    takeinto_median_min=1.0,    # prise en compte : l'équipe démarre immédiatement (heures ouvrées)
    p_child_ticket=0.25,        # en cascade : proba qu'un équipement injoignable ouvre son propre ticket
    noise_tickets_per_month=25, # demandes/incidents sans rapport avec une panne
    work_days=(6, 0, 1, 2, 3),  # Dim-Jeu (week-end Ven-Sam en Algérie) ; Monday=0 ... Sunday=6
    work_start=8.0, work_end=16.5,
    alert_horizon_h=72,         # fenêtre pour juger qu'une alerte "prédit" une panne
)

#INVENTAIRE : API GLPI / CSV / MOCK

class GlpiClient:
    """Client minimal de l'API REST GLPI (apirest.php)."""

    def __init__(self, url, app_token, user_token, verify=True):
        import requests  # import tardif : inutile pour --source mock/csv
        base = url.rstrip("/")
        if not base.endswith("apirest.php"):
            base += "/apirest.php"
        self.base = base
        self.s = requests.Session()
        self.s.verify = verify
        self.s.headers.update({"App-Token": app_token, "Content-Type": "application/json"})
        self.user_token = user_token

    def __enter__(self):
        r = self.s.get(f"{self.base}/initSession",
                       headers={"Authorization": f"user_token {self.user_token}"}, timeout=30)
        r.raise_for_status()
        self.s.headers["Session-Token"] = r.json()["session_token"]
        return self

    def __exit__(self, *exc):
        try:
            self.s.get(f"{self.base}/killSession", timeout=30)
        except Exception:
            pass

    def get_all(self, endpoint, params=None, page=200):
        """Récupère toutes les lignes d'un endpoint, avec pagination (range)."""
        out, start = [], 0
        while True:
            q = dict(params or {})
            q["range"] = f"{start}-{start + page - 1}"
            r = self.s.get(f"{self.base}/{endpoint}", params=q, timeout=60)
            if r.status_code == 400 and "RANGE_EXCEED_TOTAL" in r.text:
                break
            r.raise_for_status()
            batch = r.json()
            if not isinstance(batch, list):
                break
            out.extend(batch)
            cr = r.headers.get("Content-Range", "")
            total = int(cr.split("/")[-1]) if "/" in cr and cr.split("/")[-1].isdigit() else None
            start += page
            if len(batch) < page or (total is not None and start >= total):
                break
        return out


def _clean(v):
    return "" if v in (None, 0, "0", "-1", -1) else str(v)


def fetch_inventory_api(args) -> pd.DataFrame:
    url = args.glpi_url or os.getenv("GLPI_URL")
    app = args.app_token or os.getenv("GLPI_APP_TOKEN")
    usr = args.user_token or os.getenv("GLPI_USER_TOKEN")
    if not (url and app and usr):
        sys.exit("API GLPI : il faut --glpi-url, --app-token et --user-token (ou variables GLPI_*).")
    type_key = {"Computer": "computertypes_id", "NetworkEquipment": "networkequipmenttypes_id",
                "Printer": "printertypes_id"}
    rows = []
    with GlpiClient(url, app, usr, verify=not args.insecure) as g:
        buy = {}
        try:
            for i in g.get_all("Infocom"):
                buy[(i.get("itemtype"), i.get("items_id"))] = i.get("buy_date")
        except Exception as e:  # Infocom absent/inaccessible : on estimera l'âge
            print(f"[warn] Infocom indisponible ({e}) : âge des équipements estimé.")
        for it in [x.strip() for x in args.itemtypes.split(",") if x.strip()]:
            items = g.get_all(it, {"expand_dropdowns": "true"})
            print(f"[api] {it}: {len(items)} éléments")
            for x in items:
                if x.get("is_deleted") or x.get("is_template"):
                    continue
                rows.append(dict(
                    glpi_id=x["id"], itemtype=it, name=x.get("name") or f"{it}-{x['id']}",
                    type_name=_clean(x.get(type_key.get(it, ""))),
                    model=_clean(x.get(it.lower() + "models_id")),
                    manufacturer=_clean(x.get("manufacturers_id")),
                    location=_clean(x.get("locations_id")), state=_clean(x.get("states_id")),
                    buy_date=buy.get((it, x["id"])) or x.get("date_creation")))
    if not rows:
        sys.exit("Aucun équipement récupéré depuis GLPI.")
    return pd.DataFrame(rows)


CSV_SYNONYMS = {
    "name": ["name", "nom"],
    "type_name": ["type_name", "type"],
    "location": ["location", "lieu", "lieux", "emplacement", "locations_id"],
    "buy_date": ["buy_date", "purchase_date", "date d'achat", "date d’achat", "date_creation"],
    "itemtype": ["itemtype"], "model": ["model", "modèle", "modele"],
    "manufacturer": ["manufacturer", "fabricant"], "state": ["state", "statut", "status"],
}


def load_inventory_csv(path) -> pd.DataFrame:
    df = pd.read_csv(path, sep=None, engine="python")
    low = {c.lower().strip(): c for c in df.columns}
    out = pd.DataFrame()
    for key, syns in CSV_SYNONYMS.items():
        col = next((low[s] for s in syns if s in low), None)
        out[key] = df[col] if col else ""
    if "name" not in low and "nom" not in low:
        sys.exit("CSV : colonne 'name' (ou 'Nom') introuvable.")
    out["glpi_id"] = np.arange(1, len(out) + 1)
    out = out.fillna("")
    return out


def make_mock_inventory(rng) -> pd.DataFrame:
    """Faux inventaire réaliste (3 sites) pour tester le script."""
    sites = {"Alger Siège": (1, 2, 4, 14), "Hangar Dar El Beida": (0, 2, 2, 10), "Bureau Oran": (0, 1, 0, 6)}
    # tuple = (routeurs/pare-feu, switches, serveurs, postes)
    rows, gid = [], 1

    def add(it, name, tname, model, manuf, site, years):
        nonlocal gid
        buy = pd.Timestamp("2026-04-01") - pd.Timedelta(days=int(years * 365))
        rows.append(dict(glpi_id=gid, itemtype=it, name=name, type_name=tname, model=model,
                         manufacturer=manuf, location=site, state="En production",
                         buy_date=buy.strftime("%Y-%m-%d")))
        gid += 1

    for site, (nr, nsw, nsrv, npc) in sites.items():
        tag = "".join(w[0] for w in site.split()).upper()
        if nr:
            add("NetworkEquipment", f"FW-{tag}-01", "Firewall", "FortiGate 100F", "Fortinet", site, rng.uniform(1, 4))
            add("NetworkEquipment", f"RT-{tag}-01", "Router", "ISR 4331", "Cisco", site, rng.uniform(2, 6))
        for k in range(nsw):
            add("NetworkEquipment", f"SW-{tag}-{k+1:02d}", "Switch", "Catalyst 2960", "Cisco", site, rng.uniform(1, 8))
        for k in range(nsrv):
            add("Computer", f"SRV-{tag}-{k+1:02d}", "Server", "PowerEdge R640", "Dell", site, rng.uniform(1, 6))
        for k in range(npc):
            add("Computer", f"PC-{tag}-{k+1:03d}", "Desktop", "OptiPlex 7080", "Dell", site, rng.uniform(0.5, 7))
    return pd.DataFrame(rows)


def parse_dates(series: pd.Series) -> pd.Series:
    """ISO d'abord (AAAA-MM-JJ [hh:mm:ss]) ; sinon JJ/MM/AAAA (exports CSV français)."""
    s = series.replace("", np.nan)
    out = pd.to_datetime(s, errors="coerce", format="ISO8601")
    rest = out.isna() & s.notna()
    if rest.any():
        out.loc[rest] = pd.to_datetime(s[rest], errors="coerce", format="mixed", dayfirst=True)
    return out


def build_inventory(raw: pd.DataFrame, rng, start: pd.Timestamp) -> pd.DataFrame:
    """Ajoute rôle, site, âge, IP, couverture Zabbix/Wazuh."""
    df = raw.copy().reset_index(drop=True)

    def role_of(r):
        text = f"{r['type_name']} {r['name']} {r['model']}".lower()
        for role, kws in ROLE_KEYWORDS:
            if any(k in text for k in kws):
                return role
        return "switch" if r["itemtype"] == "NetworkEquipment" else (
            "printer" if r["itemtype"] == "Printer" else "workstation")

    df["role"] = df.apply(role_of, axis=1)
    df["location"] = df["location"].replace("", "Inconnu")
    df["site"] = df["location"].astype(str).str.split(" > ").str[0]

    # formats mixtes possibles (Infocom = AAAA-MM-JJ, date_creation = avec heure, CSV FR = JJ/MM/AAAA)
    buy = parse_dates(df["buy_date"])
    age = (start - buy).dt.days / 365.25
    df["age_estimated"] = age.isna() | (age < 0)
    est = pd.Series(rng.uniform(0.5, 6.0, len(df)), index=df.index)
    df["age_years"] = age.where(~df["age_estimated"], est).round(2)

    df["uid"] = df["itemtype"] + "-" + df["glpi_id"].astype(str)
    df["zabbix_monitored"] = [rng.random() < ROLE_PROFILES[r]["zabbix"] for r in df["role"]]
    df["wazuh_agent"] = [rng.random() < ROLE_PROFILES[r]["wazuh"] for r in df["role"]]
    site_idx = {s: i + 1 for i, s in enumerate(sorted(df["site"].unique()))}
    df["ip"] = [f"10.{site_idx[s]}.{(i // 250) + 1}.{(i % 250) + 1}" for i, s in enumerate(df["site"])]
    df["agent_id"] = [f"{i+1:03d}" for i in range(len(df))]
    df["virtual"] = False
    return df


def build_topology(inv: pd.DataFrame, topo_csv=None):
    """
    Retourne (inv_étendu, parent) où parent = dict uid -> uid_parent.
    Hypothèse par défaut : Core (routeur/pare-feu) -> switches de chaque site -> équipements du site.
    Les noeuds manquants sont créés comme noeuds VIRTUELS (ne tombent pas en panne).
    """
    inv = inv.copy()
    extra = []

    def virtual(uid, name, role, site):
        extra.append(dict(uid=uid, name=name, role=role, site=site, itemtype="Virtual", glpi_id=0,
                          type_name="virtual", model="", manufacturer="", location=site, state="",
                          buy_date="", age_years=0, age_estimated=True, zabbix_monitored=False,
                          wazuh_agent=False, ip="", agent_id="", virtual=True))

    cores = inv[inv["role"].isin(["router", "firewall"])]
    if len(cores):
        # préférer un routeur comme coeur
        core_uid = (cores[cores["role"] == "router"].iloc[0] if (cores["role"] == "router").any()
                    else cores.iloc[0])["uid"]
    else:
        core_uid = "VIRTUAL-CORE"
        virtual(core_uid, "CORE-SIM", "router", "Core")
    parent = {}
    for _, r in inv.iterrows():
        if r["uid"] != core_uid and r["role"] in ("router", "firewall"):
            parent[r["uid"]] = core_uid

    for site, g in inv.groupby("site"):
        sws = list(g[g["role"] == "switch"]["uid"])
        if not sws:
            vu = f"VIRTUAL-SW-{site}"
            virtual(vu, f"SW-SIM-{site}", "switch", site)
            sws = [vu]
        for u in sws:
            parent[u] = core_uid
        endpoints = g[~g["role"].isin(["router", "firewall", "switch"])]
        for k, u in enumerate(endpoints["uid"]):
            parent[u] = sws[k % len(sws)]

    if topo_csv:  # surcharge manuelle : colonnes name,parent
        t = pd.read_csv(topo_csv)
        by_name = dict(zip(inv["name"], inv["uid"]))
        for _, r in t.iterrows():
            if r["name"] in by_name and r["parent"] in by_name:
                parent[by_name[r["name"]]] = by_name[r["parent"]]

    if extra:
        inv = pd.concat([inv, pd.DataFrame(extra)], ignore_index=True)
    inv["parent_uid"] = inv["uid"].map(parent).fillna("")
    parent_name = dict(zip(inv["uid"], inv["name"]))
    inv["parent_name"] = inv["parent_uid"].map(parent_name).fillna("")
    return inv, parent

# OUTILS TEMPORELS ET BRUIT

def is_working(ts: pd.Timestamp) -> bool:
    h = ts.hour + ts.minute / 60
    return ts.dayofweek in SIM["work_days"] and SIM["work_start"] <= h < SIM["work_end"]


def next_working_time(ts: pd.Timestamp, rng) -> pd.Timestamp:
    """Premier instant ouvré >= ts (les gens ne traitent pas la nuit / le week-end)."""
    if is_working(ts):
        return ts
    day = ts.normalize()
    if ts.dayofweek in SIM["work_days"] and (ts.hour + ts.minute / 60) < SIM["work_start"]:
        return day + timedelta(hours=SIM["work_start"], minutes=float(rng.uniform(0, 30)))
    day += timedelta(days=1)
    while day.dayofweek not in SIM["work_days"]:
        day += timedelta(days=1)
    return day + timedelta(hours=SIM["work_start"], minutes=float(rng.uniform(0, 30)))


def lognormal(rng, median, sigma):
    return float(rng.lognormal(mean=np.log(median), sigma=sigma))


def smooth_noise(rng, n, alpha=0.3):
    """Bruit corrélé dans le temps (écart-type ~1), plus réaliste qu'un bruit blanc."""
    w = rng.normal(0, 1, n)
    s = pd.Series(w).ewm(alpha=alpha, adjust=False).mean().to_numpy()
    return s * np.sqrt((2 - alpha) / alpha)


def runs(mask: np.ndarray, min_len: int):
    """(index de déclenchement, index de retour à la normale) des séquences >= min_len."""
    m = np.concatenate([[0], mask.astype(np.int8), [0]])
    d = np.diff(m)
    out = []
    for s, e in zip(np.where(d == 1)[0], np.where(d == -1)[0]):
        if e - s >= min_len:
            out.append((s + min_len - 1, e))
    return out

# MÉTRIQUES SAINES + EFFET DES DÉGRADATIONS

def healthy_metrics(dev, times, load_base, rng):
    prof = ROLE_PROFILES[dev["role"]]
    n = len(times)
    eff = 1 - prof["load_sens"] + prof["load_sens"] * load_base
    days = np.arange(n) / (n / ((times[-1] - times[0]).total_seconds() / 86400 + 1e-9))
    hours = times.hour.to_numpy() + times.minute.to_numpy() / 60

    cpu = prof["cpu"] * (0.5 + eff) + smooth_noise(rng, n) * prof["cpu"] * 0.12
    spikes = rng.random(n) < 0.0007                       # pics ponctuels (sources de fausses alertes)
    for i in np.where(spikes)[0]:
        cpu[i:i + rng.integers(2, 7)] += rng.uniform(35, 55)
    ram = prof["ram"] + rng.uniform(-8, 8) + 6 * eff + smooth_noise(rng, n) * 2.0
    d0, slope = rng.uniform(30, 60), rng.uniform(0.0, 0.08)
    disk = d0 + slope * days + smooth_noise(rng, n, 0.05) * 0.3 if prof["disk"] else np.full(n, np.nan)
    temp = (prof["temp"] + 0.12 * (cpu - prof["cpu"]) + 1.5 * np.sin(2 * np.pi * (hours - 9) / 24)
            + smooth_noise(rng, n) * 0.6)
    lat = prof["lat"] * np.exp(smooth_noise(rng, n, 0.4) * 0.2)
    sp = rng.random(n) < 0.001
    lat[sp] *= rng.uniform(3, 6, sp.sum())
    loss = np.abs(rng.normal(0, 0.03, n))
    sp = rng.random(n) < 0.002
    loss[sp] += rng.uniform(1, 4, sp.sum())
    errs = rng.poisson(0.15, n).astype(float)
    return dict(cpu_pct=np.clip(cpu, 1, 100), ram_pct=np.clip(ram, 5, 99),
                disk_pct=np.clip(disk, 5, 96) if prof["disk"] else disk,
                temp_c=temp, latency_ms=lat, packet_loss_pct=loss, if_errors=errs)


def apply_degradation(m, ftype, sl, p, rng):
    """Modifie les métriques sur la tranche `sl` selon le type de dégradation et la progression p∈[0,1]."""
    p = np.clip(p * (1 + rng.normal(0, 0.08, len(p))), 0, 1)
    if ftype == "disk_failure":
        m["cpu_pct"][sl] += 8 * p
        m["latency_ms"][sl] *= 1 + 0.5 * p
    elif ftype == "disk_full":
        d0 = m["disk_pct"][sl][0]
        m["disk_pct"][sl] = np.maximum(m["disk_pct"][sl], d0 + (100 - d0) * p)
    elif ftype == "memory_leak":
        m["ram_pct"][sl] += (99 - m["ram_pct"][sl]) * p
        m["cpu_pct"][sl] += 12 * p
    elif ftype == "overheating":
        m["temp_c"][sl] += 30 * p
        m["cpu_pct"][sl] += 6 * p
    elif ftype == "link_degradation":
        m["latency_ms"][sl] *= 1 + 25 * p
        m["packet_loss_pct"][sl] += 15 * p
        m["if_errors"][sl] += rng.poisson(300 * p)
    elif ftype == "hardware_sudden":
        m["temp_c"][sl] += 8 * p
        m["if_errors"][sl] += 20 * p


# MODÈLE RÉACTIF (comment l'entreprise réagit aujourd'hui) + PLANIFICATION

def reactive_timeline(t_fail, prof, rng, silent):
    """Retourne dict(opened, takeinto_s, solved, source) pour une panne survenue à t_fail."""
    if silent:
        return dict(opened=None, takeinto_s=None, source=None,
                    solved=t_fail + timedelta(hours=float(rng.uniform(0.3, 2.0))))
    src = "monitoring" if rng.random() < SIM["p_detect_by_monitoring"] else "user"
    delay = timedelta(minutes=lognormal(rng, SIM["detect_median_min"][src], 0.9))
    opened = next_working_time(t_fail + delay, rng)
    takeinto = lognormal(rng, SIM["takeinto_median_min"], 0.5) * 60
    res_h = max(0.25, lognormal(rng, prof["res_median_h"], 0.8))
    solved = opened + timedelta(seconds=takeinto) + timedelta(hours=res_h)
    return dict(opened=opened, takeinto_s=takeinto, solved=solved, source=src)


def choose_type(role, rng, allow_sudden=True):
    cands = [(k, v) for k, v in FAILURE_TYPES.items()
             if role in v["roles"] and (allow_sudden or k != "hardware_sudden")]
    w = np.array([v["weight"] for _, v in cands], float)
    return cands[rng.choice(len(cands), p=w / w.sum())][0]


def plan_events(dev, times, step_min, mult, rng):
    """Planifie pannes + 'near-miss' (dérives qui se résorbent) pour un équipement."""
    prof = ROLE_PROFILES[dev["role"]]
    n = len(times)
    days = n * step_min / 1440
    lam = prof["annual_fail"] * mult * (1 + 0.15 * dev["age_years"]) * days / 365
    spd = 1440 // step_min                                    # échantillons par jour
    lo, hi = int(2 * spd), n - int(0.5 * spd)
    cand = []
    for _ in range(rng.poisson(lam)):
        cand.append(("failure", int(rng.integers(lo, hi))))
    for _ in range(rng.poisson(lam * SIM["near_miss_ratio"])):
        cand.append(("near_miss", int(rng.integers(lo, hi))))
    cand.sort(key=lambda x: x[1])

    events, busy = [], -10**9
    for kind, i_end in cand:
        ftype = choose_type(dev["role"], rng, allow_sudden=(kind == "failure"))
        spec = FAILURE_TYPES[ftype]
        sudden = kind == "failure" and rng.random() < spec["sudden_p"]
        pre_h = float(rng.uniform(*spec["precursor_h"])) if not sudden else 0.0
        pre = int(pre_h * 60 / step_min)
        i0 = max(0, i_end - pre)
        if i0 < busy + int(0.5 * spd):                        # pas de chevauchement
            continue
        ev = dict(kind=kind, ftype=ftype, i0=i0, i_end=i_end, sudden=sudden, pre_h=pre_h,
                  t_end=times[i_end], gamma=float(rng.uniform(1.2, 2.5)),
                  sev=1.0 if kind == "failure" else float(rng.uniform(0.3, 0.85)))
        if kind == "failure":
            silent = rng.random() < SIM["p_silent"]
            ev["silent"] = silent
            ev["react"] = reactive_timeline(times[i_end], prof, rng, silent)
            ev["i_repair"] = min(n, int((ev["react"]["solved"] - times[0]) / (times[1] - times[0])) + 1)
            busy = ev["i_repair"]
        else:
            busy = i_end
        events.append(ev)
    return events

# SIMULATION PRINCIPALE

WAZUH_RULES = {
    "disk_failure": dict(
        pre=[(8, 100101, "Erreur I/O disque", "kernel: blk_update_request: I/O error, dev sda, sector {n}", "kernel"),
             (7, 100102, "Secteurs illisibles (SMART)", "smartd[612]: Device: /dev/sda, {k} Currently unreadable (pending) sectors", "smartd")],
        term=(10, 100103, "Système de fichiers en lecture seule", "EXT4-fs error: I/O failure, remounting filesystem read-only", "kernel")),
    "disk_full": dict(
        pre=[(5, 100111, "Utilisation disque > 90%", "df: /var usage at {k}%", "disk")],
        term=(7, 100112, "Plus d'espace disponible", "No space left on device", "disk")),
    "memory_leak": dict(
        pre=[(5, 100121, "Utilisation du swap élevée", "kernel: swap usage {k}%", "memory"),
             (6, 100122, "Processus lent / swap thrashing", "systemd[1]: service watchdog timeout (pid {n})", "memory")],
        term=(9, 100123, "OOM killer déclenché", "kernel: Out of memory: Kill process {n} (java) score 912", "memory")),
    "overheating": dict(
        pre=[(6, 100131, "Température CPU élevée / throttling", "kernel: CPU{k}: Package temperature above threshold, cpu clock throttled", "thermal"),
             (6, 100132, "Alerte ventilateur", "fan: Fan {k} speed below threshold", "thermal")],
        term=(10, 100133, "Arrêt thermique", "thermal_zone: critical temperature reached, shutting down", "thermal")),
    "link_degradation": dict(
        pre=[(6, 100141, "Interface en flapping", "%LINK-3-UPDOWN: Interface Gi0/{k}, changed state to down", "network"),
             (5, 100142, "Erreurs CRC en hausse", "Gi0/{k}: CRC errors increasing ({n})", "network")],
        term=(8, 100143, "Interface inactive", "%LINK-3-UPDOWN: Interface Gi0/{k}, changed state to down (no recovery)", "network")),
    "hardware_sudden": dict(
        pre=[(6, 100151, "Erreur matérielle corrigée", "kernel: mce: [Hardware Error]: corrected error {n}", "hardware")],
        term=(10, 100152, "Erreur matérielle fatale", "kernel: Machine check events logged", "hardware")),
}
WAZUH_NOISE = [
    (3, 100010, "Connexion réussie", "sshd[{n}]: Accepted publickey for admin from 10.0.0.{k}", "authentication"),
    (5, 100011, "Échecs d'authentification multiples", "sshd[{n}]: Failed password for invalid user test from 10.0.0.{k}", "authentication"),
    (3, 100012, "Paquet installé", "dpkg: status installed package-{k}", "syscheck"),
    (4, 100013, "Session sudo ouverte", "sudo: pam_unix(sudo:session): session opened for user root", "sudo"),
]
WAZUH_AGENT_DOWN = (7, 100500, "Agent Wazuh déconnecté", "Agent disconnected", "wazuh")
WAZUH_AGENT_UP = (3, 100501, "Agent Wazuh reconnecté", "Agent reconnected", "wazuh")

TICKET_NOISE = [
    (2, "Demande de réinitialisation de mot de passe", "Demande > Compte", 1.2),
    (2, "Demande d'installation d'un logiciel", "Demande > Logiciel", 3.0),
    (2, "Demande de matériel périphérique", "Demande > Matériel", 6.0),
    (1, "Lenteur signalée", "Autre > Lenteur signalée", 2.5),
    (1, "Imprimante : bourrage / toner", "Autre > Périphérique", 3.0),
]


def wazuh_doc(ts, dev, spec, rng):
    level, rid, desc, tpl, grp = spec
    return dict(
        timestamp=ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(rng.integers(0, 1000)):03d}+0100",
        rule=dict(level=level, description=desc, id=str(rid), groups=["simulated", grp]),
        agent=dict(id=dev["agent_id"], name=dev["name"], ip=dev["ip"]),
        manager=dict(name="wazuh-manager"),
        id=f"{ts.timestamp():.3f}.{int(rng.integers(10**6, 10**7))}",
        full_log=tpl.format(n=int(rng.integers(1000, 99999)), k=int(rng.integers(1, 48))),
        location="simulated")


def simulate(inv, parent, args, rng):
    start = pd.Timestamp(args.start)
    step_min = args.step_min
    n = args.days * 1440 // step_min
    times = pd.date_range(start, periods=n, freq=f"{step_min}min")
    end = times[-1]
    hours = times.hour.to_numpy() + times.minute.to_numpy() / 60
    workday = np.isin(times.dayofweek, SIM["work_days"])
    shape = np.exp(-((hours - 12) / 3.8) ** 2 / 2)
    load_base = np.where(workday, 0.2 + 0.8 * shape, 0.12 + 0.1 * shape)

    uid_idx = {u: i for i, u in enumerate(inv["uid"])}
    devs = inv.to_dict("records")

    # --- 6.1 vérité cachée : événements par équipement ---------------------------------
    events = {}
    for d in devs:
        if d["virtual"]:
            events[d["uid"]] = []
        else:
            events[d["uid"]] = plan_events(d, times, step_min, args.failure_multiplier, rng)

    # indisponibilité propre puis héritée des parents (cascade)
    own_down = {d["uid"]: np.zeros(n, bool) for d in devs}
    for uid, evs in events.items():
        for ev in evs:
            if ev["kind"] == "failure":
                own_down[uid][ev["i_end"]:ev["i_repair"]] = True
    reach_down, memo = {}, {}

    def unreachable(uid):
        if uid in memo:
            return memo[uid]
        m = own_down[uid].copy()
        p = parent.get(uid)
        if p:
            m |= unreachable(p)
        memo[uid] = m
        return m

    for d in devs:
        reach_down[d["uid"]] = unreachable(d["uid"])

    # --- 6.2 émetteurs --------------------------------------------------------------------
    metrics_frames, trig_rows, wazuh, tickets, truth = [], [], [], [], []
    tid = [0]

    def new_ticket(d, name, ttype, cat, opened, takeinto_s, solved, src, prio=None):
        if opened is None or opened > end:
            return None
        tid[0] += 1
        status, solve_s, solvedate, closedate = 2, None, None, None
        if solved is not None and solved <= end:
            status, solvedate = 5, solved
            solve_s = (solved - opened).total_seconds()
            closed = solved + timedelta(days=int(rng.integers(1, 4)))
            if closed <= end:
                status, closedate = 6, closed
        prio = prio or ROLE_PROFILES.get(d["role"], {}).get("priority", 3)
        tickets.append(dict(
            id=tid[0], name=name, date=opened, solvedate=solvedate, closedate=closedate, status=status,
            type=ttype, urgency=min(5, prio), impact=min(5, prio), priority=prio, itilcategories=cat,
            requesttypes=("Supervision (Zabbix)" if src == "monitoring" else
                          ("Téléphone" if rng.random() < 0.5 else "E-mail")),
            takeintoaccount_delay_stat=takeinto_s, solve_delay_stat=solve_s,
            itemtype=d["itemtype"], items_id=d["glpi_id"], asset_name=d["name"],
            requester=f"user_{int(rng.integers(1, 25)):02d}"))
        return tid[0]

    for d in devs:
        if d["virtual"]:
            continue
        uid, prof = d["uid"], ROLE_PROFILES[d["role"]]
        m = healthy_metrics(d, times, load_base, rng)

        # -- événements de cet équipement
        for ev in events[uid]:
            sl = slice(ev["i0"], ev["i_end"] + 1 if ev["kind"] == "near_miss" else ev["i_end"])
            if ev["pre_h"] > 0 and sl.stop - sl.start > 1:
                x = np.linspace(0, 1, sl.stop - sl.start)
                apply_degradation(m, ev["ftype"], sl, ev["sev"] * x ** ev["gamma"], rng)

            spec = FAILURE_TYPES[ev["ftype"]]
            t0 = times[ev["i0"]]
            win_h = max(0.0, (ev["t_end"] - t0).total_seconds() / 3600)
            row = dict(event_uid=f"E{len(truth)+1:04d}", asset_uid=uid, asset_name=d["name"], role=d["role"],
                       kind=ev["kind"], failure_type=ev["ftype"], degradation_start=t0 if ev["pre_h"] > 0 else pd.NaT,
                       failure_time=ev["t_end"], sudden=ev["sudden"], root_cause_asset="", ticket_id=np.nan)

            # -- Wazuh : signes avant-coureurs (uniquement si agent / syslog)
            if d["wazuh_agent"] and ev["pre_h"] > 0:
                k = rng.poisson((4 + 0.1 * win_h) * (ev["sev"] if ev["kind"] == "near_miss" else 1))
                for u in rng.beta(2.5, 1.0, k):
                    ts = t0 + timedelta(hours=float(u * win_h))
                    wazuh.append(wazuh_doc(ts, d, WAZUH_RULES[ev["ftype"]]["pre"][int(rng.integers(0, len(WAZUH_RULES[ev["ftype"]]["pre"])))], rng))

            if ev["kind"] == "failure":
                if d["wazuh_agent"]:
                    wazuh.append(wazuh_doc(ev["t_end"], d, WAZUH_RULES[ev["ftype"]]["term"], rng))
                    wazuh.append(wazuh_doc(ev["t_end"] + timedelta(minutes=10), d, WAZUH_AGENT_DOWN, rng))
                    rep = times[min(ev["i_repair"], n - 1)]
                    if ev["i_repair"] < n:
                        wazuh.append(wazuh_doc(rep, d, WAZUH_AGENT_UP, rng))
                r = ev["react"]
                row["repair_time"] = times[min(ev["i_repair"], n - 1)]
                if not ev["silent"]:
                    row["ticket_id"] = new_ticket(d, f"[{d['name']}] {spec['label']}", 1, spec["category"],
                                                  r["opened"], r["takeinto_s"], r["solved"], r["source"])
                # cascade : équipements enfants rendus injoignables
                if d["role"] in NETWORK_ROLES:
                    for c in devs:
                        if parent.get(c["uid"]) == uid and not c["virtual"]:
                            truth.append(dict(event_uid=f"E{len(truth)+1:04d}", asset_uid=c["uid"], asset_name=c["name"],
                                              role=c["role"], kind="cascade_victim", failure_type="parent_down",
                                              degradation_start=pd.NaT, failure_time=ev["t_end"], sudden=True,
                                              root_cause_asset=d["name"], repair_time=row["repair_time"],
                                              ticket_id=np.nan))
                            if c["wazuh_agent"]:
                                wazuh.append(wazuh_doc(ev["t_end"] + timedelta(minutes=8), c, WAZUH_AGENT_DOWN, rng))
                            if not ev["silent"] and rng.random() < SIM["p_child_ticket"]:
                                off = timedelta(minutes=float(rng.uniform(0, 60)))
                                tkt = new_ticket(c, f"[{c['name']}] Injoignable", 1, "Réseau > Injoignable",
                                                 next_working_time(r["opened"] + off, rng), lognormal(rng, 30, 0.8) * 60,
                                                 r["solved"] + timedelta(minutes=float(rng.uniform(0, 30))), "user")
                                truth[-1]["ticket_id"] = tkt
            else:  # near-miss : parfois un utilisateur signale une "lenteur"
                if rng.random() < 0.2:
                    op = next_working_time(ev["t_end"] - timedelta(hours=float(rng.uniform(1, 10))), rng)
                    row["ticket_id"] = new_ticket(d, f"[{d['name']}] Lenteur signalée", 1, "Autre > Lenteur signalée",
                                                  op, lognormal(rng, 30, 0.8) * 60, op + timedelta(hours=lognormal(rng, 3, 0.7)), "user")
                row["repair_time"] = pd.NaT
            truth.append(row)

        # -- bruit Wazuh de fond
        if d["wazuh_agent"] and prof["noise_day"] > 0:
            for _ in range(rng.poisson(prof["noise_day"] * args.days)):
                ts = start + timedelta(minutes=float(rng.uniform(0, args.days * 1440)))
                wazuh.append(wazuh_doc(ts, d, WAZUH_NOISE[int(rng.integers(0, len(WAZUH_NOISE)))], rng))

        # -- Zabbix : indisponibilité et métriques
        down = reach_down[uid]
        if d["zabbix_monitored"]:
            for k in m:
                m[k] = np.where(down, np.nan, m[k])
            m["ping_up"] = (~down).astype(float)
            fr = pd.DataFrame(m)
            fr.insert(0, "host", d["name"])
            fr.insert(0, "timestamp", times)
            for c in ("cpu_pct", "ram_pct", "disk_pct", "temp_c", "latency_ms", "packet_loss_pct"):
                fr[c] = fr[c].round(2)
            metrics_frames.append(fr)
            with np.errstate(invalid="ignore"):
                for name, met, op, thr, min_len, sev in ZABBIX_TRIGGERS:
                    arr = m[met]
                    mask = (arr > thr) if op == ">" else (arr < thr)
                    for fire, clear in runs(mask, min_len):
                        trig_rows.append(dict(timestamp=times[fire], host=d["name"], trigger=name, severity=sev, status="PROBLEM"))
                        if clear < n:
                            trig_rows.append(dict(timestamp=times[clear], host=d["name"], trigger=name, severity=sev, status="OK"))

    # --- 6.3 tickets de bruit (demandes sans rapport avec une panne) -----------------
    real = [d for d in devs if not d["virtual"]]
    n_noise = rng.poisson(SIM["noise_tickets_per_month"] * args.days / 30)
    for _ in range(n_noise):
        d = real[int(rng.integers(0, len(real)))]
        ttype, title, cat, med = TICKET_NOISE[int(rng.integers(0, len(TICKET_NOISE)))]
        op = next_working_time(start + timedelta(minutes=float(rng.uniform(0, args.days * 1440))), rng)
        new_ticket(d, f"[{d['name']}] {title}", ttype, cat, op, lognormal(rng, 20, 0.8) * 60,
                   op + timedelta(hours=lognormal(rng, med, 0.8)), "user", prio=2)

    metrics = pd.concat(metrics_frames, ignore_index=True) if metrics_frames else pd.DataFrame()
    return dict(
        metrics=metrics,
        triggers=pd.DataFrame(trig_rows).sort_values("timestamp") if trig_rows else pd.DataFrame(),
        wazuh=sorted(wazuh, key=lambda x: x["timestamp"]),
        tickets=pd.DataFrame(tickets).sort_values("date").reset_index(drop=True) if tickets else pd.DataFrame(),
        truth=pd.DataFrame(truth), start=start, end=end)

# BASELINE (situation de référence) À PARTIR DES TICKETS + TRIGGERS

def compute_baseline(sim, args):
    tk, truth, trig = sim["tickets"], sim["truth"], sim["triggers"]
    rep = {}
    inc = tk[(tk["type"] == 1) & (tk["itilcategories"].isin(FAILURE_CATEGORIES))].copy()
    inc["mois"] = pd.to_datetime(inc["date"]).dt.to_period("M").astype(str)
    hrs = inc["solve_delay_stat"].dropna() / 3600
    rep["periode"] = f"{sim['start'].date()} -> {sim['end'].date()} ({args.days} jours)"
    rep["tickets_total"] = int(len(tk))
    rep["incidents_pannes"] = int(len(inc))
    rep["incidents_par_mois"] = inc.groupby("mois").size().to_dict()
    rep["mttr_h"] = {"moyenne": round(hrs.mean(), 2), "mediane": round(hrs.median(), 2),
                     "p90": round(hrs.quantile(0.9), 2)} if len(hrs) else {}
    tia = inc["takeintoaccount_delay_stat"].dropna() / 60
    rep["prise_en_compte_min"] = {"moyenne": round(tia.mean(), 1), "mediane": round(tia.median(), 1)} if len(tia) else {}
    rep["mttr_par_categorie_h"] = (inc.assign(h=inc["solve_delay_stat"] / 3600).groupby("itilcategories")["h"]
                                   .agg(["count", "median"]).round(2).to_dict("index"))
    inc_sorted = inc.sort_values("date")
    prev = inc_sorted.groupby("asset_name")["date"].shift(1)
    rep["recurrence_30j_pct"] = round(float(((pd.to_datetime(inc_sorted["date"]) - pd.to_datetime(prev)).dt.days <= 30).mean() * 100), 1) if len(inc) else None
    rep["detecte_par_supervision_pct"] = round(float((inc["requesttypes"] == "Supervision (Zabbix)").mean() * 100), 1) if len(inc) else None
    rep["preavis_moyen_h"] = 0.0  # par construction : la réaction commence APRÈS la panne

    # modèle de référence à seuils (Zabbix) évalué contre la vérité terrain
    H = pd.Timedelta(hours=SIM["alert_horizon_h"])
    pb = trig[(trig["status"] == "PROBLEM") & (trig["trigger"] != "Hôte injoignable")] if len(trig) else trig
    fails = truth[(truth["kind"] == "failure")]
    mon_hosts = set(sim["metrics"]["host"].unique()) if len(sim["metrics"]) else set()
    fails_mon = fails[fails["asset_name"].isin(mon_hosts)]
    lead, caught = [], 0
    for _, f in fails_mon.iterrows():
        a = pb[(pb["host"] == f["asset_name"]) & (pb["timestamp"] >= f["failure_time"] - H) & (pb["timestamp"] < f["failure_time"])]
        if len(a):
            caught += 1
            lead.append((f["failure_time"] - a["timestamp"].min()).total_seconds() / 3600)
    tp = 0
    for _, a in pb.iterrows():
        ff = fails[(fails["asset_name"] == a["host"]) & (fails["failure_time"] >= a["timestamp"]) & (fails["failure_time"] <= a["timestamp"] + H)]
        tp += len(ff) > 0
    rep["reference_seuils_zabbix"] = dict(
        horizon_h=SIM["alert_horizon_h"], pannes_supervisees=int(len(fails_mon)),
        pannes_precedees_dune_alerte=int(caught),
        rappel_pct=round(100 * caught / max(1, len(fails_mon)), 1),
        alertes_total=int(len(pb)), alertes_vraies=int(tp),
        precision_pct=round(100 * tp / max(1, len(pb)), 1),
        preavis_median_h=round(float(np.median(lead)), 1) if lead else None)
    return rep


def baseline_markdown(rep) -> str:
    r = rep["reference_seuils_zabbix"]
    L = ["# Situation de référence (baseline) — données SIMULÉES", "",
         f"**Période simulée** : {rep['periode']}  ",
         f"**Tickets au total** : {rep['tickets_total']} dont **{rep['incidents_pannes']} incidents de panne**", "",
         "## 1. Supervision réactive actuelle (GLPI)", "",
         "| Indicateur | Valeur |", "|---|---|",
         f"| MTTR moyen / médian / P90 (h) | {rep['mttr_h'].get('moyenne')} / {rep['mttr_h'].get('mediane')} / {rep['mttr_h'].get('p90')} |",
         f"| Prise en compte moyenne / médiane (min) | {rep['prise_en_compte_min'].get('moyenne')} / {rep['prise_en_compte_min'].get('mediane')} |",
         f"| Récurrence à 30 jours (%) | {rep['recurrence_30j_pct']} |",
         f"| Incidents détectés par la supervision (%) | {rep['detecte_par_supervision_pct']} |",
         f"| Préavis moyen (h) | {rep['preavis_moyen_h']} (réactif : 0 par construction) |", "",
         "### Incidents par mois", "", "| Mois | Incidents |", "|---|---|"]
    L += [f"| {k} | {v} |" for k, v in rep["incidents_par_mois"].items()]
    L += ["", "### MTTR médian par catégorie", "", "| Catégorie | N | MTTR médian (h) |", "|---|---|---|"]
    L += [f"| {k} | {int(v['count'])} | {v['median']} |" for k, v in rep["mttr_par_categorie_h"].items()]
    L += ["", f"## 2. Modèle de référence à seuils (Zabbix, horizon {r['horizon_h']} h)", "",
          "| Indicateur | Valeur |", "|---|---|",
          f"| Pannes sur équipements supervisés | {r['pannes_supervisees']} |",
          f"| Pannes précédées d'une alerte (rappel) | {r['pannes_precedees_dune_alerte']} ({r['rappel_pct']} %) |",
          f"| Alertes émises / alertes justifiées (précision) | {r['alertes_total']} / {r['alertes_vraies']} ({r['precision_pct']} %) |",
          f"| Préavis médian (h) | {r['preavis_median_h']} |", "",
          "> Ces valeurs sont issues d'une simulation : elles servent de point de comparaison pour le modèle ML "
          "(mêmes métriques, même période, mêmes équipements), pas de mesure de performance réelle."]
    return "\n".join(L)

# main

def main():
    ap = argparse.ArgumentParser(description="Simulation GLPI + Zabbix + Wazuh depuis l'inventaire GLPI")
    ap.add_argument("--source", choices=["api", "csv", "mock"], default="mock")
    ap.add_argument("--glpi-url"); ap.add_argument("--app-token"); ap.add_argument("--user-token")
    ap.add_argument("--insecure", action="store_true", help="ne pas vérifier le certificat HTTPS")
    ap.add_argument("--itemtypes", default="Computer,NetworkEquipment", help="ex: Computer,NetworkEquipment,Printer")
    ap.add_argument("--inventory-csv"); ap.add_argument("--topology", help="CSV name,parent (surcharge)")
    ap.add_argument("--start", default="2026-04-01"); ap.add_argument("--days", type=int, default=180)
    ap.add_argument("--step-min", type=int, default=15)
    ap.add_argument("--failure-multiplier", type=float, default=6.0,
                    help="multiplie les taux de panne pour obtenir assez d'événements (à justifier !)")
    ap.add_argument("--seed", type=int, default=42); ap.add_argument("--out", default="out")
    args = ap.parse_args()

    rng = np.random.default_rng(args.seed)
    os.makedirs(args.out, exist_ok=True)

    if args.source == "api":
        try:
            raw = fetch_inventory_api(args)
        except Exception as e:  # message clair plutôt qu'une trace Python
            code = getattr(getattr(e, "response", None), "status_code", None)
            hints = {401: "Tokens refusés : vérifiez App-Token (Configuration > Générale > API > Clients API), "
                          "le user_token (Préférences de l'utilisateur > Clé d'accès distant) et que l'IP de cette "
                          "machine est autorisée dans le client API.",
                     404: "URL introuvable : l'URL doit pointer vers GLPI, ex. http://serveur/glpi",
                     400: "Requête refusée : vérifiez que l'API REST est activée dans GLPI."}
            sys.exit(f"[erreur API GLPI] {type(e).__name__}: {e}\n-> {hints.get(code, 'Vérifiez URL, réseau, certificat (--insecure pour un certificat auto-signé).')}")
    elif args.source == "csv":
        if not args.inventory_csv:
            sys.exit("--inventory-csv requis avec --source csv")
        raw = load_inventory_csv(args.inventory_csv)
    else:
        raw = make_mock_inventory(rng)

    inv = build_inventory(raw, rng, pd.Timestamp(args.start))
    inv, parent = build_topology(inv, args.topology)
    print(f"[inventaire] {int((~inv['virtual']).sum())} équipements, rôles : "
          f"{inv[~inv['virtual']]['role'].value_counts().to_dict()}")

    sim = simulate(inv, parent, args, rng)
    rep = compute_baseline(sim, args)

    o = args.out
    inv.drop(columns=["virtual"]).to_csv(f"{o}/inventory.csv", index=False)
    inv[["name", "role", "site", "parent_name"]].to_csv(f"{o}/topology.csv", index=False)
    sim["metrics"].to_csv(f"{o}/zabbix_metrics.csv", index=False)
    sim["triggers"].to_csv(f"{o}/zabbix_triggers.csv", index=False)
    with open(f"{o}/wazuh_alerts.jsonl", "w", encoding="utf-8") as f:
        for a in sim["wazuh"]:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")
    sim["tickets"].to_csv(f"{o}/glpi_tickets.csv", index=False)
    sim["truth"].to_csv(f"{o}/ground_truth.csv", index=False)
    with open(f"{o}/baseline_report.json", "w", encoding="utf-8") as f:
        json.dump(rep, f, ensure_ascii=False, indent=2, default=str)
    with open(f"{o}/baseline_report.md", "w", encoding="utf-8") as f:
        f.write(baseline_markdown(rep))
    with open(f"{o}/config_used.json", "w", encoding="utf-8") as f:
        json.dump(dict(args=vars(args) | {"app_token": "***", "user_token": "***"},
                       role_profiles=ROLE_PROFILES, sim=SIM,
                       failure_types={k: {kk: vv for kk, vv in v.items()} for k, v in FAILURE_TYPES.items()},
                       zabbix_triggers=ZABBIX_TRIGGERS), f, ensure_ascii=False, indent=2, default=str)

    t = sim["truth"]
    print(f"[sortie] {o}/ : métriques={len(sim['metrics'])} lignes, triggers={len(sim['triggers'])}, "
          f"alertes Wazuh={len(sim['wazuh'])}, tickets={len(sim['tickets'])}")
    print(f"[vérité] pannes={int((t.kind=='failure').sum())}, near-miss={int((t.kind=='near_miss').sum())}, "
          f"victimes de cascade={int((t.kind=='cascade_victim').sum())}")
    print("\n" + baseline_markdown(rep))


if __name__ == "__main__":
    main()
