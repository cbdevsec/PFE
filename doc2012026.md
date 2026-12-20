# Stress test GLPI, Zabbix et Wazuh sous Docker (Linux) : guide pas à pas

Dec 12, 2026 · @ellie

## Objectif et prérequis

Ce guide reproduit sur une machine Linux avec Docker le stress test fait pendant le projet : envoyer des dizaines ou des centaines d'alertes Wazuh et de problèmes Zabbix, puis vérifier que chacun crée un ticket dans GLPI. Il mesure trois choses : le nombre de tickets créés par rapport aux événements envoyés, le temps que met le dernier ticket à arriver, et les erreurs.

Ordre de travail :

1.  Repérer les noms des conteneurs et préparer les variables.

2.  GLPI : activer l'API et créer les deux jetons.

3.  Wazuh : installer l'intégration custom-glpi et une règle de test.

4.  Zabbix : créer l'hôte de test, le trigger, le média et l'action.

5.  Installer le script de stress et vérifier l'accès avec --check.

6.  Lancer les paliers (50, 200, 500) et noter les résultats.

7.  Nettoyer.

Prérequis sur la machine :

•  Docker et Docker Compose fonctionnent, et docker ps répond sans sudo (sinon ajouter l'utilisateur au groupe docker, puis rouvrir la session).

•  GLPI (avec sa base MariaDB), Zabbix (serveur, base PostgreSQL, interface web) et Wazuh (manager, indexer, dashboard) tournent en conteneurs.

•  Python 3, sans module externe, pour le script de la section « Étape 4 ».

•  Un compte administrateur dans les trois outils.

•  Une instance de test : le stress test crée des centaines de tickets, qu'il faudra purger à la fin.

## Noms des conteneurs et variables

Les noms ci-dessous sont ceux du PC du projet. Sur la machine du stage, ils peuvent différer : relevez-les d'abord.

docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Ports}}'
 docker network ls

| Variable  | Rôle  | Valeur sur le PC du projet  | Où la  vérifier  |
| ---------------------- | ------------------------------------------------ | ------------------------------------------------ | -------------------------------------------------------- |
| GLPI_URL  | Adresse de  l'API de GLPI vue depuis la machine | http://localhost:8080/apirest.php (à confirmer) | Colonne Ports  de glpi-app : le port publié vers l'hôte |
| WAZUH_CONTAINER  | Conteneur du manager Wazuh  | single-node-wazuh.manager-1  | Image wazuh/wazuh-manager  |
| Conteneur Zabbix  | Serveur Zabbix  | zabbix-docker-zabbix-server-1  | Image zabbix-server, port 10051->10051 publié  |
| ZBX_SERVER,  ZBX_PORT | Où envoyer les  valeurs Zabbix  | 127.0.0.1,  10051  | Le port 10051  doit être publié vers l'hôte  |
| Réseau de GLPI  | Réseau Docker partagé  | glpi-zabbix-wazuh_glpi-network  | docker network ls  |

**Connecter Wazuh et Zabbix au réseau de GLPI.** Wazuh et Zabbix appellent GLPI par son nom (http://glpi-app), donc leurs conteneurs doivent être sur le même réseau. Si Docker répond « already exists », la connexion est déjà faite.

docker network connect glpi-zabbix-wazuh_glpi-network single-node-wazuh.manager-1
 docker network connect glpi-zabbix-wazuh_glpi-network zabbix-docker-zabbix-server-1

Cette connexion est perdue si le conteneur est recréé (docker compose up --force-recreate). Pour la rendre permanente, déclarez le réseau de GLPI comme réseau externe dans le docker-compose.yml de Wazuh et de Zabbix.

**Vérifier que Wazuh voit GLPI :**

docker exec single-node-wazuh.manager-1 curl -s -o /dev/null -w '%{http_code}\n' http://glpi-app/apirest.php

Un code 200 (ou 400) signifie que GLPI répond.

**Définir les variables du shell.** read -s évite d'écrire les jetons dans l'historique des commandes.

read -rsp 'App-Token GLPI: ' APP_TOKEN; echo; export APP_TOKEN
 read -rsp 'User-Token GLPI: ' USER_TOKEN; echo; export USER_TOKEN
 export GLPI_URL='http://localhost:8080/apirest.php'
 export WAZUH_CONTAINER='single-node-wazuh.manager-1'
 export ZBX_SERVER='127.0.0.1'
 export ZBX_PORT='10051'

Ces variables n'existent que dans le terminal en cours : il faut les redéfinir après l'avoir fermé.

## Étape 1 : GLPI, API et jetons

GLPI expose une API REST. Wazuh, Zabbix et le script de stress l'utilisent avec deux jetons, qui se créent dans GLPI.

1.  **Activer l'API** : Configuration → Générale → onglet API. Mettre « Activer l'API REST » sur Oui, et « Activer la connexion avec un jeton externe » sur Oui. Enregistrer.

2.  **Créer le client API et l'App-Token** : dans la même page, « Ajouter un client API ». Nom integration, actif. Plage d'adresses IPv4 : 127.0.0.1 pour la machine locale, et 172.16.0.1 à 172.31.255.254 pour les réseaux Docker (une adresse hors plage donne l'erreur ERROR_NOT_ALLOWED_IP ou ERROR_WRONG_APP_TOKEN_PARAMETER). Enregistrer, rouvrir le client, cocher « Régénérer » à côté du jeton d'application, enregistrer, et copier la valeur : c'est l'**App-Token**.

3.  **Créer l'utilisateur et le User-Token** : Administration → Utilisateurs, créer integration avec un profil qui peut créer des tickets (en laboratoire, Super-Admin). Se connecter avec cet utilisateur, ouvrir Préférences → Clés d'accès distant, cocher « Régénérer » pour le jeton d'API, enregistrer, et copier la valeur : c'est le **User-Token**.

4.  **Tester** :

curl -s -H "App-Token: $APP_TOKEN" -H "Authorization: user_token $USER_TOKEN" "$GLPI_URL/initSession"

La réponse attendue est {"session_token":"..."}.

| Réponse  | Cause  | Correction  |
| ----------------------------------- | ------------------------------------------------------------------------------------- | ------------------------------------------------ |
| ERROR_WRONG_APP_TOKEN_PARAMETER  | App-Token faux  ou régénéré, ou adresse de l'appelant hors de la plage du client API | Recopier le  jeton, élargir la plage d'adresses |
| ERROR_GLPI_LOGIN_USER_TOKEN  | User-Token  faux, ou connexion par jeton externe désactivée  | Recopier le  jeton, activer l'option  |
| ERROR_API_DISABLED ou page d'erreur | API REST non activée  | Activer l'API (point 1)  |

Les jetons ne se réaffichent pas après avoir quitté la page : copiez-les immédiatement dans un gestionnaire de mots de passe. Si vous les régénérez plus tard, il faudra les mettre à jour dans Wazuh, dans le type de média Zabbix et dans les variables du shell.

## Étape 2 : Wazuh

Le manager Wazuh appelle un script pour chaque alerte dont le niveau atteint un seuil. Ce script crée le ticket dans GLPI. Une règle de test, qui produit une alerte par ligne contenant STRESSTEST, permet de générer autant d'alertes que voulu.

### 2.1 Les deux scripts d'intégration

Créez ces deux fichiers dans un même dossier, avec ces noms exacts (le premier n'a pas d'extension).

custom-glpi : enveloppe obligatoire, qui lance le Python intégré à Wazuh.

\#!/bin/sh
 \# Wrapper standard Wazuh : lance custom-glpi.py avec le Python embarqué
 WPYTHON_BIN="framework/python/bin/python3"
 DIR_NAME="$(cd "$(dirname "$0")"; pwd -P)"
 SCRIPT_NAME="$(basename "$0")"
 WAZUH_PATH="$(cd "${DIR_NAME}/.."; pwd)"
 "${WAZUH_PATH}/${WPYTHON_BIN}" "${DIR_NAME}/${SCRIPT_NAME}.py" "$@"

custom-glpi.py : ouvre une session GLPI, crée un ticket de type incident, puis ferme la session.

\#!/usr/bin/env python3
 \# Intégration Wazuh -> GLPI : crée un ticket pour chaque alerte reçue.
 \# Appelé par Wazuh : custom-glpi <fichier_alerte> <api_key> <hook_url>
 \# api_key = 'APP_TOKEN:USER_TOKEN'  hook_url = 'http://glpi-app/apirest.php'
 import json
 import sys
 import requests

 LOG = '/var/ossec/logs/integrations.log'

 def priority(level):
  # niveau Wazuh -> priorité GLPI (1 très basse ... 6 majeure)
  if level >= 13: return 6
  if level >= 12: return 5
  if level >= 10: return 4
  if level >= 7: return 3
  return 2

 def log(msg):
  with open(LOG, 'a') as f:
  f.write(f'custom-glpi: {msg}\n')

 def main():
  alert_file, api_key, base_url = sys.argv[1], sys.argv[2], sys.argv[3].rstrip('/')
  app_token, user_token = api_key.split(':', 1)

  with open(alert_file) as f:
  alert = json.load(f)

  rule = alert.get('rule', {})
  agent = alert.get('agent', {})
  level = int(rule.get('level', 0))

  title = f'[Wazuh] {rule.get("description", "Alerte")} - {agent.get("name", "manager")}'
  content = (
  f'<b>Règle</b> : {rule.get("id")} (niveau {level})<br>'
  f'<b>Description</b> : {rule.get("description")}<br>'
  f'<b>Agent</b> : {agent.get("name")} ({agent.get("ip", "n/a")})<br>'
  f'<b>Groupes</b> : {", ".join(rule.get("groups", []))}<br>'
  f'<b>Date</b> : {alert.get("timestamp")}<br>'
  f'<b>Log</b> : {alert.get("full_log", "")}<br>'
  )

  headers = {'App-Token': app_token, 'Content-Type': 'application/json'}

  # 1) ouvrir une session
  r = requests.get(f'{base_url}/initSession',
  headers={**headers, 'Authorization': f'user_token {user_token}'},
  timeout=10)
  if r.status_code != 200:
  raise Exception(f'initSession {r.status_code}: {r.text[:200]}')
  headers['Session-Token'] = r.json()['session_token']

  try:
  # 2) créer le ticket (type 1 = incident)
  ticket = {'input': {
  'name': title,
  'content': content,
  'type': 1,
  'urgency': priority(level),
  'impact': priority(level),
  'priority': priority(level),
  }}
  opened = alert.get('timestamp', '')[:19].replace('T', ' ')
  if opened:
  ticket['input']['date'] = opened
  r = requests.post(f'{base_url}/Ticket', headers=headers, json=ticket, timeout=10)
  r.raise_for_status()
  log(f'ticket créé id={r.json().get("id")} règle={rule.get("id")}')
  finally:
  # 3) fermer la session
  requests.get(f'{base_url}/killSession', headers=headers, timeout=10)

 if __name__ == '__main__':
  try:
  main()
  except Exception as e:
  log(f'ERREUR {e}')
  sys.exit(1)

La priorité du ticket vient du niveau de l'alerte : 7 à 9 moyenne, 10 à 11 haute, 12 très haute, 13 et plus majeure. La date d'ouverture est celle de l'alerte. Chaque résultat (ticket créé id=... ou ERREUR ...) est écrit dans /var/ossec/logs/integrations.log.

Copiez les fichiers dans le manager et donnez-leur les bons droits. Sans root:wazuh et 750, Wazuh refuse de les lancer.

docker cp custom-glpi "$WAZUH_CONTAINER":/var/ossec/integrations/
 docker cp custom-glpi.py "$WAZUH_CONTAINER":/var/ossec/integrations/
 docker exec "$WAZUH_CONTAINER" chown root:wazuh /var/ossec/integrations/custom-glpi /var/ossec/integrations/custom-glpi.py
 docker exec "$WAZUH_CONTAINER" chmod 750 /var/ossec/integrations/custom-glpi /var/ossec/integrations/custom-glpi.py

Si les fichiers ont été écrits sous Windows, retirez les fins de ligne \r : docker exec "$WAZUH_CONTAINER" sed -i 's/\r$//' /var/ossec/integrations/custom-glpi /var/ossec/integrations/custom-glpi.py.

**Test direct du script**, sans passer par Wazuh :

printf '%s' '{"timestamp":"2026-12-12T16:20:00.000+0000","rule":{"id":"100001","level":10,"description":"Test alerte Wazuh vers GLPI","groups":["test"]},"agent":{"id":"000","name":"wazuh-manager","ip":"127.0.0.1"},"full_log":"Ceci est un test"}' > alert.json
 docker cp alert.json "$WAZUH_CONTAINER":/tmp/alert.json
 docker exec "$WAZUH_CONTAINER" /var/ossec/integrations/custom-glpi /tmp/alert.json "$APP_TOKEN:$USER_TOKEN" http://glpi-app/apirest.php
 docker exec "$WAZUH_CONTAINER" tail -n 3 /var/ossec/logs/integrations.log

Vous devez lire custom-glpi: ticket créé id=..., et voir le ticket dans GLPI (Assistance → Tickets). Si le journal affiche ERREUR initSession 400, retournez à l'étape 1.

### 2.2 La règle de test

Créez stress_rules.xml : chaque ligne de journal contenant STRESSTEST déclenche une alerte de niveau 10, donc un ticket.

<group name="local,stress,">
  <rule id="100100" level="10">
  <match>STRESSTEST</match>
  <description>Stress test Wazuh vers GLPI</description>
  </rule>
 </group>

docker cp stress_rules.xml "$WAZUH_CONTAINER":/var/ossec/etc/rules/stress_rules.xml
 docker exec "$WAZUH_CONTAINER" chown root:wazuh /var/ossec/etc/rules/stress_rules.xml
 docker exec "$WAZUH_CONTAINER" chmod 660 /var/ossec/etc/rules/stress_rules.xml
 docker exec "$WAZUH_CONTAINER" /var/ossec/bin/wazuh-analysisd -t
 docker exec "$WAZUH_CONTAINER" touch /var/log/test-glpi.log

Le test -t ne doit afficher aucune erreur (une ligne INFO sur la mémoire est normale).

### 2.3 Configuration du manager

Dans la configuration Docker officielle, le manager recopie son ossec.conf au démarrage depuis config/wazuh_cluster/wazuh_manager.conf (dans le dossier single-node). Modifiez **ce fichier**, pas celui du conteneur, sinon la modification est perdue au prochain redémarrage. Ajoutez avant la dernière balise </ossec_config>, en un seul exemplaire (un bloc <integration> en double ou sans hook_url ni api_key casse l'intégration) :

  <integration>
  <name>custom-glpi</name>
  <hook_url>http://glpi-app/apirest.php</hook_url>
  <api_key>APP_TOKEN:USER_TOKEN</api_key>
  <level>7</level>
  <alert_format>json</alert_format>
  </integration>

  <localfile>
  <log_format>syslog</log_format>
  <location>/var/log/test-glpi.log</location>
  </localfile>

Remplacez APP_TOKEN:USER_TOKEN par vos deux jetons, sans espace autour des deux-points. level 7 envoie à GLPI les alertes de niveau 7 et plus. Puis redémarrez et vérifiez :

docker restart "$WAZUH_CONTAINER"
 sleep 240
 docker exec "$WAZUH_CONTAINER" grep -c custom-glpi /var/ossec/etc/ossec.conf
 docker exec "$WAZUH_CONTAINER" grep -c test-glpi /var/ossec/etc/ossec.conf
 docker exec "$WAZUH_CONTAINER" /var/ossec/bin/wazuh-control status | grep -E 'integratord|logcollector|analysisd|apid'

Attendu : 1, 1, puis les quatre démons à running. Le manager met plusieurs minutes à recopier sa configuration après le démarrage : si un des deux compteurs vaut 0 alors que le fichier est correct, attendez, puis copiez à la main si besoin :

docker exec "$WAZUH_CONTAINER" cp /wazuh-config-mount/etc/ossec.conf /var/ossec/etc/ossec.conf
 docker exec "$WAZUH_CONTAINER" chown root:wazuh /var/ossec/etc/ossec.conf
 docker exec "$WAZUH_CONTAINER" chmod 660 /var/ossec/etc/ossec.conf
 docker exec "$WAZUH_CONTAINER" /var/ossec/bin/wazuh-control restart

### 2.4 Vérification avec trois alertes

for i in 1 2 3; do echo "$(LC_ALL=C date '+%b %d %H:%M:%S') srv stress[$i]\: STRESSTEST n=$i verif"; done > /tmp/s.log
 docker cp /tmp/s.log "$WAZUH_CONTAINER":/tmp/s.log
 docker exec "$WAZUH_CONTAINER" sh -c 'cat /tmp/s.log >> /var/log/test-glpi.log'
 sleep 20
 docker exec "$WAZUH_CONTAINER" tail -n 4 /var/ossec/logs/integrations.log

Vous devez voir trois lignes ticket créé id=... règle=100100 et trois tickets « [Wazuh] Stress test Wazuh vers GLPI » dans GLPI.

## Étape 3 : Zabbix

On simule une panne en envoyant des valeurs à un élément « trapper ». Une valeur 1 déclenche un problème, une valeur 0 le résout. Chaque problème déclenche une action, qui appelle le webhook GLPI et crée un ticket.

### 3.1 L'hôte et l'élément trapper

Dans l'interface Zabbix (port 8081 dans notre installation) :

1.  **Data collection → Hosts → Create host**. Nom : stress-host. Groupe : par exemple Linux servers. Pas d'interface nécessaire.

2.  Sur cet hôte, **Items → Create item** : nom stress.value, type **Zabbix trapper**, clé stress.value, type d'information **Numeric (unsigned)**.

3.  **Allowed hosts : laissez le champ vide.** Par défaut il vaut {$TRAPPER.ALLOWED_HOSTS}, soit 127.0.0.1,::1. Dans Docker, vos envois arrivent depuis l'adresse de la passerelle du réseau (par exemple 172.19.0.1) et sont alors rejetés avec failed: 1. C'est la panne que nous avons rencontrée.

### 3.2 Le déclencheur

Sur stress-host : **Triggers → Create trigger**.

•  Nom : Stress test problem (il deviendra le titre du ticket)

•  Sévérité : **High**

•  Expression : last(/stress-host/stress.value)>0

Le nom de l'hôte et de la clé dans l'expression doivent correspondre exactement à ceux créés plus haut.

### 3.3 Le type de média Webhook vers GLPI

C'est le point le plus long. Si vous avez toujours l'ancienne installation, exportez le type de média (**Alerts → Media types → case à cocher → Export**) et importez-le sur la nouvelle machine : le script du webhook est propre à ce projet et se réimporte tel quel. Sinon, créez un type de média **Webhook** nommé GLPI Webhook avec ces paramètres :

| Paramètre  | Valeur  |
| -------------- | ---------------------------- |
| app_token  | App-Token GLPI  |
| user_token  | User-Token GLPI  |
| glpi_url  | http://glpi-app/apirest.php |
| event_id  | {EVENT.ID}  |
| event_severity | {EVENT.SEVERITY}  |
| host_name  | {HOST.NAME}  |
| event_name  | {EVENT.NAME}  |
| trigger_name  | {TRIGGER.NAME}  |
| alert_subject  | {ALERT.SUBJECT}  |
| alert_message  | {ALERT.MESSAGE}  |

Les quatre derniers paramètres évitent des tickets intitulés [ZABBIX] undefined, que nous avons obtenus tant que le script ne recevait pas le nom du problème.

Deux réglages se jouent dans le type de média, onglet **Message templates** et onglet **Options** :

•  **Message templates → Add → type « Problem »**, avec un objet et un message non vides (par exemple objet {EVENT.NAME}, message {EVENT.NAME} sur {HOST.NAME}). Sans cela, le journal des actions affiche **No message defined for media type**.

•  **Options** : « Concurrent sessions » à **One** traite les appels l'un après l'autre, ce qui est sûr mais lent en charge (voir l'étape 5). Les valeurs par défaut sont 3 tentatives, un intervalle de 10 s, un délai de 30 s.

Le type de média doit être **Enabled**.

### 3.4 Le média de l'utilisateur

**Users → Users → Admin → onglet Media → Add** : type GLPI Webhook, « Send to » avec une valeur quelconque (par exemple glpi), toutes les sévérités cochées, période 1-7,00:00-24:00, Enabled. Sans cette ligne, l'action échoue avec **No media defined for user**.

### 3.5 L'action

**Alerts → Actions → Trigger actions → Create action** :

•  Nom : GLPI - Automatic Tickets

•  Conditions : aucune, ou « Trigger severity ≥ High » pour ne traiter que ce déclencheur

•  Operations → Add : envoyer à l'utilisateur Admin via le type GLPI Webhook, avec **Custom message décoché** (on utilise le modèle du type de média)

•  **Aucune opération de récupération** : sinon chaque résolution créerait un second ticket

Dans la liste des actions, **désactivez** l'action par défaut « Report problems to Zabbix administrators » : elle enverrait aussi le problème au même média et produirait des doublons.

Puis rechargez le cache du serveur :

docker exec "$ZBX_CONTAINER" zabbix_server -R config_cache_reload

### 3.6 Test avec un seul envoi

Sans le script Python (étape 4), vous pouvez envoyer une valeur avec l'outil zabbix_sender, s'il est installé sur la machine :

zabbix_sender -z 127.0.0.1 -p 10051 -s stress-host -k stress.value -o 1
 sleep 5
 zabbix_sender -z 127.0.0.1 -p 10051 -s stress-host -k stress.value -o 0

Vous devez lire processed: 1; failed: 0, voir le problème dans **Monitoring → Problems**, puis un ticket « [ZABBIX] Stress test problem » dans GLPI. Sinon regardez **Reports → Action log** : la colonne d'erreur indique la cause (voir le dépannage, étape 6). Si zabbix_sender n'est pas installé, passez à l'étape 4 : stress_test.py --check teste aussi cette connexion.

## Étape 4 : Le script de stress test (Python)

Ce script remplace les fonctions PowerShell utilisées sous Windows. Il n'utilise que la bibliothèque standard de Python 3 : rien à installer. Il injecte les alertes Wazuh, envoie les valeurs Zabbix, puis compte les tickets créés dans GLPI et mesure le temps.

**À savoir avant de l'utiliser :** ce script a été testé sur des serveurs simulés (GLPI, Zabbix et docker factices) pour valider la syntaxe et la logique. Il n'a pas encore tourné sur la vraie pile. Faites donc d'abord --check, puis un petit palier (5 et 3), avant les gros volumes.

Enregistrez-le sous stress_test.py :

\#!/usr/bin/env python3
 """Stress test GLPI / Zabbix / Wazuh (Docker, Linux).

 Envoie N alertes Wazuh et N problemes Zabbix, puis compte les tickets crees dans GLPI.
 Aucune dependance externe (bibliotheque standard de Python 3).

 Variables d'environnement :
  APP_TOKEN, USER_TOKEN  jetons GLPI (obligatoires)
  GLPI_URL  defaut http://localhost:8080/apirest.php
  WAZUH_CONTAINER  defaut single-node-wazuh.manager-1
  WAZUH_LOGFILE  defaut /var/log/test-glpi.log (fichier surveille par Wazuh)
  ZBX_SERVER, ZBX_PORT  defaut 127.0.0.1 et 10051
  ZBX_HOST, ZBX_KEY  defaut stress-host et stress.value
  WAZUH_TITLE, ZBX_TITLE  texte cherche dans le titre des tickets
 """
 import argparse
 import json
 import os
 import random
 import socket
 import struct
 import subprocess
 import sys
 import tempfile
 import time
 import urllib.parse
 import urllib.request
 from datetime import datetime

 GLPI_URL = os.environ.get("GLPI_URL", "http://localhost:8080/apirest.php").rstrip("/")
 APP_TOKEN = os.environ.get("APP_TOKEN", "")
 USER_TOKEN = os.environ.get("USER_TOKEN", "")
 WAZUH_CT = os.environ.get("WAZUH_CONTAINER", "single-node-wazuh.manager-1")
 WAZUH_LOG = os.environ.get("WAZUH_LOGFILE", "/var/log/test-glpi.log")
 ZBX_SERVER = os.environ.get("ZBX_SERVER", "127.0.0.1")
 ZBX_PORT = int(os.environ.get("ZBX_PORT", "10051"))
 ZBX_HOST = os.environ.get("ZBX_HOST", "stress-host")
 ZBX_KEY = os.environ.get("ZBX_KEY", "stress.value")
 WAZUH_TITLE = os.environ.get("WAZUH_TITLE", "Stress test Wazuh")
 ZBX_TITLE = os.environ.get("ZBX_TITLE", "Stress test problem")

 \# ---------- GLPI ----------
 def glpi_request(path, token=None, user_auth=False):
  req = urllib.request.Request(GLPI_URL + path)
  req.add_header("App-Token", APP_TOKEN)
  if user_auth:
  req.add_header("Authorization", "user_token " + USER_TOKEN)
  if token:
  req.add_header("Session-Token", token)
  with urllib.request.urlopen(req, timeout=15) as resp:
  body = resp.read().decode()
  return json.loads(body) if body else None

 def glpi_open():
  return glpi_request("/initSession", user_auth=True)["session_token"]

 def glpi_close(token):
  try:
  glpi_request("/killSession", token=token)
  except Exception:
  pass

 def glpi_count(token, title=None):
  """Nombre de tickets dont le titre contient `title` (tous les tickets si title est None)."""
  params = {"forcedisplay[0]": 2, "range": "0-0"}
  if title:
  params.update({
  "criteria[0][field]": 1,
  "criteria[0][searchtype]": "contains",
  "criteria[0][value]": title,
  })
  data = glpi_request("/search/Ticket?" + urllib.parse.urlencode(params), token=token)
  return int((data or {}).get("totalcount", 0))

 \# ---------- Zabbix ----------
 def recv_exact(sock, size):
  chunks = b""
  while len(chunks) < size:
  part = sock.recv(size - len(chunks))
  if not part:
  raise ConnectionError("connexion fermee par le serveur Zabbix")
  chunks += part
  return chunks

 def zbx_packet(value):
  payload = json.dumps({
  "request": "sender data",
  "data": [{"host": ZBX_HOST, "key": ZBX_KEY, "value": str(value)}],
  }).encode()
  return b"ZBXD\x01" + struct.pack("<Q", len(payload)) + payload

 def zbx_send(value):
  """Envoie une valeur au trapper. Renvoie True si Zabbix l'a acceptee."""
  with socket.create_connection((ZBX_SERVER, ZBX_PORT), timeout=10) as sock:
  sock.sendall(zbx_packet(value))
  head = recv_exact(sock, 13)
  length = struct.unpack("<Q", head[5:13])[0]
  info = json.loads(recv_exact(sock, length).decode()).get("info", "")
  return "failed: 0" in info

 \# ---------- Wazuh ----------
 def wazuh_inject(count):
  stamp = datetime.now().strftime("%b %d %H:%M:%S")
  lines = "".join(
  f"{stamp} srv stress[{i}]\: STRESSTEST n={i} host=srv-{random.randint(0, 19)}\n"
  for i in range(1, count + 1)
  )
  with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as handle:
  handle.write(lines)
  path = handle.name
  try:
  subprocess.run(["docker", "cp", path, f"{WAZUH_CT}:/tmp/stress.log"],
  check=True, stdout=subprocess.DEVNULL)
  subprocess.run(["docker", "exec", WAZUH_CT, "sh", "-c",
  f"cat /tmp/stress.log >> {WAZUH_LOG}"], check=True)
  finally:
  os.unlink(path)

 \# ---------- Scenarios ----------
 def check():
  ok = True
  try:
  token = glpi_open()
  print("GLPI  OK : session ouverte, %d tickets au total" % glpi_count(token))
  glpi_close(token)
  except Exception as exc:
  ok = False
  print("GLPI  ERREUR :", exc)
  try:
  socket.create_connection((ZBX_SERVER, ZBX_PORT), timeout=5).close()
  print("Zabbix  OK : %s:%d accessible" % (ZBX_SERVER, ZBX_PORT))
  except Exception as exc:
  ok = False
  print("Zabbix  ERREUR :", exc)
  res = subprocess.run(["docker", "exec", WAZUH_CT, "test", "-f", WAZUH_LOG],
  capture_output=True)
  if res.returncode == 0:
  print("Wazuh  OK : %s existe dans %s" % (WAZUH_LOG, WAZUH_CT))
  else:
  ok = False
  print("Wazuh  ERREUR : %s introuvable dans %s" % (WAZUH_LOG, WAZUH_CT))
  return ok

 def run(wazuh_n, zabbix_n, pause, timeout):
  token = glpi_open()
  wz0 = glpi_count(token, WAZUH_TITLE)
  zb0 = glpi_count(token, ZBX_TITLE)
  start = time.time()
  if wazuh_n:
  wazuh_inject(wazuh_n)
  refused = 0
  for _ in range(zabbix_n):
  if not zbx_send(1):
  refused += 1
  time.sleep(pause)
  if not zbx_send(0):
  refused += 1
  time.sleep(pause)
  loop_end = time.time()
  if refused:
  print("ATTENTION : %d envois refuses par Zabbix (voir Depannage)" % refused)

  wz_time = zb_time = None
  while True:
  wz = glpi_count(token, WAZUH_TITLE) - wz0
  zb = glpi_count(token, ZBX_TITLE) - zb0
  now = time.time()
  if wz_time is None and wz >= wazuh_n:
  wz_time = now - start
  if zb_time is None and zb >= zabbix_n:
  zb_time = now - start
  print("%5.0f s : Wazuh %d/%d  Zabbix %d/%d" % (now - start, wz, wazuh_n, zb, zabbix_n))
  if (wz >= wazuh_n and zb >= zabbix_n) or now - loop_end > timeout:
  break
  time.sleep(10)
  glpi_close(token)

  def fmt(value, expected):
  if not expected:
  return "-"
  return "%.0f" % value if value is not None else "incomplet"

  print()
  print("%-8s %-11s %-8s %s" % ("Outil", "Evenements", "Tickets", "Secondes jusqu'au dernier ticket"))
  print("%-8s %-11d %-8d %s" % ("Wazuh", wazuh_n, wz, fmt(wz_time, wazuh_n)))
  print("%-8s %-11d %-8d %s" % ("Zabbix", zabbix_n, zb, fmt(zb_time, zabbix_n)))
  print("Duree de la boucle Zabbix : %.0f s" % (loop_end - start))

 def main():
  parser = argparse.ArgumentParser(description="Stress test GLPI / Zabbix / Wazuh")
  parser.add_argument("--check", action="store_true", help="verifier l'acces a GLPI, Zabbix et Wazuh")
  parser.add_argument("--wazuh", type=int, default=0, help="nombre d'alertes Wazuh")
  parser.add_argument("--zabbix", type=int, default=0, help="nombre de problemes Zabbix")
  parser.add_argument("--pause", type=float, default=1.0, help="pause entre les valeurs 1 et 0 (s)")
  parser.add_argument("--timeout", type=int, default=300, help="attente max apres la boucle (s)")
  args = parser.parse_args()

  if not APP_TOKEN or not USER_TOKEN:
  sys.exit("Definissez APP_TOKEN et USER_TOKEN dans l'environnement.")
  if args.check:
  sys.exit(0 if check() else 1)
  if not (args.wazuh or args.zabbix):
  sys.exit("Indiquez --wazuh N et/ou --zabbix N (ou --check).")
  run(args.wazuh, args.zabbix, args.pause, args.timeout)

 if __name__ == "__main__":
  main()

### Ce que fait le script, en bref

•  **GLPI** : ouvre une session avec vos deux jetons, compte les tickets dont le titre contient Stress test Wazuh ou Stress test problem, puis ferme la session. Il compte avant et après, donc les anciens tickets ne faussent pas le résultat.

•  **Wazuh** : écrit N lignes STRESSTEST dans /var/log/test-glpi.log, à l'intérieur du conteneur. La règle 100100 fait de chaque ligne une alerte, donc un ticket.

•  **Zabbix** : envoie 1 (problème) puis 0 (résolution) au port 10051, N fois, avec une pause entre chaque valeur. Si Zabbix refuse un envoi, le script l'affiche : c'est le signal de la panne « Allowed hosts » vue à l'étape 3.

•  **Mesure** : toutes les 10 s, il affiche l'avancement, puis un tableau final avec le nombre de tickets et le délai jusqu'au dernier ticket.

### Définir les variables

Les jetons se saisissent sans écho (read -s) : ils ne restent ni à l'écran ni dans l'historique du shell. Ne les collez jamais dans un message ou une capture d'écran.

read -s -p "APP_TOKEN: " APP_TOKEN; echo; export APP_TOKEN
 read -s -p "USER_TOKEN: " USER_TOKEN; echo; export USER_TOKEN
 export GLPI_URL="http://localhost:8080/apirest.php"
 export WAZUH_CONTAINER="single-node-wazuh.manager-1"
 export ZBX_SERVER="127.0.0.1"

Puis la vérification, qui détecte la plupart des erreurs avant de lancer la charge :

python3 stress_test.py --check

Attendu : trois lignes OK (GLPI, Zabbix, Wazuh). Si l'une affiche ERREUR, ne lancez pas le test : passez au dépannage (étape 6).

## Étape 5 : Lancer les paliers

Montez en charge progressivement. Ne sautez pas directement au plus gros palier : si quelque chose est mal configuré, vous le saurez sur 5 événements au lieu de 500.

| Palier | Commande  | Ce  qu'on valide  |
| ------ | ----------------------------------------------------------- | ------------------------------- |
| 0  | python3 stress_test.py  --check  | Accès aux trois outils  |
| 1  | python3 stress_test.py  --wazuh 5 --zabbix 3 --pause 3  | Toute la  chaîne, en petit  |
| 2  | python3 stress_test.py  --wazuh 50 --zabbix 10 --pause 3  | Charge normale  |
| 3  | python3 stress_test.py  --wazuh 50 --zabbix 50 --pause 1  | Les deux outils  en même temps |
| 4  | python3 stress_test.py  --wazuh 200 --zabbix 0  | Limite de Wazuh seul  |
| 5  | python3 stress_test.py  --wazuh 0 --zabbix 100 --pause 0.3 | Limite de Zabbix seul  |

**Ne passez au palier suivant que si le précédent est complet** (tickets = événements). Gardez une pause de 0,3 s ou plus : en dessous, Zabbix peut regrouper les valeurs 1 et 0 et ne voir qu'un seul changement d'état.

### Lire le résultat

Pendant le test, une ligne apparaît toutes les 10 secondes (Wazuh 37/50  Zabbix 12/50). À la fin :

Outil  Evenements  Tickets  Secondes jusqu'au dernier ticket
 Wazuh  50  50  ...
 Zabbix  50  50  ...
 Duree de la boucle Zabbix : ... s

•  **Tickets = Événements** : le palier est réussi, aucune alerte perdue.

•  **Tickets < Événements et « incomplet »** : des tickets manquent après le délai maximum (300 s par défaut, réglable avec --timeout). Consultez le dépannage.

•  **Si le délai jusqu'au dernier ticket est à peu près égal à la durée de la boucle**, le résultat est borné par la vitesse d'envoi, pas par le système : la vraie limite n'est pas atteinte. Augmentez le palier ou réduisez la pause.

### Réglage qui change le résultat

Dans le type de média GLPI Webhook, **Concurrent sessions = One** fait attendre chaque appel vers GLPI derrière le précédent. Pour comparer, notez le résultat du palier 5 avec One, puis passez à **Unlimited**, rechargez (zabbix_server -R config_cache_reload) et recommencez. Ne changez qu'un seul réglage à la fois.

## Étape 6 : Dépannage (les erreurs déjà rencontrées)

Ce tableau reprend toutes les pannes de notre premier essai, avec la cause et le correctif. Les points marqués « prévention » sont déjà couverts par les étapes plus haut.

| Symptôme  | Cause  | Correctif  |
| ------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Wazuh : ERREUR 400  dans integrations.log, corps ERROR_WRONG_APP_TOKEN_PARAMETER  | App-Token faux,  ou résidu (<TOKEN>, espace, saut de ligne) dans <api_key>  | Retaper les  jetons dans wazuh_manager.conf, au format APP:USER sans espace. Tester les mêmes jetons  avec --check |
| Wazuh : aucun ticket, integratord  absent de wazuh-control status  | Pas de bloc <integration> dans la configuration active  | Un seul bloc  dans wazuh_manager.conf, redémarrer, attendre 3 à 4 minutes, ou  copie manuelle (étape 2.3)  |
| Wazuh : le bloc  <integration> est en double ou incomplet (sans hook_url/api_key)  | Plusieurs copier-coller successifs  | Supprimer tous  les blocs, en remettre un seul, vérifier avec grep -c custom-glpi qui doit valoir 1  |
| Wazuh : le  fichier modifié n'a aucun effet  | Modification  faite dans le conteneur, écrasée au redémarrage  | Modifier config/wazuh_cluster/wazuh_manager.conf sur la machine (prévention)  |
| Wazuh : le dashboard affiche « API is down »  | Le manager  démarre encore, ou erreur dans la configuration  | Attendre  quelques minutes, puis wazuh-analysisd -t pour chercher l'erreur  |
| Wazuh : les  alertes arrivent mais l'intégration ne se lance pas  | Droits des scripts  | chown root:wazuh  et chmod 750 sur custom-glpi et custom-glpi.py  |
| python3 stress_test.py  --check : GLPI inaccessible  | Le port 8080  n'est pas celui de votre GLPI, ou le conteneur est arrêté  | docker  ps pour voir le port  publié, puis ajuster GLPI_URL  |
| Le conteneur  Wazuh n'atteint pas glpi-app  | Pas sur le même  réseau Docker  | docker network connect  (étape 1)  |
| Zabbix : failed: 1 (ATTENTION : ... envois refuses)  | « Allowed hosts  » de l'élément trapper contient 127.0.0.1,::1, alors que l'envoi vient de l'IP de la  passerelle Docker | Vider le champ  « Allowed hosts » de l'élément (étape 3.1)  |
| Zabbix : failed: 1 aussi si l'hôte n'existe pas  | Nom d'hôte ou  clé différents de stress-host / stress.value  | Vérifier  l'orthographe (ou changer ZBX_HOST, ZBX_KEY)  |
| Zabbix : problème visible mais aucun ticket, journal « No  media defined for user » | L'utilisateur  Admin n'a pas de média GLPI  | Ajouter le média (étape 3.4)  |
| Zabbix : journal « No message defined for media type »  | Pas de modèle  de message « Problem »  | Ajouter le modèle (étape 3.3)  |
| Tickets intitulés [ZABBIX]  undefined  | Paramètres du webhook manquants  | Ajouter event_name,  trigger_name, alert_subject, alert_message  (étape 3.3)  |
| Deux tickets  par problème Zabbix  | L'action par  défaut est aussi activée, ou une opération de récupération existe  | Désactiver  l'action par défaut, supprimer les opérations de récupération (étape 3.5)  |
| Zabbix : le  ticket arrive très tard  | Concurrent  sessions = One : les appels GLPI passent un par un  | Normal en  charge ; essayer Unlimited (étape 5)  |
| Zabbix :  modification faite mais sans effet  | Cache de configuration  | zabbix_server -R  config_cache_reload  |
| Heures qui ne  correspondent pas  | GLPI affiche  l'UTC ; Zabbix et votre machine ont un autre fuseau  | Comparez dans  le même fuseau, avant de conclure à un retard  |

### Deux commandes de diagnostic

Pour savoir pourquoi Zabbix refuse un envoi, augmentez temporairement le niveau de journal du trapper :

docker exec "$ZBX_CONTAINER" zabbix_server -R log_level_increase=trapper
 docker logs --tail 30 "$ZBX_CONTAINER"
 docker exec "$ZBX_CONTAINER" zabbix_server -R log_level_decrease=trapper

Pour comprendre un échec côté Wazuh :

docker exec "$WAZUH_CONTAINER" tail -n 20 /var/ossec/logs/integrations.log

Une erreur 400 avec ERROR_WRONG_APP_TOKEN_PARAMETER ou ERROR_NOT_ALLOWED_IP vient de GLPI, pas de Wazuh : dans ce cas vérifiez les jetons, puis (Configuration → Général → API de GLPI) la plage d'adresses IP autorisées du client API.

## Nettoyage et sécurité

### Supprimer les tickets de test

Un palier laisse des centaines de tickets de test dans GLPI. Pour les retirer : **Assistance → Tickets**, filtrez sur le titre (Stress test), sélectionnez tout, puis **Actions → Supprimer** (mise à la corbeille), et enfin videz la corbeille si l'environnement est partagé. Faites-le avant de montrer des chiffres à quelqu'un, et jamais sur un GLPI de production.

Côté Zabbix, remettez la valeur de l'élément à 0 pour clore le dernier problème : zabbix_sender -z 127.0.0.1 -p 10051 -s stress-host -k stress.value -o 0. Si vous avez fini, désactivez l'action GLPI - Automatic Tickets pour qu'un envoi accidentel ne crée plus de tickets.

### Jetons et mots de passe

•  Ne copiez jamais les jetons dans un message, un ticket ou une capture d'écran. Les captures du type de média Zabbix ou du fichier wazuh_manager.conf les montrent en clair.

•  Si un jeton a été exposé, régénérez-le dans GLPI (profil utilisateur → Jeton d'API), puis mettez-le à jour aux trois endroits : wazuh_manager.conf, les paramètres du type de média Zabbix, et les variables du shell.

•  Pour un stage, utilisez un compte GLPI dédié aux tests, avec les droits minimum pour créer des tickets.

•  Ne commitez pas wazuh_manager.conf ni un fichier contenant les jetons dans un dépôt Git.

### Avant de commencer chez le client ou l'entreprise

•  Demandez l'autorisation avant de générer plusieurs centaines de tickets : cela notifie des personnes et peut saturer une file d'assistance réelle.

•  Travaillez sur un environnement de test ou une entité GLPI à part.

## Tableau de résultats

Voici ce que nous avons mesuré sur le PC Windows (Docker Desktop). Ces valeurs servent de référence : sur la machine Linux du stage, elles seront différentes, selon les ressources allouées aux conteneurs.

| Test  | Événements | Tickets | Durée  jusqu'au dernier ticket | Remarque  |
| ------------------------------------ | ---------- | ------- | -------------------------------- | ------------------------------------------------------------------------- |
| Wazuh seul  | 50  | 50  | non relevée  | 50/50  |
| Zabbix seul, pause 3 s  | 10  | 10  | 61 s boucle + 11 s  | 10/10  |
| Zabbix seul, pause 1 s  | 50  | 50  | non relevée  | 50/50  |
| Wazuh + Zabbix  ensemble, pause 1 s | 50 + 50  | 50 + 50 | 105 s (boucle 104 s)  | Durée limitée  par la boucle d'envoi, la vraie limite n'est pas atteinte |

Notez vos propres mesures ici :

| Date | Machine  / ressources Docker | Palier | Wazuh  (tickets/événements) | Zabbix  (tickets/événements) | Durée | Observations |
| ---- | ------------------------------ | ------ | ----------------------------- | ------------------------------ | ----- | ------------ |
|  |  |  |  |  |  |  |
|  |  |  |  |  |  |  |
|  |  |  |  |  |  |  |

### Ce qu'il reste à mesurer

Les tests suivants n'ont pas été faits et donneraient la vraie limite du système : Wazuh seul à 200 puis 500 alertes, Zabbix avec une pause de 0,3 s puis 0,1 s, et le réglage Concurrent sessions One contre Unlimited.
