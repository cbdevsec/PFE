# Anonymising critical data for ML Training:

## Requirements:
1. Written Approval from data owner
2. conformity with law 18-07 (25-11)
3. raw exports deletion agreement

## machine prep:
```bash
mkdir anon/raw anon/clean anon/train
chmod 700 . raw #for read only
#create virtual env
python3 -m venv venv
source venv/bin/activate
pip install requests
openssl rand -hex 32 > anon.key
chmod 600 anon.key
export ANON_KEY="$(cat anon.key)" #no traces of key in shell history
```

## export from wazuh:
`/var/ossec/logs/alerts/alerts.json` to `anon/raw/wazuh.jsonl`
check with 
```bash
head -n 1 raw/wazuh.jsonl | python3 -m json.tool
```

## export from zabbix and glpi:
1. zabbix: create read only user and get it's api token
2. GLPI: create read only user for user token, create app token in rest api menu for app token
3. set them as env variables:
```bash
export ZABBIX_URL="" #zabbix url
export GLPI_URL="" #glpi url
read -rs ZABBIX_TOKEN; export ZABBIX_TOKEN
#paste zabbix token here (no shell traces)
read -rs GLPI_APP_TOKEN; export GLPI_APP_TOKEN
#paste glpi app token
read -rs GLPI_USER_TOKEN; export GLPI_USER_TOKEN
#paste glpi user token
python export.py #run export.py and let it do its job
wc -l raw/*.jsonl #check
```

## List fields and decide what to keep:
run `fields.py` 
decision helper:
![decision helper](IMG_4458.jpeg)
![decision diagram](decision_diagram.png)


## Known.csv
if a word could tell anything about the company or users or machine..etc put it here.
examples: 
Server and PC names, short and full
Logins, full names, surnames
Company, subsidiaries, sites, buildings
Internal domains, project and app names
Suppliers and customers

### sources;
zabbix host list
glpi users and computers list
active directory export of users and computers
names in raw pulled data

## run anonymise.py and pipeline.py with edited RULES:
check:
```bash
head -n 3 clean/*.jsonl
```

## check for leaks:
```bash
cut -d -f1 known.csv | grep -iwFf - clean/*.jsonl
grep -iE "([0-9]{1,3}\.){3}[0-9]{1,3}" clean/*.jsonl
grep -iE "password|passwd|mot de passe|BEGIN .*key|@" clean/*.jsonl
```
- read a random sample: 
```bash
cat clean/*.jsonl |shuf -n 300 > sample.txt
less sample.txt
```

## if leaks found:
add names to knows.csv
add patterns to patters in pipeline.py
repeat anon steps