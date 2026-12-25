# Data generation

## Automatic GLPI tickets from Wazuh and Zabbix

Goal: every important Wazuh alert and Zabbix problem creates a ticket in GLPI through its REST API.

### Assumptions
- Docker is installed.
- Wazuh (manager), Zabbix (server) and GLPI each run in their own container.
- All three containers share one Docker network so they can reach each other by container name.

```bash
# Check which networks the containers are on
docker ps --format '{{.Names}}'
docker network ls

# Put them on one network if needed (example name: monitoring)
docker network create monitoring
docker network connect monitoring glpi
docker network connect monitoring wazuh.manager
docker network connect monitoring zabbix-server
```

In the rest of the guide, GLPI is reachable at `http://glpi` (use your actual container name).

---

### GLPI prep

#### 1. Enable the REST API
`Setup > General > API`
- Enable REST API: **Yes**
- Enable login with credentials: **Yes**
- Enable login with an external token: **Yes**

#### 2. Create one API client per tool
On the same page, under *API clients*, add two clients:
- `wazuh`, active, IPv4 range = your Docker subnet (`docker network inspect monitoring`)
- `zabbix`, same settings

Each client generates an **App-Token** (`APP_TOKEN_WAZUH`, `APP_TOKEN_ZABBIX`). Separate clients let you see which tool did what in the logs.

> The default client only allows `127.0.0.1`. Requests from other containers get `ERROR_NOT_ALLOWED_IP` until you set the subnet range.

#### 3. Create one user per tool
`Administration > Users > Add`
- Logins: `wazuh-bot` and `zabbix-bot`
- Profile: **Technician**, or a custom profile with *Create tickets* rights (Self-Service also works but is more limited)
- Entity: the one where tickets should land

Open each user, go to *Remote access keys*, and click **Regenerate** next to *API token*. That is the **User-Token** (`USER_TOKEN_WAZUH`, `USER_TOKEN_ZABBIX`).

#### 4. Store the tokens
```bash
cat > tokens.env << 'EOF'
USER_TOKEN_ZABBIX=xxxxxxxx
USER_TOKEN_WAZUH=xxxxxxxx
APP_TOKEN_WAZUH=xxxxxxxx
APP_TOKEN_ZABBIX=xxxxxxxx
EOF
chmod 600 tokens.env
echo "tokens.env" >> .gitignore   # never commit tokens
```

#### 5. Test the API by hand
```bash
# Open a session
curl -s -H "App-Token: $APP_TOKEN_WAZUH" \
        -H "Authorization: user_token $USER_TOKEN_WAZUH" \
        http://glpi/apirest.php/initSession
# -> {"session_token":"abc123..."}

# Create a test ticket
curl -s -X POST http://glpi/apirest.php/Ticket \
  -H "App-Token: $APP_TOKEN_WAZUH" \
  -H "Session-Token: abc123..." \
  -H "Content-Type: application/json" \
  -d '{"input":{"name":"API test","content":"Hello from curl","urgency":3}}'
# -> {"id":42,"message":"Item successfully added: API test"}
```
If this works, GLPI is ready. If not, fix it here before touching Wazuh or Zabbix.

---

### Linking GLPI with Wazuh

Wazuh calls custom scripts through the `<integration>` block. The script name must start with `custom-`.

#### 1. Create the wrapper
In the Wazuh manager container, create `/var/ossec/integrations/custom-glpi`:
```bash
#!/bin/sh
# Standard Wazuh wrapper: runs custom-glpi.py with Wazuh's embedded Python
WPYTHON_BIN="framework/python/bin/python3"
DIR_NAME="$(cd "$(dirname "$0")"; pwd -P)"
SCRIPT_NAME="$(basename "$0")"
WAZUH_PATH="$(cd "${DIR_NAME}/.."; pwd)"
PYTHON_SCRIPT="${DIR_NAME}/${SCRIPT_NAME}.py"
"${WAZUH_PATH}/${WPYTHON_BIN}" "${PYTHON_SCRIPT}" "$@"
```

#### 2. Create the Python script
`/var/ossec/integrations/custom-glpi.py`:
```python
#!/usr/bin/env python3
import sys, json, html, time
import requests

LOG = "/var/ossec/logs/integrations.log"

def log(msg):
    with open(LOG, "a") as f:
        f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} custom-glpi: {msg}\n")

def level_to_priority(level):
    if level >= 15: return 5
    if level >= 12: return 4
    if level >= 10: return 3
    if level >= 7:  return 2
    return 1

def main():
    # Wazuh passes: <alert_file> <api_key> <hook_url>
    alert_file, api_key, hook_url = sys.argv[1], sys.argv[2], sys.argv[3].rstrip("/")
    app_token, user_token = api_key.split(":", 1)   # api_key = "APP_TOKEN:USER_TOKEN"

    with open(alert_file) as f:
        alert = json.load(f)

    rule  = alert.get("rule", {})
    agent = alert.get("agent", {})
    level = int(rule.get("level", 0))
    prio  = level_to_priority(level)

    title = f"[Wazuh] {rule.get('description', 'Alert')} on {agent.get('name', 'unknown')}"
    content = (
        f"<b>Rule:</b> {rule.get('id')} (level {level})<br>"
        f"<b>Agent:</b> {agent.get('name')} ({agent.get('ip', 'n/a')})<br>"
        f"<b>Time:</b> {alert.get('timestamp')}<br>"
        f"<b>Groups:</b> {', '.join(rule.get('groups', []))}<br><br>"
        f"<b>Log:</b><br>{html.escape(str(alert.get('full_log', '')))}"
    )

    try:
        r = requests.get(f"{hook_url}/initSession",
                         headers={"App-Token": app_token,
                                  "Authorization": f"user_token {user_token}"},
                         timeout=10)
        r.raise_for_status()
        session = r.json()["session_token"]
        headers = {"App-Token": app_token, "Session-Token": session,
                   "Content-Type": "application/json"}

        r = requests.post(f"{hook_url}/Ticket", headers=headers, timeout=10,
                          json={"input": {"name": title, "content": content,
                                          "urgency": prio, "priority": prio}})
        r.raise_for_status()
        log(f"ticket created: {r.json()}")
        requests.get(f"{hook_url}/killSession", headers=headers, timeout=10)
    except Exception as e:
        log(f"ERROR: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
```

#### 3. Fix permissions
```bash
docker exec -it wazuh.manager bash
chown root:wazuh /var/ossec/integrations/custom-glpi*
chmod 750 /var/ossec/integrations/custom-glpi*
```
In Docker, mount `/var/ossec/integrations` as a volume (or bake the scripts into the image) so they survive container recreation.

#### 4. Enable the integration
Add to `/var/ossec/etc/ossec.conf` (inside `<ossec_config>`):
```xml
<integration>
  <name>custom-glpi</name>
  <hook_url>http://glpi/apirest.php</hook_url>
  <api_key>APP_TOKEN_WAZUH:USER_TOKEN_WAZUH</api_key>
  <level>10</level>
  <alert_format>json</alert_format>
</integration>
```
- `level` is the minimum alert level. Start high (10+) or you will flood GLPI.
- You can also filter with `<rule_id>` or `<group>`.

```bash
/var/ossec/bin/wazuh-control restart
```

#### 5. Test
```bash
# Trigger a real alert, e.g. several failed SSH logins on a monitored agent, then:
tail -f /var/ossec/logs/integrations.log
```
You should see `ticket created: {...}`, and the ticket in GLPI under `Assistance > Tickets`.

---

### Linking GLPI with Zabbix

Zabbix uses a **webhook media type** (JavaScript) that is called when an action fires.

#### 1. Create the media type
`Alerts > Media types > Create media type`
- Name: `GLPI`
- Type: **Webhook**
- Parameters:

| Name | Value |
|---|---|
| `glpi_url` | `http://glpi/apirest.php` |
| `app_token` | `APP_TOKEN_ZABBIX` |
| `user_token` | `USER_TOKEN_ZABBIX` |
| `event_id` | `{EVENT.ID}` |
| `event_name` | `{EVENT.NAME}` |
| `event_severity` | `{EVENT.NSEVERITY}` |
| `event_value` | `{EVENT.VALUE}` |
| `event_update_status` | `{EVENT.UPDATE.STATUS}` |
| `host` | `{HOST.NAME}` |
| `message` | `{ALERT.MESSAGE}` |

- Script:
```javascript
try {
    var p = JSON.parse(value);

    // Only create tickets for new problems (not updates or recoveries)
    if (p.event_value !== '1' || p.event_update_status !== '0') {
        return 'skipped';
    }

    // Zabbix severity 0-5 -> GLPI urgency/priority 1-5
    var prio = Math.min(5, Math.max(1, parseInt(p.event_severity)));

    // 1) open a session
    var auth = new HttpRequest();
    auth.addHeader('App-Token: ' + p.app_token);
    auth.addHeader('Authorization: user_token ' + p.user_token);
    var resp = auth.get(p.glpi_url + '/initSession');
    if (auth.getStatus() !== 200) {
        throw 'initSession failed: HTTP ' + auth.getStatus() + ' ' + resp;
    }
    var session = JSON.parse(resp).session_token;

    // 2) create the ticket
    var req = new HttpRequest();
    req.addHeader('Content-Type: application/json');
    req.addHeader('App-Token: ' + p.app_token);
    req.addHeader('Session-Token: ' + session);
    var body = {
        input: {
            name: '[Zabbix] ' + p.event_name + ' on ' + p.host,
            content: (p.message || '').replace(/\n/g, '<br>') +
                     '<br><br>Zabbix event ID: ' + p.event_id,
            urgency: prio,
            priority: prio
        }
    };
    resp = req.post(p.glpi_url + '/Ticket', JSON.stringify(body));
    if (req.getStatus() !== 201) {
        throw 'ticket creation failed: HTTP ' + req.getStatus() + ' ' + resp;
    }

    // 3) close the session
    var end = new HttpRequest();
    end.addHeader('App-Token: ' + p.app_token);
    end.addHeader('Session-Token: ' + session);
    end.get(p.glpi_url + '/killSession');

    return 'ok';
} catch (e) {
    Zabbix.log(3, '[GLPI webhook] ' + e);
    throw 'GLPI webhook error: ' + e;
}
```

- Use the **Test** button on the media type page. It should return `ok` and create a ticket.

#### 2. Create a Zabbix user for the media
`Users > Users > Create user`
- Alias: `glpi-bot`
- Media tab: add the `GLPI` media type, *Send to* = `glpi` (any value, it is required but unused)
- Permissions: read access to the host groups you want to alert on

#### 3. Create the action
`Alerts > Actions > Trigger actions > Create action`
- Conditions: for example *Trigger severity >= Average*
- Operations: *Send message* to user `glpi-bot` via media type `GLPI`
- Message template: use the default problem message, since it ends up in the ticket body.

#### 4. Test
Force a problem (stop a monitored service, or lower a trigger threshold). Check:
- `Reports > Action log` for the delivery status
- `Assistance > Tickets` in GLPI

---

### Troubleshooting

| Symptom | Likely cause |
|---|---|
| `ERROR_NOT_ALLOWED_IP` | The API client's IP range does not include the Docker subnet |
| `ERROR_WRONG_APP_TOKEN_PARAMETER` | Wrong or missing App-Token (check you used the right client) |
| `ERROR_GLPI_LOGIN` | User-Token wrong or regenerated |
| `ERROR_GLPI_ADD` / right errors | The user's profile cannot create tickets in that entity |
| Connection refused / timeout | Containers are not on the same network, or wrong hostname |
| Wazuh logs nothing | Script name does not start with `custom-`, permissions are wrong, or `level` is too high |
| Ticket flood | Raise Wazuh `<level>` or add `<rule_id>` / `<group>` filters, and narrow the Zabbix action conditions |

### Possible next steps
- Deduplicate tickets (the same alert should not open 50 tickets).
- Auto-close the GLPI ticket on Zabbix recovery (store the ticket ID in an event tag).
- Map hosts or agents to GLPI assets and categories.
