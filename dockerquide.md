# Creating files inside Docker Compose containers

There are four main ways to get a file into a container started with Docker Compose. Bind mounts (method 3) are usually the best choice.

Use the **service name** from your `docker-compose.yml` in all `docker compose` commands.

---

## 1. Create a file directly inside a running container

```bash
# Interactive shell
docker compose exec wazuh.manager bash     # use sh if bash isn't available

# One-liner: write a file with a heredoc
docker compose exec -T wazuh.manager sh -c 'cat > /var/ossec/integrations/custom-glpi << "EOF"
#!/bin/sh
echo hello
EOF'
```

The `-T` flag disables the TTY, which is needed when piping or redirecting input. You can also pipe a local file in:

```bash
docker compose exec -T wazuh.manager sh -c 'cat > /var/ossec/integrations/custom-glpi.py' < custom-glpi.py
```

**Catch:** files created this way live in the container's writable layer. They are **lost if the container is recreated** (`docker compose down` then `up`, or an image update).

---

## 2. Copy a file from the host into a container

```bash
docker compose cp ./custom-glpi.py wazuh.manager:/var/ossec/integrations/custom-glpi.py

# The other direction
docker compose cp wazuh.manager:/var/ossec/etc/ossec.conf ./ossec.conf
```

Same persistence problem as method 1. Copied files often have the wrong owner, so fix it afterwards:

```bash
docker compose exec wazuh.manager chown root:wazuh /var/ossec/integrations/custom-glpi.py
docker compose exec wazuh.manager chmod 750 /var/ossec/integrations/custom-glpi.py
```

---

## 3. Bind mount (recommended)

Keep the files on the host and mount them into the container. They survive recreation, and you can edit them with your normal editor.

```yaml
services:
  wazuh.manager:
    image: wazuh/wazuh-manager:4.x
    volumes:
      - ./wazuh/integrations/custom-glpi:/var/ossec/integrations/custom-glpi
      - ./wazuh/integrations/custom-glpi.py:/var/ossec/integrations/custom-glpi.py
      - ./wazuh/ossec.conf:/wazuh-config-mount/etc/ossec.conf
```

Apply it:

```bash
docker compose up -d
```

Notes:

- Mounted files keep the **host's ownership and permissions**. Wazuh wants `root:wazuh` and `750`. Set the permissions on the host (`chmod 750`) and check ownership inside the container. If it complains, a `chown` via `docker compose exec` fixes it for the running container.
- The official Wazuh Docker images copy anything mounted under `/wazuh-config-mount/` into `/var/ossec/` at startup, which is why the `ossec.conf` path above looks different. Check this against the image version you use.
- If you mount a single file and edit it with some editors, the container can lose track of it (the editor replaces the file instead of modifying it). Mounting a whole directory avoids this.

---

## 4. Bake files into the image

```dockerfile
FROM wazuh/wazuh-manager:4.x
COPY custom-glpi custom-glpi.py /var/ossec/integrations/
RUN chown root:wazuh /var/ossec/integrations/custom-glpi* && \
    chmod 750 /var/ossec/integrations/custom-glpi*
```

```yaml
services:
  wazuh.manager:
    build: ./wazuh
```

Rebuild after changes:

```bash
docker compose up -d --build
```

---

## Which one to use

| Need | Method |
|---|---|
| Quick test or experiment | 1 or 2 |
| Scripts and configs you will keep editing | **3 (bind mount)** |
| Shipping a fixed setup to others | 4 |

For the GLPI / Wazuh / Zabbix setup, use bind mounts for the Wazuh integration scripts and the Zabbix and GLPI configs. The whole setup then lives in one project folder next to `docker-compose.yml` and can be reproduced with a single `docker compose up -d`.