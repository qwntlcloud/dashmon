# Dashmon – Network Monitor

Monitor MikroTik routers (API login) and OLTs (SNMP). Dashmon provides a device dashboard, detailed monitoring, SQLite-backed charts, TV-friendly slideshows, and admin/user accounts.

Device details show active interfaces only, with traffic sampled every 2 seconds. MikroTik device logs are read from RouterOS `/log/print`.

Dashmon also accepts MikroTik NetFlow v9 exports over UDP and provides stacked traffic by source IP plus separate breakdowns by source IP, ASN, source port, protocol, and destination. A local MaxMind ASN database can enrich source ASNs with provider names; it is optional and is never included in the repository.

## Install from scratch (Ubuntu Server 22.04 / 24.04)

The following steps install Dashmon directly from GitHub as a `systemd` service. Use a fresh server or an account with `sudo` access.

**1. Install system dependencies and Node.js 22 LTS**:
```bash
sudo apt update
sudo apt install -y ca-certificates curl git build-essential python3 iputils-ping
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt install -y nodejs
node --version
npm --version
```
Confirm Node.js reports version 22 before continuing. `build-essential` and `python3` are needed if npm has to compile the SQLite native module; `iputils-ping` enables ping monitoring.

**2. Download the project**:
```bash
git clone https://github.com/qwntlcloud/dashmon.git
cd dashmon
```

**3. Install and start the service** (starts at boot and restarts automatically if it crashes):
```bash
sudo ./install-service.sh
```
The installer creates a restricted `dashmon` system user, installs the app under `/opt/dashmon`, creates `/opt/dashmon/.env` from `.env.example`, installs dependencies, and starts the service. Dashmon listens on port **8888** by default.

**4. Configure network access** — allow access to port 8888 only from the trusted network that needs the dashboard. For example, with UFW (replace the subnet with your LAN):
```bash
sudo ufw allow from 192.168.1.0/24 to any port 8888 proto tcp
```
Do not expose the dashboard directly to the public internet. For remote access, put it behind an HTTPS reverse proxy and restrict access with a firewall or VPN.

**5. Create the first admin account** — open `http://SERVER-IP:8888`. On first access, Dashmon asks you to create an admin username and password. Do this immediately: the setup page is available only until the first account is created, and anyone who reaches it first could claim the account.

**6. Prepare the devices to monitor**
- **MikroTik** (a dedicated read-only user is recommended), in the RouterOS terminal:
  ```
  /ip service enable api
  /ip service set api address=SERVER-IP/32
  /user group add name=monitor policy=read,api
  /user add name=monitor group=monitor password=STRONG-PASSWORD
  ```
- **OLT**: enable SNMP v2c with a read-only community and allow this server's IP address (SNMP port 161/UDP).

**NetFlow v9 (optional)** — Dashmon listens on `0.0.0.0:2055/UDP` by default. On MikroTik, set the Traffic-Flow target to the Dashmon server's reachable LAN IP and UDP port 2055, and select version 9. `0.0.0.0` is the collector's local bind address; it is not the remote target address to configure on the router. Allow UDP 2055 only from the router/exporter on the server firewall. For example:
```bash
sudo ufw allow from ROUTER-IP to any port 2055 proto udp
```
The listener address and port can be changed with `NETFLOW_HOST` and `NETFLOW_PORT` in `/opt/dashmon/.env`; restart the service after changing them. NetFlow records use the same SQLite database and `RETENTION_DAYS` setting as the other graph history. The Traffic Flow page reports packet, flow, and decoding status to help verify that exports are arriving.

**Optional ASN provider names** — download the GeoLite2 ASN database from your MaxMind account and place the unzipped `.mmdb` file at `/opt/dashmon/data/GeoLite2-ASN.mmdb`. Keep the database local; `.mmdb` files are excluded from Git. If using a different location, set `ASN_DB_PATH` in `/opt/dashmon/.env`. The database is read locally only; source IPs are not sent to an external enrichment service. If no database is installed, ASNs included by the exporter are still shown, but provider names may be unavailable.

**7. Add devices** — in the dashboard, select **Add device**: MikroTik (IP address, API port 8728, username, password) or OLT (IP address, community, SNMP version). You may optionally provide the OLT's CPU, RAM, and temperature OIDs.

**Ping monitoring** — select **Add ping monitor** to add an ICMP target manually, such as Google DNS `8.8.8.8` or Cloudflare `1.1.1.1`. Status and latency are updated at the polling interval (`POLL_SEC`); targets can be removed from the dashboard. The server must have permission to send ICMP packets. Dynamic, PPPoE, and VPN RouterOS interfaces are not shown.

**8. Create users** — select **Users** → **Add user**. Choose *User (read-only)* and select which devices they can view, or choose *Admin*.

**9. Enable Telegram alerts** (optional) — see [Telegram alerts](#telegram-alerts) below.

**10. Show the dashboard on a TV/monitor** — sign in with a user account and open `http://SERVER-IP:8888/#/slide` (or select ▶ Slideshow), then ⛶ for fullscreen. Admins can configure the order and duration of each slide under **Display settings**, including Traffic Flow analytics.

## Telegram alerts

The admin **Alerts** menu sends Telegram notifications when devices or interfaces go down/up, plus scheduled status summaries.
1. In Telegram, open **@BotFather** → `/newbot` → copy the bot **token**.
2. Send `/start` to your bot. For your personal Chat ID, ask **@userinfobot**. For a group, add the bot to the group; group IDs start with `-100` and can be found at `https://api.telegram.org/bot<TOKEN>/getUpdates` after a message is sent to the group.
3. In the dashboard, open **Alerts** → enter the token and Chat ID → select **Send test message** → enable notifications → **Save**.
- **Device down/up**: an alert is sent after N consecutive failures (default 2, to prevent false alerts). When the device recovers, an UP message includes the downtime.
- **Interface down/up**: alerts are sent only for interfaces previously seen UP (unused ports that are already down do not trigger alerts). Multiple down interfaces are combined into one message. Use **Ignore interfaces** to exclude interfaces, e.g. `bridge*,vlan*`.
- **Status summary**: send daily at a specified time and/or every N hours, or select **Send summary now**. Times use the server's timezone: `sudo timedatectl set-timezone Asia/Jakarta`.
- The server needs outbound access to `api.telegram.org` (HTTPS 443). The token is stored in the local database (`data/monitor.db`); notification history is available in the Alerts dialog.

## Service commands
| Command | Purpose |
|---|---|
| `systemctl status dashmon` | Check service status |
| `journalctl -u dashmon -f` | View logs |
| `sudo systemctl restart dashmon` | Restart (e.g. after editing `.env`) |
| `sudo ./uninstall-service.sh` | Remove the service (data remains in `/opt/dashmon/data`) |

## Configuration (`/opt/dashmon/.env`)
| Variable | Default | Description |
|---|---|---|
| `PORT` | 8888 | Web port |
| `POLL_SEC` | 15 | Device polling interval (seconds) |
| `RETENTION_DAYS` | 14 | Number of days to retain graph history |
| `IF_SEC` | 2 | Interface traffic sampling interval (seconds) |
| `NETFLOW_HOST` | `0.0.0.0` | Local address for the NetFlow v9 UDP listener |
| `NETFLOW_PORT` | 2055 | NetFlow v9 UDP listener port |
| `ASN_DB_PATH` | `data/GeoLite2-ASN.mmdb` | Optional local MaxMind ASN database path |

For older installations using `PORT=3000`, change it to `PORT=8888` and restart the service.

## Update an existing installation

For an installation managed by `install-service.sh`, SSH into the server and update from the Git checkout used for installation (replace the path if yours differs):
```bash
cd ~/dashmon
git pull --ff-only
sudo ./install-service.sh
sudo systemctl status dashmon --no-pager
```
The installer copies the updated application into `/opt/dashmon`, installs any changed dependencies, and restarts the service. It preserves `/opt/dashmon/.env` and `/opt/dashmon/data` (including the database and device settings). Do not delete these paths when updating. To check startup or NetFlow listener errors, run `sudo journalctl -u dashmon -n 50 --no-pager`.

For NetFlow v9, also allow inbound UDP 2055 from the router to the server and set the MikroTik target's destination to the server's reachable LAN/VPN IP. The collector's `0.0.0.0` bind address is not the MikroTik target address.

## Backup and password recovery
- **Backup**: copy `/opt/dashmon/data` (contains `monitor.db`, `devices.json`, and `settings.json`).
- **Forgot your password**: `cd /opt/dashmon && sudo -u dashmon node reset-password.js USERNAME NEW_PASSWORD`

Keep `/opt/dashmon/.env` and `/opt/dashmon/data` private. They are runtime configuration and contain local accounts, device credentials, and monitoring history. They are not needed in GitHub; the repository's `.gitignore` excludes them.

## Access control
- **Admin**: add/remove devices, configure display and slideshow, manage users and device assignments.
- **User**: view only the dashboard and slideshow for devices assigned by an admin.
- Login sessions last 7 days; five failed password attempts lock login for 5 minutes. MikroTik passwords are stored in `data/devices.json` — protect the `data` directory. For internet access, configure HTTPS with a reverse proxy (Nginx/Caddy).

## Run manually (without a service)
`npm install && npm start`

## Troubleshooting
- *better-sqlite3 installation fails*: make sure `build-essential` and `python3` are installed (step 1).
- *MikroTik is offline*: check `/ip service` (API enabled and server IP allowed) and verify the username/password.
- *OLT is offline*: check the community, SNMP v2c, and UDP port 161 firewall access from the server IP.
