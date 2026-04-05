# HoneyGrid

HoneyGrid is a low-interaction honeypot meant to catch noise: automated scanners, credential stuffers, and opportunistic recon.

It listens on high ports locally (so you can run it without root) and logs what it sees to a local SQLite database.

- SSH simulation: `2222`
- HTTP simulation: `8080`

## What it logs

All events are written to SQLite (`honeygrid.db` by default) in a single `intrusions` table.

- SSH
  - Source IP/port
  - Username and password entered at the prompts
- HTTP
  - Source IP/port
  - Method + requested path
  - Headers
  - Body (best-effort, based on `Content-Length`)

## Why I built it

On an Internet-facing VPS, you will see constant background probes against SSH and web ports. HoneyGrid is designed to capture that activity cleanly and store it locally so you can review trends, top source IPs, common usernames, and typical HTTP paths.

## Quick start

### 1) Run it

```bash
python honeygrid.py
```

Optional flags:

```bash
python honeygrid.py --host 0.0.0.0 --ssh-port 2222 --http-port 8080 --db honeygrid.db
```

### 2) Test locally

SSH (you will see prompts; credentials are logged):

```bash
ssh -p 2222 127.0.0.1
```

HTTP:

```bash
curl -v http://127.0.0.1:8080/
```

## Port forwarding (Linux iptables)

If you want HoneyGrid to catch real traffic to ports `22` and `80`, forward those ports to the high ports it listens on.

### Option A: Forward with `iptables` REDIRECT

```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222
sudo iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 8080
```

If your traffic hits the box over a specific interface (example: `eth0`), you can scope the rules:

```bash
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 22 -j REDIRECT --to-ports 2222
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 80 -j REDIRECT --to-ports 8080
```

### Notes on persistence

`iptables` rules are not guaranteed to persist across reboots unless you save them using your distro’s tooling (for example `iptables-persistent` on Debian/Ubuntu, or equivalent).

## Operational notes

- Run this on a dedicated host or isolated environment.
- Treat captured data as sensitive.
- This is not a full SSH implementation; it is a low-interaction simulator intended for logging and deception.
