# attack-defense-lab

> A 100% local, free and isolated **attack / defense lab** running on a single PC with Docker.
> Attack vulnerable targets from a Kali container, watch every packet cross a monitored chokepoint, and prove that each attack raises the expected alert.

![status](https://img.shields.io/badge/status-work%20in%20progress-orange)
![docker](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white)
![ids](https://img.shields.io/badge/IDS-Suricata%208-EF3B2D)
![license](https://img.shields.io/badge/license-MIT-green)

---

## ⚠️ Legal disclaimer

This project contains **intentionally vulnerable services**. It is meant for **local, educational use only**.

- Never expose the targets to a network you do not own, and never to the Internet.
- Only use the attack techniques documented here against the containers of this lab.
- Attacking systems without explicit written authorization is illegal (in France: articles 323-1 and following of the Code pénal).

The author accepts no liability for any misuse.

---

## Why this lab?

| Skill area | What the lab demonstrates |
|---|---|
| **Offensive** | Recon, brute-force, web exploitation (SQLi, XSS, webshell upload) from a Kali container |
| **Defensive** | Network IDS (Suricata) on a single chokepoint, custom rules, log collection, alert dashboards |
| **DevOps** | Docker Compose profiles, one-command lifecycle (`make up/down/reset`), secrets hygiene, CI (lint, Trivy, gitleaks) |
| **Detection engineering** | A Python harness replays each scenario and asserts the expected alert was raised |

---

## Architecture

```mermaid
flowchart LR
    subgraph ATTACK["net_attack · 10.10.10.0/24 · internal"]
        kali["Kali attacker<br/>10.10.10.10"]
    end

    subgraph GW["Chokepoint"]
        router["router<br/>attack0 .254 ⇄ targets0 .254<br/>default-deny FORWARD + SNAT"]
        suricata["Suricata 8<br/>AF_PACKET on attack0"]
    end

    subgraph TARGETS["net_targets · 10.10.20.0/24 · internal"]
        dvwa["DVWA<br/>.10"]
        juice["Juice Shop<br/>.11"]
        ssh["ssh-weak<br/>.12"]
    end

    subgraph MONITOR["net_monitor · 10.10.30.0/24"]
        alloy["Grafana Alloy"] --> loki["Loki"] --> grafana["Grafana<br/>127.0.0.1:3000"]
    end

    kali --> router
    router --> dvwa
    router --> juice
    router --> ssh
    suricata -. "eve.json" .-> alloy
    TARGETS -. "access / auth logs" .-> alloy
```

**Key properties**

- **Segmented**: attacker and targets live on two separate internal networks. The only path between them is the `router` container.
- **Monitored chokepoint**: Suricata shares the router's network namespace and sniffs the **attack-side** interface, *before* SNAT, so every alert carries the real attacker IP.
- **Egress-filtered**: the router only forwards `attack → targets`. A compromised target cannot open a connection back to the attacker (no direct reverse shell).
- **Isolated**: no target publishes a port on the host. The only exposed service is Grafana, bound to `127.0.0.1`.

---

## Project status

| Component | Status |
|---|---|
| Repo skeleton, `Makefile`, `.env` handling | ✅ done |
| Segmented networks + router (forwarding, default-deny, SNAT) | ✅ done |
| Suricata on the chokepoint + first custom rule | ✅ done |
| Weak SSH target | 🚧 in progress |
| DVWA, Juice Shop, FTP/SMB targets | 📋 planned |
| Kali attacker image | 📋 planned |
| Loki + Alloy + Grafana dashboards | 📋 planned |
| 5+ documented scenarios (`/scenarios`) | 📋 planned |
| Detection-testing harness (Python) | 📋 planned |
| GitHub Actions CI (yamllint, ruff, compose, Trivy, gitleaks) | 📋 planned |

---

## Prerequisites

| | Minimum | Tested on |
|---|---|---|
| OS | Linux, or Windows 11 + WSL2 | Windows 11 + WSL2 (Ubuntu) |
| Docker | Docker Engine 28+ / Docker Desktop with Compose v2.36+ | Docker Desktop 4.101, Engine 29, Compose 5.8 |
| RAM for Docker | 4 GB (`light`), 6 GB (`full`) | 12 GB |
| Disk | ~15 GB (`light`), ~30 GB (`full`) | |
| CPU | x86_64 | AMD Ryzen AI 9 340 |
| Tools | `make`, `git`, `openssl`, Python 3 | |

> **WSL2 users**: clone the repo **inside** the Linux filesystem (`~/…`), not under `/mnt/c/…`, and see [`docs/wslconfig.example`](docs/wslconfig.example) to cap the VM memory.

---

## Quick start

```bash
git clone git@github.com:David-f6/attack-defense-lab.git
cd attack-defense-lab

make check        # verifies Docker, Compose, memory and repo location
make up           # creates .env with random passwords, then starts the light profile
make ps           # container status
make down         # stops everything (data kept)
make reset        # wipes containers, volumes and networks, then restarts
```

Full profile (adds Metasploit and network targets):

```bash
make up PROFILE=full
```

| Command | Description |
|---|---|
| `make help` | List all commands |
| `make check` | Check prerequisites |
| `make env` | Create `.env` from `.env.example` with random secrets (idempotent) |
| `make up [PROFILE=light\|full]` | Build and start the lab |
| `make down` | Stop the lab |
| `make reset` | Destroy everything (incl. volumes) and start fresh |
| `make ps` / `make logs s=<service>` | Status / follow logs |
| `make shell` | Shell into the Kali container |

---

## Examples

### 1. Prove the chokepoint works

Start a throwaway "attacker" and a throwaway "target", then ping across the router:

```bash
make up
docker run -d --rm --name probe-target --network adlab_net_targets --ip 10.10.20.99 alpine:3.22 sleep 600

docker run --rm --network adlab_net_attack --cap-add NET_ADMIN alpine:3.22 \
  sh -c 'ip route add 10.10.20.0/24 via 10.10.10.254 && ping -c3 -W2 10.10.20.99'
```

```text
64 bytes from 10.10.20.99: seq=0 ttl=63 time=0.444 ms
```

`ttl=63` means exactly one routed hop: the router.

### 2. Read the alert Suricata raised

```bash
docker exec adlab-suricata tail -n 1 /var/log/suricata/fast.log
```

```text
[**] [1:1000001:1] LAB ICMP echo request vers le reseau cibles [**] [Classification: Misc activity] [Priority: 3] {ICMP} 10.10.10.1:8 -> 10.10.20.99:0
```

The source is the **real attacker IP** (`10.10.10.x`), not the router's SNAT address.

The same alert in EVE JSON (the format shipped to Loki):

```bash
docker exec adlab-suricata cat /var/log/suricata/eve.json \
  | grep '"event_type":"alert"' | tail -1 | python3 -m json.tool
```

### 3. Check the router firewall counters

```bash
docker exec adlab-router iptables -L FORWARD -v -n
```

```text
Chain FORWARD (policy DROP 0 packets, 0 bytes)
 pkts bytes target  prot opt in       out       source     destination
    5   420 ACCEPT  all  --  *        *         0.0.0.0/0  0.0.0.0/0   ctstate RELATED,ESTABLISHED
    1    84 ACCEPT  all  --  attack0  targets0  0.0.0.0/0  0.0.0.0/0
```

Only the first packet of a flow hits the `attack0 → targets0` rule. Conntrack handles the rest.

### 4. Write your own rule

Rules live in [`detection/suricata/rules/local.rules`](detection/suricata/rules/local.rules) (SID range `1000000-1999999`, reserved for local rules):

```text
alert icmp $EXTERNAL_NET any -> $HOME_NET any (msg:"LAB ICMP echo request vers le reseau cibles"; itype:8; classtype:misc-activity; sid:1000001; rev:1;)
```

Reload after editing:

```bash
docker restart adlab-suricata
```

---

## Repository layout

```text
attack-defense-lab/
├── Makefile                    # one-command lifecycle
├── docker-compose.yml          # networks, router, IDS, targets (profiles: light / full)
├── .env.example                # documented variables; real .env is git-ignored
├── network/router/             # router image: forwarding, default-deny, SNAT
├── detection/suricata/rules/   # custom Suricata rules
├── targets/                    # intentionally vulnerable services
├── docs/                       # WSL2 config, screenshots
└── scenarios/                  # (planned) documented attack scenarios
```

---

## Design decisions

### Why Grafana + Loki instead of Wazuh or ELK?

| Stack | RAM (approx.) | Notes |
|---|---|---|
| Wazuh | 4–6 GB | Great HIDS, but the indexer (OpenSearch) needs `vm.max_map_count` tuning and agents in every target |
| ELK | 2–4 GB for Elasticsearch alone | Same `vm.max_map_count` pitfall on WSL2 |
| **Grafana + Loki + Alloy** | **~0.5–1 GB** | Ingests Suricata `eve.json` and Docker logs natively, LogQL is enough for detection queries |

The lightweight stack leaves the RAM budget to targets and the attacker, and avoids kernel tuning on WSL2.

### Why macvlan instead of bridge networks?

On an `internal: true` **bridge** network, Docker (29, nftables backend) installs rules that drop any packet whose destination is outside the bridge subnet:

```text
iifname "br-2ab638dee410" ip daddr != 10.10.10.0/24 counter drop
```

A container therefore **cannot route** between two internal bridges: packets are dropped by the host before reaching the router. Using **macvlan** (internal, no parent interface) gives pure L2 segments that bypass host filtering while still having no way out, so the router stays the only path.

### Why SNAT on the router?

Targets such as Juice Shop ship without a shell, so a return route cannot be added inside them. The router masquerades traffic leaving `targets0`, and conntrack handles the replies.
Trade-off: target-side logs (web access, SSH auth) see the router IP (`10.10.20.254`). The real attacker IP is preserved in Suricata alerts, which sniff **before** SNAT.

### Why named interfaces (`attack0`, `targets0`)?

Docker does not guarantee `eth0`/`eth1` ordering across restarts. Compose's `interface_name` pins stable names, so Suricata always listens on the right side. The router entrypoint also detects interfaces by IP as a safety net.

---

## Screenshots

*To be added:* Grafana alert dashboard, Suricata alert timeline, detection-test report.

<!-- ![Grafana dashboard](docs/screenshots/grafana-alerts.png) -->

---

## License

[MIT](LICENSE). The vulnerable applications used as targets keep their own licenses.
