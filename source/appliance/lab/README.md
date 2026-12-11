# Victim Network

A three-node Ubuntu lab for benign HTTP and PostgreSQL traffic, network segmentation and defensive logging. It uses two internal Docker bridges and synthetic stationery records.

| Node | Subnet A · DMZ | Subnet B · Internal | Access |
|---|---|---|---|
| Web | 172.28.231.10 | 172.28.232.10 | Listens on A at TCP 8080. Queries PostgreSQL from its B address. |
| PostgreSQL | | 172.28.232.20 | Listens on B at TCP 5432. Requires SCRAM authentication from the web node's exact B address for the read-only role. |
| Observer | 172.28.231.30 | 172.28.232.30 | Sends HTTP requests on A. PostgreSQL rejects direct database login from its B address. |

Both bridges use Docker's isolated gateway mode. The host bridge interfaces have no IP addresses, the services publish no ports, and the two dual-homed containers have IPv4 forwarding disabled. Docker administration remains a trusted host capability. PostgreSQL sees the app's address on B, so the database allowlist uses that address to enforce the DMZ-to-backend application path.

## Files

| Path | Purpose |
|---|---|
| `docker-compose.yml` | Three service definitions and two isolated bridges |
| `src/Dockerfile`, `src/app.py` | Shared Alpine image and small Python HTTP app |
| `db/pg_hba.conf`, `db/seed.sql` | Database connection policy and synthetic fixture |
| `vn.sh`, `isolation.py` | Ubuntu launcher, isolation checks and capture workflow |
| `SHA256SUMS` | SHA-256 manifest of the source files |
| `captures/` | Created on the host by the demo |

## Start on Ubuntu

Use native rootful Docker Engine 28 or later, the current Docker Compose v2 plugin, Python 3, and `ip` from `iproute2`. The commands use the local Docker socket at `/var/run/docker.sock`. Run preflight and startup with `sudo` so the launcher can disable IPv6 on the two lab bridges before their container interfaces come up. The setting is applied only to those two interfaces and disappears when Docker removes them. Run them from the extracted directory. The preparation step needs access to the image registry and Alpine package repository. It builds and pulls images without starting lab services. It prints the image IDs because upstream image tags and package versions can change between builds.

```bash
sha256sum -c SHA256SUMS &&
sudo bash vn.sh prepare &&
sudo bash vn.sh start &&
mkdir -p captures &&
sudo bash vn.sh demo &&
sudo chown -- "$(id -u):$(id -g)" captures/vn-*.pcap
```

`start` checks the rendered Compose model and looks for overlapping host routes. It then creates the bridges and stopped containers, checks the live bridge and container configuration, and starts the services only after those checks pass. To inspect the stopped configuration yourself, run `sudo bash vn.sh preflight` after preparation and before starting.

If either subnet overlaps a host or VPN route, preflight stops safely. Choose a different unused private pair and update the addresses consistently in the Compose file, the HBA file, the launcher and the verifier before re-running. Regenerate the source checksums for your edited copy. The fixed project and bridge names are intended for one lab instance per host.

## Verify isolation after startup

```bash
sudo bash vn.sh verify
```

| Check | Expected observation |
|---|---|
| Host bridge and container inspection | No host bridge addresses, no routes covering the lab ranges and no published ports |
| Host → web TCP 8080 or database TCP 5432 | Direct TCP connections fail. The host test restricts probes to on-link destinations. |
| A-only control → web TCP 8080 | TCP connects. |
| A-only control → database TCP 5432 | TCP cannot connect across the subnets. |
| Observer B → PostgreSQL TCP 5432 | PostgreSQL explicitly rejects this source in `pg_hba.conf`. |
| Observer A → web → PostgreSQL | The HTTP response contains the seeded notebook and pencil records. |

The host and DMZ-only checks run against live services. The launcher leaves LAN routing untouched.

## Capture and inspect

```bash
mkdir -p captures &&
sudo bash vn.sh demo &&
sudo chown -- "$(id -u):$(id -g)" captures/vn-*.pcap
sudo bash vn.sh logs
```

`demo` starts a bounded `tcpdump` capture before issuing one `GET /items` from the Observer. The app opens a fresh PostgreSQL TCP connection for its fixed `SELECT`. A temporary process using the Observer image shares only the web container's network namespace. This sees both connections at their endpoint without needing to mirror bridge traffic. It adds no network endpoint. The runner exports the capture to a unique file in `captures/`, checks for both TCP opens and both request payloads, and prints its SHA-256.

Open the printed path in Wireshark.

| What to inspect | Wireshark display filter |
|---|---|
| HTTP connection | `tcp.port == 8080` |
| PostgreSQL connection | `tcp.port == 5432` |
| Initial SYN packets | `tcp.flags.syn == 1 && tcp.flags.ack == 0` |

For either connection, pick the initial SYN and use **Follow → TCP Stream**. Return to the packet list with that stream filtered and inspect its first three packets for SYN, SYN-ACK and ACK. For HTTP look for `GET /items` and the JSON response. For PostgreSQL look for `SELECT id, label FROM lab_items ORDER BY id` and the returned rows. If needed, use **Decode As** to select HTTP on TCP 8080 or PostgreSQL on TCP 5432. Capture traffic is deliberately cleartext at the application layer and the database credentials are synthetic.

To generate traffic without a capture:

```bash
docker --host unix:///var/run/docker.sock compose -p steve-vn -f docker-compose.yml \
  --env-file /dev/null exec -T observer \
  curl --noproxy '*' -fsS --max-time 8 http://172.28.231.10:8080/items
```

## Stop

```bash
sudo bash vn.sh stop
```

The stop command removes the containers and bridges. PostgreSQL uses a disposable in-memory data directory. Host captures remain under `captures/`.

## References

- [Docker bridge gateway modes](https://docs.docker.com/engine/network/port-publishing/#gateway-modes)
- [Docker Compose internal networks](https://docs.docker.com/compose/how-tos/networking/#internal-networks)
- [PostgreSQL 17 host-based authentication](https://www.postgresql.org/docs/17/auth-pg-hba-conf.html)
