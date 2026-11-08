# Hotspot lab

Deliberately weak targets for our own hotspot. No real data, shells or passwords anywhere.

## Start

1. Connect the scanner laptop **only** to our hotspot `RSH-<team-number>` (no venue Wi-Fi).
2. Find the laptop's hotspot IP (`ip addr` / `ipconfig`), then:

```
LAB_IP=172.20.10.3 docker compose up -d
```

Without `LAB_IP`, ports bind to 127.0.0.1 only (safe default, but not visible on the hotspot).

## Expected findings (all running)

| Port | Service | Finding |
|---|---|---|
| 6379 | Redis | DB_EXPOSED |
| 1883 | Mosquitto 1.6 | MQTT_EXPOSED |
| 8080 | nginx "Router Admin Login" | HTTP_ADMIN_CLEARTEXT |
| 2323 | fake BusyBox telnetd | TELNET_OPEN |
| 21 | fake vsftpd 2.3.4 | FTP_CLEARTEXT + OUTDATED_SERVICE |

Expected score for this host: 100 - (20 + 10 + 10 + 20 + 10 + 20) = 10.

In our real scan (`tests/fixtures/lab/lab_before.xml`) a bug in nmap's service detection names
the Mosquitto service `mosquitto version 1.6.15` instead of `mqtt`. The rules must follow nmap's
service name, so MQTT_EXPOSED is not reported and the measured score is 20.

## Scan (from another laptop on the hotspot, as admin, from the repo root)

The tool's guardrail checks the target, runs nmap, saves the XML and adds the scan
to the local history automatically:

```
python -m netchecks --scan <LAB_IP> --confirm --scan-out tests/fixtures/lab/lab_before.xml --network lab
```

## Before/after

```
docker compose stop telnet ftp
python -m netchecks --scan <LAB_IP> --confirm --scan-out tests/fixtures/lab/lab_after.xml --network lab
```

The second scan prints the diff against the first one. Resolves TELNET_OPEN,
FTP_CLEARTEXT and OUTDATED_SERVICE; score goes 10 -> 60 as designed (20 -> 70 in our real scans). Show it again any time with
`python -m netchecks --history diff --network lab`.

## Stop

```
docker compose down
```
