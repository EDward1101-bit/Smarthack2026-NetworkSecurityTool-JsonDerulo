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

## Scan (from another laptop on the hotspot, as admin)

```
nmap -sS -sU -sV --script http-title -p T:21,1883,2323,6379,8080,U:53,123,161,1900,5353 --max-rate 100 -oX tests/fixtures/lab/lab_before.xml <LAB_IP>
```

## Before/after

```
docker compose stop telnet ftp
nmap ... -oX tests/fixtures/lab/lab_after.xml <LAB_IP>
```

Resolves TELNET_OPEN, FTP_CLEARTEXT and OUTDATED_SERVICE; score goes 10 -> 60.

## Stop

```
docker compose down
```
