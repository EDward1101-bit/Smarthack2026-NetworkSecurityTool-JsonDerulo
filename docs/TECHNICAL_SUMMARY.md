# NetCheck: technical summary

Team **JsonDerulo**, SmartHack 2026, R Systems challenge *Secure Networks, Simply Explained*.

## Lab setup

- A phone hotspot with only our own devices on it. The scanner laptop joins only the hotspot, never the venue Wi-Fi.
- The weak targets run on a second laptop (`lab/docker-compose.yml`):
  - Redis on 6379;
  - Mosquitto 1.6 on 1883;
  - an nginx "Router Admin Login" page over HTTP on 8080;
  - two fake banner-only services that look like BusyBox telnetd on 2323 and vsftpd 2.3.4 on 21. They have no real login, shell or data behind them.
- Before/after: we scanned the laptop with everything running, stopped Telnet and FTP, then scanned it again. The real nmap XML files are in `tests/fixtures/lab/`. The score went from **20 to 70**, with 3 problems fixed: `TELNET_OPEN`, `FTP_CLEARTEXT` and `OUTDATED_SERVICE`.

## Architecture

```
nmap XML ─► parser.py (rules) ─► findings + score ─► cli.py ─► findings.csv / scores.csv
   ▲                                   ├─► history.py + matching.py ─► SQLite (local only)
scanner.py ◄─ guardrail.py             └─► web/app.py (FastAPI, 127.0.0.1) ─► React page
                                              + explanations.json (EN/RO) + assistant.py (optional LLM)
```

- **Python 3.10+.** We use `defusedxml` for parsing, FastAPI and uvicorn for the local web server, `fpdf2` for the PDF report and SQLite for history.
- **Front end:** React 18, Vite and Tailwind. `python run.py` sets up and starts everything.
- **Findings and score:** Fixed rules in `parser.py` that follow the official catalog. The score is 100 minus the points, never below 0. Same input, same output.
- **Standards:** Every finding is mapped to CIS Controls v8 safeguards and the OWASP IoT Top 10 (2018), and the page shows these under "Technical details". The mapping is only a label: it is not in the CSVs and never affects findings or the score.
- **Guardrail:** Live scans must target the connected subnet and a private address range, cover at most a /24, and fall inside `NETCHECK_ALLOWLIST` if that is set. They also need `--confirm`. Public IPs are always refused.
- **Least privilege:** Only nmap gets raw-socket rights, through `setcap` on Linux or an admin terminal on Windows. The analyser, the web server and history run as a normal user.
- **History:** Devices are recognised across scans by weighing several signals: a salted MAC hash, hostname, IP, vendor and open services. This only affects the history and never changes findings or the network score.
- **Device-type guess:** Points from hostname, vendor, services and whether the MAC is random. The page always shows why it guessed a type, and the guess never changes findings or the score.

## Assumptions

- Only ports with state `open` count. `filtered` and `open|filtered` are ignored.
- Rules match **nmap's service name**, not the port number. For example, Telnet on 2323 is still `TELNET_OPEN`, and HTTPS on 8443 is not `HTTP_ADMIN_CLEARTEXT`.
- "Outdated" means exactly the catalog's list: vsftpd 2.3.4, OpenSSH below 7.4, Apache httpd 2.2 or older, IIS 7.5 or older, and Samba 3 or older.
- `SMB_EXPOSED` counts once per device. `UNKNOWN_DEVICE` means a host with open ports that nothing identifies.
- A file that cannot be read safely is marked `ERROR` in `scores.csv`, and the other files are processed normally. "Cannot be read safely" means malformed XML, a non-nmap file, external entities or a file over 20 MB.

## Limitations

- **We only know what nmap tells us.** The rules go by nmap's service name, as the challenge rules require. A bug in nmap's service detection reports Mosquitto in our lab as `mosquitto version 1.6.15` instead of `mqtt`, so `MQTT_EXPOSED` is not reported. Hardcoding a workaround would break the rules, so we don't.
- **Live scans cover the top 1,000 TCP ports plus UDP 53, 123, 161, 1900 and 5353.** Services on other ports are missed. Scans are capped at a /24 and 100 packets per second.
- **The device type is a guess.** Devices with few open ports and no hostname often show as "unknown".
- **The one-command firewall fix is only offered for this computer.** Routers, cameras and printers must be changed in their own settings pages, and NetCheck never runs commands itself.
- **We don't log in or test passwords.** For example, "an admin page over HTTP" doesn't tell you whether the password is weak.
- **Device matching in the history needs at least one stable signal.** This is separate from the network score. A phone that changes its random MAC and its IP is still recognised by its hostname. If the scan has no hostname for it either, nothing stable is left to recognise, so the history shows it as a new device.

## LLM use

- **Findings, severities and scores never use an LLM.**
- **Explanations and fixes** are written by us in English and Romanian, at about a 12-year-old reading level (`netchecks/explanations.json`). The tests check the length and language rules.
- **"Ask a question":**
  - Quick questions (score, most dangerous device, what to fix first, list findings) are answered by rules.
  - Typed questions go to Google Gemini, only if `GEMINI_API_KEY` is set.
- **What the model sees:** Only the findings and the score. IPs and file names are swapped for stand-ins, and MACs, hostnames, banners and raw scans are never sent.
- **Checks on every answer:** It is thrown away, and the built-in text is shown instead, if it mentions:
  - a port, device, scan or finding code that is not in the scan;
  - any IP address, CVE number or phone number.
  
  Off-topic questions and prompt injections are refused. The real findings from the scan are always shown under the answer.
- **Fallback:** With no key, no network or a rejected answer, the tool uses the built-in text and says so.

## Results

- **Validation Set:** All 24 expected findings, no extra rows, and all 8 scores correct, including `ERROR` for `V7_broken.xml`.
- **Tests:** 130 automated tests (`python -m unittest discover -s tests`).
- **Secrets:** `gitleaks` finds no leaks in the git history.
