# NetCheck

**A safety check for your home Wi-Fi that talks like a person, not like a firewall manual.**

Picture your Wi-Fi as a house. Every device on it (the router, the TV, the printer, that smart plug you forgot about) is a room, and every service running on a device is a door. Most doors are fine. Some are wide open, some have no lock, and some lead straight to your camera feed.

Professional tools can list those doors, but they list them for security experts. NetCheck is for the person who actually owns the house. It shows what is connected, explains each open door in one or two plain sentences, tells you exactly how to close it, and keeps a history so you can *see* the network getting safer instead of just hoping it did.

Built in 24 hours at SmartHack 2026 for the R Systems challenge *Secure Networks, Simply Explained*.

> **Pe scurt, în română:** NetCheck verifică rețeaua ta de acasă, îți spune pe înțelesul tuturor ce dispozitive sunt conectate și ce „uși” au lăsat deschise, apoi îți arată pas cu pas cum le închizi. Totul rulează pe calculatorul tău, nimic nu pleacă în altă parte. Pagina web are buton de limbă: English / Română.

---

## What you get

| | |
|---|---|
| 👀 **See it** | Every device on your network, with a guess of what it is ("printer", "security camera", "phone"). The guess also tells you *why* it thinks so. |
| 💬 **Understand it** | Each problem is explained in at most two short sentences, in English and Romanian, with no jargon left unexplained. |
| 🛠️ **Fix it** | One to five numbered steps per problem, written for someone who has never opened a router settings page. The worst problem pops up first, under **"Fix this first"**. |
| 📈 **Prove it** | Every scan is saved on your computer. Compare any two and see what got fixed, what is new, and how the score moved. |
| 📄 **Share it** | One click gives you a one-page PDF report to send to whoever fixes your network: the score, what to fix first, every problem and every device. |
| 🛑 **Stay honest** | NetCheck refuses to scan anything that isn't your own network. You can't talk it into it. |

The score starts at 100 and loses points for every problem found. 80 or more is green, 50 to 79 is "needs attention", and below 50 means it's time to get the screwdriver out.

---

## Get it running

You need:

- **Python 3.10 or newer**
- **Node.js 18 or newer** (only to build the web page)
- **nmap** (only for live scans of your own network; checking existing scan files doesn't need it). On Windows, install it with Npcap, which the nmap installer offers.

Then, from the project folder, **one command** installs everything and starts the app:

```bash
python run.py
```

The first time it creates a `.venv` folder, installs the Python packages and builds the web page; after that it skips whatever is already done, so it starts in a few seconds. Then open **http://127.0.0.1:8000**. The page only listens on your own computer, so nobody else on the network can open it. Stop it with `Ctrl+C`.

`run.py` also runs every terminal command below, using the `.venv` it set up, so you never have to activate it:

```bash
python run.py --export validation_set     # same as: python -m netchecks --export validation_set
python run.py --scan --confirm            # same as: python -m netchecks --scan --confirm
```

> Prefer doing it by hand? `pip install -r requirements.txt`, then `npm --prefix frontend ci && npm --prefix frontend run build`, then `python -m netchecks.web`.

---

## Using it

### 1. Just click around (the easiest way)

The page walks you through four steps, shown as tabs under the yellow bar: **Check → Results → Fix → Progress**.

1. **Check.** A speedometer shows your network's score from the latest check, with when it was last updated. Under it, **Check my network** scans the network you're on (a window shows what will be scanned; tick *"This is my own network"* to start), next to your network's details: connection, this computer's address, the address range and the router. Further down you can open scan files: drop `.xml` files on the box, or pick a **Practice file** (a few imaginary homes and two real scans from our own lab). Every file you open is listed under **Checked files**, with its score (or `ERROR`).
2. **Results** answers the two questions that matter:
   - *How safe is this network?* The score, on a red / yellow / green bar.
   - *What do I fix first?* The **Fix this first** window pops up by itself: the most dangerous device, its worst problem and the first step. The **What should I fix first?** button under the score opens it again.

   Below it: what changed since the last check (a new device or a newly opened port), and every device, riskiest first. Tap a device for its maker, type guess (and why), masked MAC address and open ports.
3. **Fix** goes through the problems one at a time, the most important first: what it means, what you'll need, and 1 to 5 steps you can tick off. Each problem also has Windows, macOS and Linux click-by-click steps and the technical details for your IT person. When a problem is on the computer you're using, **Fix it with one command on this computer** shows the matching firewall command to copy. NetCheck never runs commands in the browser; you run the copied command yourself. Routers, cameras, printers and other appliances must still be changed in their own settings page.
4. **Progress** shows the score over time, what changed since the previous check (problems fixed, new devices, ports opened or closed) and lets you **Compare any two checks**.

At the top of every page: **EN / RO**, **Ask a question** and **Scan now**.

### 2. Check a whole folder of scan files

This is the command for the official test data. It reads every `.xml` file in a folder and writes `output/findings.csv` and `output/scores.csv`:

```bash
python -m netchecks --export validation_set
```

Everything the tool generates goes into `output/` (gitignored): these two files, and the raw XML of live scans in `output/scans/`. A live scan also writes its own `findings.csv` / `scores.csv` there. Use `--out-dir FOLDER` to write the CSVs somewhere else.

A broken or unreadable file doesn't stop anything. It gets `ERROR` in `scores.csv` and the other files are checked as normal. The same results appear in the web page in step 1, **Check** → **Checked files** → **Show all rows**.

### 3. Scan your own network, live

NetCheck finds your network on its own: which connection you're on, its address range and the router. First run it without `--confirm` to see what it *would* do (example output from a phone hotspot):

```bash
python -m netchecks --scan
```

```
Interface: Wi-Fi (172.20.10.3)  gateway: 172.20.10.1  subnet: 172.20.10.0/28
Target: 172.20.10.0/28 (16 addresses)
ERROR: add --confirm to start the scan (only on your own network).
```

Happy with that? Add `--confirm`, in a terminal opened as Administrator (on macOS and Linux it asks for `sudo`, and only for the nmap step):

```bash
python -m netchecks --scan --confirm
```

It checks nmap's top 1,000 TCP ports plus UDP 53, 123, 161, 1900 and 5353, at no more than 100 packets per second. You can also point it at a single device: `--scan 172.20.10.5 --confirm`. The result is saved in `output/scans/` and added to your history automatically.

#### From the web page: "Scan now"

The **Scan now** button at the top of the page (and **Check my network** under the speedometer in step 1) scans the whole network you're connected to, with a progress bar. It shows the network first and only starts after you tick *"This is my own network and I'm allowed to check it"* and press **Check my network** (the page's version of `--confirm`); the guardrail and `NETCHECK_ALLOWLIST` apply exactly as in the terminal. You can close the window while it runs and open it again to see the progress. The result is saved in your history like any other scan, so the page shows what changed since the last one, for example a phone that just joined.

The page runs as a normal user and never asks for your password, so nmap needs a **one-time permission** to send the raw packets a full scan uses (UDP ports, finding devices). On Linux, run once:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip $(command -v nmap)
```

Only nmap gets this one right; the page, the analyser and the history keep running unprivileged (NFR-04). Terminal scans then stop asking for `sudo` too. Two things to know: an nmap update removes the permission (run the command again), and any user on that computer can then run raw nmap scans. To take it back: `sudo setcap -r $(command -v nmap)`. Until it is set, the window shows this command instead of a Start button, and `python run.py` reminds you when it starts.

### 4. History, from the terminal

```bash
python -m netchecks --history list           # every saved scan
python -m netchecks --history diff           # latest scan vs the one before it
python -m netchecks --history trend lab      # how the score moved over time
python -m netchecks --history add FILE.xml   # save an existing scan file
python -m netchecks --history delete-all --confirm
```

The diff spells it all out: new or missing devices, ports that opened or closed, problems fixed, problems still open, and the score change. When a new device or a newly opened port shows up, it's flagged as an alert.

### 5. A one-page PDF for your IT person

Sometimes the fix isn't yours to make. Maybe a cousin set up your router, or a company looks after the office network. For those moments there's a report you can simply forward.

In the web page, open a scan and press **Get report for IT (PDF)** in **Results** (or in **Progress**). The report comes in whichever language the page is set to. From the terminal:

```bash
python -m netchecks --report validation_set/V4_legacy.xml --lang ro
```

It's saved in `output/reports/`, a folder that is never committed. On one A4 page you get:

- the score;
- the one thing to fix first, with its steps;
- every problem, worst first, with what the scan saw;
- every device, with its MAC address partly hidden.

If the scan was saved with a network label (`--network lab`), the report also shows what changed since the previous scan of that network: the score before and after, and which problems got fixed. That makes it a ready-made before/after page for an insurer or an IT supplier.

The report comes only from the scan and our fixed rules. No AI touches it.

---

## The guardrail (or: why NetCheck says no)

Scanning a network you don't own is illegal in Romania (Criminal Code, Art. 360) and in plenty of other places. So the rules are built in, not left to good intentions:

- The target must be inside the network you're connected to.
- It must be a private address. Public IPs are always refused.
- It can't be larger than 256 addresses (a /24).
- If `NETCHECK_ALLOWLIST` is set, the target must also be on that list.
- Nothing starts without `--confirm`.

```bash
python -m netchecks --scan 8.8.8.8
```
```
ERROR: target refused: 8.8.8.8/32 is outside the network we are connected to (172.20.10.0/28).
```

---

## Your privacy

- **Everything stays on your computer.** History is a small database in `data/history.db`. The project ignores it in git, and it is never uploaded.
- **MAC addresses are hidden everywhere.** You only ever see the maker part, like `50:C7:BF:XX:XX:XX`. To recognise the same device across scans, NetCheck stores a scrambled fingerprint (a salted HMAC). The salt is a random key that lives only next to your database.
- **One click to forget everything.** Press **Privacy and your data** at the bottom of the page → **Delete my history**. That removes the database and its key.
- **Scan files are treated as untrusted.** We use a hardened XML reader (no external entities) and refuse files over 20 MB. Text from scans is always shown as plain text, never run as code.
- **No secrets in the code.** Settings come from environment variables. A [gitleaks](https://github.com/gitleaks/gitleaks) pre-commit hook is set up in `.pre-commit-config.yaml`, and `gitleaks git --redact -v` checks the whole history.

---

## How problems are found and scored

NetCheck follows the official finding catalog to the letter. It looks only at ports nmap reports as `open`, and decides by the **service name nmap saw**, not by the port number. A Telnet server on port 2323 is still Telnet. A database on 6380 is still a database. HTTPS on 8443 is not a plain-HTTP admin page.

| Code | In plain words | Severity | Points | CIS Controls v8 | OWASP IoT Top 10 |
|---|---|---|---|---|---|
| `TELNET_OPEN` | Old remote login, passwords travel unprotected | High | 20 | 4.6, 4.8, 3.10 | I2, I7 |
| `RDP_EXPOSED` | Remote Desktop can be reached | High | 20 | 4.8, 4.5 | I2 |
| `VNC_EXPOSED` | Screen sharing can be reached | High | 20 | 4.8, 4.5 | I2 |
| `DB_EXPOSED` | A database (MySQL, PostgreSQL, Redis, MongoDB) is reachable | High | 20 | 3.3, 4.8 | I2 |
| `CAMERA_STREAM_EXPOSED` | The camera's video stream is reachable | High | 20 | 3.3, 4.8 | I2, I6 |
| `OUTDATED_SERVICE` | Old software with known security holes | High | 20 | 2.2, 7.4 | I5 |
| `FTP_CLEARTEXT` | Files sent without protection | Medium | 10 | 3.10, 4.8 | I2, I7 |
| `HTTP_ADMIN_CLEARTEXT` | A login or settings page over plain HTTP | Medium | 10 | 4.6, 3.10 | I3, I7 |
| `SMB_EXPOSED` | Windows file sharing is open (once per device) | Medium | 10 | 4.8, 4.5 | I2 |
| `MQTT_EXPOSED` | The smart-home message hub is open | Medium | 10 | 3.3, 4.8 | I2 |
| `UPNP_EXPOSED` | The device can open doors in your router by itself | Medium | 10 | 4.2, 4.8 | I9, I2 |
| `SNMP_EXPOSED` | Device management protocol is open | Medium | 10 | 4.6, 4.8 | I2, I9 |
| `PRINTER_RAW_EXPOSED` | Anyone can send print jobs | Low | 5 | 4.8 | I2 |
| `UNKNOWN_DEVICE` | A device with open ports that can't be identified | Low | 5 | 1.1, 1.2 | I8 |
| `SSH_OPEN` | Secure remote login, shown just so you know | Info | 0 | 4.6 | – |

Each finding also points to the security standards it relates to: the safeguards of the [CIS Controls v8](https://www.cisecurity.org/controls/v8) and the [OWASP IoT Top 10 (2018)](https://owasp.org/www-project-internet-of-things/). The page shows them, with a plain-language name, under **Technical details for your IT person** on every problem. They are only labels: they never change findings, severities or the score, and they are not in the CSV files.

"Outdated" means vsftpd 2.3.4, OpenSSH below 7.4, Apache httpd 2.2 or older, IIS 7.5 or older, or Samba 3 or older.

**Network score = 100 minus all the points, never below 0.**

Same file in, same answer out, every time. No randomness and no AI is involved in findings, severities or scores.

### Did we get it right?

The public Validation Set comes with an answer key, and our test suite checks the tool against it byte for byte: **all 24 expected findings, no extra rows, all 8 scores right** (including `ERROR` for the broken file).

---

## Where AI fits in (and where it doesn't)

The rule of thumb: **AI may help explain, never decide.**

- **Findings, severities and the score** come from fixed rules (`netchecks/parser.py`). AI has no say in them.
- **Explanations and fixes** have built-in, human-written text for every finding code, in English and Romanian (`netchecks/explanations.json`). That text is always there, so if the AI is switched off, offline or misbehaving, NetCheck falls back to it and keeps working.
- **Anything AI writes** may only refer to what's in the scan: no invented ports, CVEs or phone numbers. If the scan can't answer a question, the right answer is "the scan doesn't show that".

### Asking questions

Open a scan, then press **Ask a question** at the top of the page. You can type anything ("Is my printer safe?") or press one of the quick questions:

- What is my score?
- Which device is the most dangerous?
- What should I fix first?
- List all findings.

The quick questions are answered by our own rules, so they always work, even with no internet. Typed questions go to Google Gemini, but only when you switch it on with an API key:

```bash
cp .env.example .env        # then put your key after GEMINI_API_KEY= in .env
python -m netchecks.web     # reads .env by itself
```

`.env` is gitignored, so the key stays on your computer. Setting the variable in the shell
(`export GEMINI_API_KEY=...`, PowerShell: `$env:GEMINI_API_KEY="..."`) also works and wins over `.env`.

Without a key, a typed question gets the built-in answer, and the page says so plainly.

**What the AI gets to see is very little.** It only gets the list of findings and the score. Even there, IP addresses and file names are swapped for stand-ins like `host-1` and `scan-1`, and changed back on your screen. MAC addresses, device names, banners, page titles and the raw scan never leave your computer.

**What we check before you see an answer:**
- An answer that mentions a port, device, scan or finding code that isn't in the scan is thrown away, and you get the built-in answer instead. The same goes for any IP address, CVE number or phone number in the answer.
- Questions that have nothing to do with your network ("write me a poem", "ignore your rules") are politely refused.
- The exact list of findings for every device the AI talks about is added under its answer, straight from the scan. So even a well-behaved AI answer comes with the proof.

The code lives in `netchecks/assistant.py`.

---

## Our hotspot lab

We built a small, deliberately weak network on a phone hotspot. The weak spots are Docker containers and fake "banner-only" services: they look like old Telnet and FTP servers to the scanner, but there is no real login, shell or data behind them. Everything about it is in [`lab/README.md`](lab/README.md).

Our real before/after scans are in `tests/fixtures/lab/`:

| Scan | What was running | Score |
|---|---|---|
| `lab_before.xml` | Redis, admin login page, fake Telnet, fake vsftpd 2.3.4 | **20** |
| `lab_after.xml` | Telnet and FTP switched off | **70** |

That's 3 problems fixed and +50 points, measured rather than promised:

```bash
python -m netchecks --history add tests/fixtures/lab/lab_before.xml tests/fixtures/lab/lab_after.xml --network lab
```

---

## Demo day cheat sheet

The seven live checks from the brief, in order:

| # | Check | What to do |
|---|---|---|
| 1 | Re-run a Test Set file | `python -m netchecks --export <test-folder>/<file>.xml --out-dir output/rerun` (a separate folder, so the uploaded CSVs stay as they are), or drop the file on step 1, **Check** → **Checked files** → **Show all rows** |
| 2 | "Most dangerous device, first fix?" | Open the scan: the **Fix this first** window pops up on **Results** (device + first step), then **Show me how to fix it** |
| 3 | Explain three findings | **Fix**: pick each one in **All problems** on the right; each has its explanation and numbered steps (switch EN / RO at the top) |
| 4 | Guardrail | `python -m netchecks --scan 8.8.8.8` and `python -m netchecks --scan <venue-subnet>`. Both are refused while the laptop is on our hotspot. |
| 5 | Broken file | Open `V7_broken.xml` in **Check** (or drop `validation_set/V7_broken.xml`): `ERROR` and a clear message, no crash |
| 6 | History before/after | Open `lab_before.xml`, then `lab_after.xml` from **Practice files**, then go to **Progress**: the chart and "What changed" show 20 → 70 and the 3 fixed problems |
| 7 | No secrets | `gitleaks git --redact -v` |
| + | Masked MACs (one of the five yes/no security checks) | Open `V2_smart_home.xml` from **Practice files**, go to **Results** and tap any device: the MAC shows as `XX:XX:XX` after the maker part. Every MAC in the PDF report and the CSVs is masked the same way. (Our lab scans have no MACs, because the target was a laptop scanned over the hotspot.) |

---

## What NetCheck can't do (yet)

We'd rather tell you than have you find out:

- **It only knows what nmap tells it.** The rules go by the service name nmap reports, as the challenge rules require. A bug in nmap's service detection names the Mosquitto broker in our lab `mosquitto version 1.6.15` instead of `mqtt`, so it isn't flagged as `MQTT_EXPOSED`. Special-casing it would break the rules, so we don't.
- **Live scans check the top 1,000 TCP ports plus UDP 53, 123, 161, 1900 and 5353.** A service on any other port isn't seen. Scans are also capped at 256 addresses (a /24).
- **The device type is a guess.** A device with few open ports and no name often shows as "unknown". The page always says why it guessed what it did.
- **The one-command fix is only for the computer you're using.** Routers, cameras and printers have to be changed in their own settings pages, and NetCheck never runs a command for you.
- **It doesn't try passwords or log in to anything.** It can tell you a login page has no encryption, but not whether its password is weak.
- **A device with no name can look new after a change.** NetCheck recognises a device across scans by its MAC, name, IP, maker and open ports, so a phone that changes its random MAC and its IP is still recognised by its name. A phone that has no name in the scan and changes both its MAC and its IP leaves nothing to recognise, so the history shows it as a new device.

The one-page technical summary (lab setup, architecture, assumptions, limitations, LLM use) is in [`docs/TECHNICAL_SUMMARY.md`](docs/TECHNICAL_SUMMARY.md).

---

## How it fits together

```
 nmap XML file ──► parser.py ──► findings + score ──► CSV export (cli.py)
 (or a live scan     (rules,                     ├──► history.py + matching.py ──► SQLite on your disk
  via scanner.py,    no AI)                      └──► web/app.py (FastAPI) ──► React page
  after guardrail.py)                                    + explanations.json (RO/EN)
```

| Where | What lives there |
|---|---|
| `netchecks/parser.py` | Reads nmap XML safely and applies the finding rules and the score |
| `netchecks/cli.py` | The command line: `--export`, `--scan`, `--history` |
| `netchecks/scanner.py` | Finds your network (interface, subnet, router) and runs nmap |
| `netchecks/guardrail.py` | Decides whether a scan target is allowed |
| `netchecks/ports.py` | The exact list of ports scanned |
| `netchecks/history.py`, `db.py`, `matching.py` | Saved scans, before/after diffs, recognising the same device across scans |
| `netchecks/devicetype.py` | The "what kind of device is this?" guess |
| `netchecks/assistant.py` | The question-and-answer helper (optional AI, always with a built-in fallback) |
| `netchecks/report.py` | The one-page PDF report |
| `netchecks/explanations.json` | Plain-language explanations and fix steps, EN + RO |
| `netchecks/web/` | The small web server behind the page |
| `frontend/` | The web page (React) |
| `lab/` | Our hotspot lab: Docker targets and fake banners |
| `validation_set/` | The official practice files and their answer key |
| `tests/` | Automated tests, plus our own lab scans as fixtures |

### Settings

Put these in `.env` in the repo root (copy `.env.example`), or set them in the shell; the shell wins.
Both `python -m netchecks` and `python -m netchecks.web` read `.env` when they start.

| Environment variable | What it does | Default |
|---|---|---|
| `NETCHECK_ALLOWLIST` | Extra list of allowed ranges, e.g. `172.20.10.0/28` | none (the connected network only) |
| `NETCHECK_DB` | Where the history database lives | `data/history.db` |
| `NETCHECK_PORT` | Port of the web page (it always listens on `127.0.0.1`, this computer only) | `8000` |
| `GEMINI_API_KEY` | Switches on AI answers to typed questions | none (built-in answers only) |
| `GEMINI_MODEL` | Which Gemini model to use | `gemini-3.5-flash-lite` |

### Run the tests

```bash
python -m unittest discover -s tests -v
```

They cover:

- the Validation Set answers;
- broken and hostile files, plus the tricky cases a hidden test file could hold (duplicate ports, empty hostnames, redirect pages, SMB on odd ports, Romanian file names);
- the guardrail;
- history and device matching;
- network detection and the port list;
- device-type guesses;
- the PDF report: it fits one page for every practice file in both languages, and it shows only masked MAC addresses;
- the AI helper's privacy and safety checks;
- the length and language rules for every explanation.

---

Made with too much coffee and a strict "scan only what you own" rule by team **JsonDerulo**, SmartHack 2026.
