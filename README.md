<p align="center">
  <img src="assets/hytale-preflight-icon.png" alt="Hytale Pre-Flight Checker Icon" width="128" />
</p>

<h1 align="center">Hytale Pre-Flight &amp; Safe-Update Checker</h1>

<p align="center">
  <strong>Zero-dependency pre-launch diagnostics, patch-day backup scrubber, and export compliance auditor for Hytale dedicated servers.</strong>
</p>

<p align="center">
  <a href="https://github.com/gusikows5/hytale-preflight-checker/actions/workflows/ci.yml"><img src="https://github.com/gusikows5/hytale-preflight-checker/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/python-3.8%2B%20(100%25%20stdlib)-3776AB?logo=python&logoColor=white" alt="Python 3.8+ Zero Dependencies" />
  <img src="https://img.shields.io/badge/Hytale-Java%2025%20%7C%20UDP%205520-0EA5E9" alt="Hytale Java 25 | UDP 5520" />
  <img src="https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20Pelican%20%2F%20Pterodactyl-22C55E" alt="Supported Platforms" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-F59E0B" alt="MIT License" /></a>
</p>

<p align="center">
  <img src="assets/hytale-preflight-showcase.png" alt="Hytale Pre-Flight & Safe-Update Checker Terminal Showcase" width="880" />
</p>

---

## Why This Exists

Operating a dedicated **Hytale** server during Early Access exposes hosts to several recurring boot and patch-day failure modes:

- **`zip END header not found` boot loops on `Assets.zip`**: Triggered when an automated updater or Hytale Downloader CLI overwrites `Assets.zip` while a lingering JVM process still holds a file lock, or when a multi-gigabyte download truncates mid-transfer.
- **Java 25 bytecode crashes & stale AOT caches**: Panel containers defaulting to Java 21 crash immediately on startup, and keeping an older `HytaleServer.aot` file after patching `HytaleServer.jar` triggers AOT cache mismatch failures.
- **Silent JSON config typos & TCP-only firewall rules**: A single trailing comma in `permissions.json` or `universe/worlds/*/config.json` halts boot, while forgetting **UDP `5520`** leaves servers unreachable.
- **Headless credential exposure (`auth.key` / `auth.enc`)**: Sharing full server zips for troubleshooting or publishing setups without scrubbing device OAuth tokens leaks server identity keys.
- **Infinite-money shop inversions**: A single `sell > buy` or `buy = 0` typo in JSON/YAML shop files can wreck a fresh economy within minutes of launch.

**Hytale Pre-Flight & Safe-Update Checker** (`hytale_preflight.py`) runs in under 2 seconds using **100% Python 3 Standard Library** (`zero pip install` dependencies)—ready out of the box on bare Ubuntu/Debian VPS hosts, Pelican & Pterodactyl Docker containers, and Windows Server machines.

---

## The 7 Automated Pre-Flight Checks (`check`)

| Check ID | Target | What It Verifies & Prevents |
| :--- | :--- | :--- |
| `1_JAVA_25_AOT` | Runtime & `HytaleServer.aot` | Verifies active JVM is strictly **Java 25+** and warns when `HytaleServer.aot` has an older modification timestamp than `HytaleServer.jar`. |
| `2_ASSETS_ZIP` | `Assets.zip` | Inspects the binary ZIP End-of-Central-Directory (`PK\x05\x06`) signature, central directory readability, and OS exclusive write locks to block `zip END header not found` crashes. |
| `3_PROCESS_LOCK` | Host JVM Processes | Detects active `HytaleServer.jar` processes via `jps -l` / `ps -ef` before you overwrite world or asset archives during maintenance. |
| `4_JSON_AND_UDP` | Core/World JSONs & Port `5520` | Parses `config.json`, `permissions.json`, `whitelist.json`, `bans.json`, and `universe/worlds/*/config.json` with exact line/column error reporting, plus probes local **UDP `5520`** bind status. |
| `5_AUTH_HYGIENE` | `auth.key`, `auth.enc`, `logs/` | Scans recent logs for accidental private key dumps, checks persistent headless OAuth token presence (`/auth login device`), and flags world-readable POSIX modes (`chmod 600` check). |
| `6_MODS_NPE_GUARD` | `mods/*.jar` & `mods/*.zip` | Verifies EOCD archive integrity across every mod/datapack archive and checks for community runtime NPE crash protection (such as *HyFixes* for vanilla bed/workbench NPEs). |
| `7_SHOP_ECONOMY` | `*shop*.json/yml`, `*economy*.json/yml` | Recursively audits JSON and YAML shop catalogs (zero PyYAML needed) to catch `sell_price > buy_price` inversions and `buy_price == 0` infinite-money loops. |

---

## Installation & Quick Start

No virtual environment or `pip install` required. Python `3.8+` is the only prerequisite.

### Option A: Clone or Download Release Archive

```bash
git clone https://github.com/gusikows5/hytale-preflight-checker.git
cd hytale-preflight-checker
```

Or grab `Hytale-PreFlight-Checker-v1.0.0.zip` directly from [GitHub Releases](https://github.com/gusikows5/hytale-preflight-checker/releases/tag/v1.0.0).

### 1. Run All 7 Pre-Launch Health Checks (`check`)

```bash
# Linux VPS / Pelican / Pterodactyl container
python3 hytale_preflight.py check --server-dir /srv/hytale/server

# Or use the included shell wrapper
./run_preflight.sh /srv/hytale/server
```

```powershell
# Windows Server / PowerShell
python hytale_preflight.py check --server-dir C:\HytaleServer

# Or double-click / run the batch wrapper
run_preflight.bat C:\HytaleServer
```

#### Custom UDP Port, Custom Java Binary, & Machine-Readable JSON Output

```bash
python3 hytale_preflight.py check \
  --server-dir /home/container \
  --udp-port 5520 \
  --java-cmd /opt/java/openjdk-25/bin/java \
  --json
```

- **Exit Code `0`**: Zero `[FAIL]` items (`Verdict: READY`).
- **Exit Code `1`**: One or more `[FAIL]` items detected (`Verdict: BLOCKED`)—ideal for pre-start hooks in systemd units, Pelican/Pterodactyl startup wrappers, or CI pipelines.

---

### 2. Pre-Patch Secret-Scrubbed Config Backup (`safe-prep`)

Before running the Hytale Downloader CLI on patch day, create a lightweight timestamped snapshot of your JSON/YAML configurations (`config.json`, `permissions.json`, `universe/worlds/*/config.json`, `mods/` text configs, and startup scripts) that **automatically excludes** `auth.key`, `auth.enc`, `HytaleServer.jar`, `HytaleServer.aot`, and `Assets.zip`:

```bash
python3 hytale_preflight.py safe-prep --server-dir /srv/hytale/server
```

`safe-prep` aborts automatically if `HytaleServer.jar` is still running or if `Assets.zip` is locked by the OS (pass `--force` only if you intentionally want an online config snapshot).

---

### 3. Export & Redistribution Compliance Scanner (`pack-audit`)

Sharing a server folder on GitHub, Discord, CurseForge, or BuiltByBit? Run `pack-audit` to guarantee your folder contains **zero** leaked `auth.key` / `auth.enc` secrets, copyrighted game binaries (`HytaleServer.jar`, `HytaleServer.aot`, `Assets.zip`), or redistributed third-party `.jar` binaries:

```bash
python3 hytale_preflight.py pack-audit --target-dir ./my-exported-setup
```

- **Exit Code `0`**: `"compliant": true` (`0` violations).
- **Exit Code `1`**: `"compliant": false` with an exact JSON list of offending relative paths and compliance reasons.

---

## Running the Test Suite

```bash
python3 -m unittest -v
```

Continuous Integration runs automatically on every push and pull request across **Ubuntu** and **Windows** on **Python 3.10** and **Python 3.12** via [GitHub Actions](.github/workflows/ci.yml).

---

---

## Need a Turnkey Hytale Java 25 Server, Season Pass Plugin, or Zero-VPS Tebex Storefront?

**Hytale Pre-Flight Checker** is part of the [**OrbisForge Studio**](https://gusikows5.github.io/orbisforge/) commercial Hytale server infrastructure suite. Deploy a complete monetized network in 5 minutes without org.slf4j crashes, crash-rollback reward dupes, or £12.50/mo SaaS theme fees:

| Commercial Release | Highlights | Live Preview & Instant License |
| :--- | :--- | :--- |
| **Complete Commercial Bundle** (**$49.99** — *Save $10.98*) | All 3 production releases below pre-wired 1:1 + 5-Minute Full-Stack Integration Guide. | [**Inspect & Get Full Stack →**](https://gusikows5.github.io/orbisforge/#buy-bundle_4999) |
| **OrbisBattlePass v1.0.0** ($15.99) | Native Java 25 (class v69.0) 50-tier Dual-Track (Free + Tebex VIP) BattlePass, 36 rotating quests & external SQLite WAL anti-dupe ledger. | [**Preview BattlePass →**](https://gusikows5.github.io/orbisforge/#buy-battlepass_1599) |
| **Skyblock & Lifesteal Setup v1.0.0** ($19.99) | 3-world Hytale Java 25 setup, 7-tier permissions, exploit-audited shop catalog & Pre-Flight AOT safety harness. | [**Preview Server Setup →**](https://gusikows5.github.io/orbisforge/#buy-skyblock_1999) |
| **OrbisStore Tebex Theme v1.0.0** ($24.99) | Mode A Zero-VPS Static Headless SPA (## Attribution & License/mo on Cloudflare Pages via Tebex.js modal) + Mode B 17-file Hosted Twig suite. | [**Preview Tebex Store →**](https://gusikows5.github.io/orbisforge/#buy-orbisstore_2499) |

Building your own Java 25 plugin? Grab our free MIT starter & JAR bytecode auditor: [**hytale-java25-sqlite-starter**](https://github.com/gusikows5/hytale-java25-sqlite-starter).

---

## Attribution & License

- **Built by OrbisForge (BuiltByBit Resource #144022)** — [View Official BuiltByBit Resource Listing](https://gusikows5.github.io/orbisforge/)
- Released under the [MIT License](LICENSE). Free for personal, community, commercial hosting panel, and CI/CD use.

