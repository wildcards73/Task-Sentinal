# TaskSentinel — Process Watchdog & Auto-Termination Guard

TaskSentinel is a real-time Windows process auditing, threat intelligence, and quarantine management application. It monitors running processes (directly from your Windows PC Task Manager or via imported snapshots), compares every executable against a curated **Microsoft Known-Good Baseline**, detects impersonation and typosquatting attacks, and prompts you—or acts automatically based on policy—to isolate suspicious processes into a **Golden Baseline Quarantine Vault**.

---

## What It Does

1. **Tracks Task Manager Processes in Real Time**
   - Reads live processes directly from your host machine via native PowerShell (`Get-Process`) or supports pasting/importing JSON/CSV Task Manager snapshots.
   - Measures instantaneous per-process CPU usage using a **200ms two-sample delta** across logical cores (matching Windows Task Manager rather than reporting cumulative CPU seconds).
2. **Audits Against the Microsoft Known-Good Baseline**
   - Cross-references running executables against canonical Windows binaries (`smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `svchost.exe`, `explorer.exe`, `dwm.exe`, etc.), expected publishers, and canonical system directories (`C:\Windows\System32\`).
   - Detects **Critical Masquerades** (e.g., `svchost.exe` or `lsass.exe` running out of `%APPDATA%` or `C:\ProgramData\`), **Typosquats** (e.g., `svch0st.exe`, `csrs.exe`), and **Unsigned Executables** launched from temporary or user-writable folders.
3. **Interactive & Automated Termination Prompts**
   - Pops an interactive alert when an unknown or suspicious process appears, asking whether to **Quarantine to Vault**, **Quarantine & Blacklist**, **Trust & Whitelist**, **Ignore Once**, or investigate further.
4. **Live Web Search & AI Threat Audit**
   - **Web & Community Search**: Queries Google Search grounding (with curated fallback links to **VirusTotal**, **BleepingComputer**, **File.net**, and **Microsoft Learn**) to gather community consensus on unknown executables.
   - **AI Threat Audit**: Scores risk (`0–100`), maps behaviors to **MITRE ATT&CK** techniques, checks for masquerading indicators, and provides an actionable recommendation. (Includes a deterministic local rules engine when no API key is configured.)
5. **Golden Baseline Quarantine Vault**
   - Terminates the suspicious PID, relocates the binary to `C:\ProgramData\TaskSentinel\Vault\`, appends `.tsquarantine` to neutralize execution, strips permissions using `icacls /deny Everyone:(X)`, tracks a **30-day TTL**, and supports **1-click Restore** or permanent **Purge**.
6. **Desktop Widget & Full Console Modes**
   - Defaults to a compact **Windows 11 Acrylic Desktop Widget** (pinnable, collapsible to a peek bar, dockable, with live CPU/RAM meters and quick actions) and expands into a full multi-tab security console.

---

## How It Works

### Architecture

TaskSentinel runs as a full-stack application on a single server (default port **3000**):

- **Frontend (`src/`)**: React 19 + TypeScript + Tailwind CSS v4 SPA providing the Desktop Widget, full Task Manager Data Grid, Microsoft Baseline Catalog, Policy Settings, Quarantine Vault manager, and PowerShell Agent Generator.
- **Backend Bridge (`server.ts`)**: Express server that serves the Vite frontend and exposes local OS/AI endpoints:
  - `GET /api/system/info` — Detects host OS (`win32` vs. Unix/container) and hardware memory.
  - `GET /api/system/processes` — On Windows, executes an encoded PowerShell script using 200ms delta sampling to calculate true instantaneous `cpuPercent` and `memoryMb` for active processes with executable paths. On non-Windows hosts (e.g., Linux containers), reads `ps` normalized by CPU core count.
  - `POST /api/system/kill` — Terminates a target PID (`taskkill /F /PID` on Windows, `kill -9` on Unix).
  - `POST /api/quarantine/isolate` — Enforces the **Anti-BSOD Guard**, terminates the PID, moves the binary to `C:\ProgramData\TaskSentinel\Vault\<name>_<timestamp>.tsquarantine`, applies `icacls ... /deny Everyone:(X)`, and returns the SHA-256 hash and 30-day expiration timestamp.
  - `POST /api/quarantine/restore` — Removes the deny-execute ACL (`icacls ... /remove:d Everyone`) and moves the file back to its original path.
  - `POST /api/quarantine/purge` — Permanently deletes the quarantined `.tsquarantine` artifact.
  - `POST /api/analyze-process` — Evaluates process telemetry via Gemini (`gemini-3.8-flash`) or falls back to the built-in offline Microsoft Baseline rules engine if `GEMINI_API_KEY` is unset.
  - `POST /api/web-search-process` — Performs live Google Search grounding for threat intelligence and returns citations plus direct lookup links (VirusTotal, BleepingComputer, File.net, Microsoft Learn).

### Anti-BSOD & Golden Baseline Guardrails

To prevent system instability or accidental data loss, TaskSentinel enforces:
- **Hard-Locked Core Immunity**: `System`, `smss.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `lsass.exe`, `winlogon.exe`, and `dwm.exe` cannot be terminated or quarantined—even in `STRICT_AUTO_KILL` mode.
- **Path Confinement**: Automated quarantine targets untrusted scratch locations (`%LOCALAPPDATA%\Temp`, `%APPDATA%`, `Users\Public`, `Downloads`), while executables in `C:\Program Files\` require an interactive prompt.
- **Storage & Retention Limits**: 30-day TTL retention, 1,024 MB (1 GB) vault cap, and 250 MB single-file threshold.

---

## Requirements

### Software & Runtime Requirements
- **Node.js**: v20.x or v22.x recommended (with `npm`).
- **Operating System**:
  - **Windows 10 / Windows 11 (Recommended for live monitoring)**: Required for real Task Manager process polling (`Get-Process`), Windows process termination (`taskkill`), NTFS ACL locking (`icacls`), and running the standalone `TaskSentinel-Watchdog.ps1` script.
  - **Linux / macOS / Cloud Container**: Supported for UI exploration, snapshot ingestion, threat analysis, and host `ps` inspection (Windows vault/PowerShell file moves run in simulated mode when not on `win32`).
- **Privileges (Windows)**:
  - Run your terminal / Node server **as Administrator** if you want to terminate elevated processes, write to `C:\ProgramData\TaskSentinel\Vault\`, or apply `icacls` restrictions to protected folders.
- **PowerShell Execution Policy (for Local Watchdog Script)**:
  - Windows PowerShell 5.1+ or PowerShell 7+ (the standalone watchdog uses `#Requires -RunAsAdministrator`).

### Optional API Key
- **`GEMINI_API_KEY`**: Enables generative AI threat audits (`/api/analyze-process`) and Google Search grounding (`/api/web-search-process`).
  - *If omitted or rate-limited*, TaskSentinel automatically falls back to its built-in deterministic baseline analyzer and curated threat intelligence lookup links.

---

## Installation & Setup

1. **Clone or download the project directory** and install dependencies:
   ```bash
   npm install
   ```

2. **Configure environment variables** (optional, for Gemini AI & Web Search grounding):
   Create a `.env` file in the project root based on `.env.example`:
   ```env
   GEMINI_API_KEY="your_gemini_api_key_here"
   PORT=3000
   ```

3. **Start the application (Development)**:
   ```bash
   npm run dev
   ```
   The Express + Vite engine starts on:
   ```
   http://localhost:3000
   ```

4. **Build & Run in Production**:
   ```bash
   npm run build
   npm start
   ```

5. **Type-Check / Lint**:
   ```bash
   npm run lint
   ```

---

## Usage Guide

### 1. Desktop Widget Mode (Default)
- Launches as an acrylic floating widget with live **CPU Load**, **RAM Used**, and **Flagged Threat** alerts.
- Use the titlebar controls to **Pin**, **Collapse to Peek Bar**, **Resize** (Compact / Medium), **Dock** (Top-Right / Center / Bottom-Right), or switch to **Full Console**.
- Per-process quick buttons let you run **Web Search**, **AI Audit**, **Trust/Whitelist**, or **Quarantine**.

### 2. Reading Your Real PC Task Manager
- Click **Read PC** (in the widget footer) or **Read PC Task Manager** (in the top bar) while running `npm run dev` locally on Windows.
- TaskSentinel queries your Windows host processes, calculates real-time CPU% and working set memory, and immediately audits every running executable against the Microsoft baseline.

### 3. Importing Snapshots Manually
- Open **Import Snapshot** in the top bar (or go to the **Local Agent** tab to copy the one-line PowerShell clipboard command):
  - Run the PowerShell capture command on your PC—it samples CPU over 250ms and copies clean JSON directly to your clipboard.
  - Paste the JSON/CSV into TaskSentinel's Import modal to audit any remote or offline Windows machine.

### 4. Configuring Termination & Quarantine Policies
Open **Full Console → Termination Policy** to choose how unknown processes are handled:
- **Prompt Mode (Interactive)** *(Default)*: Displays a confirmation dialog whenever an unlisted binary is detected.
- **Smart Heuristic Auto-Kill**: Automatically quarantines critical masquerades, typosquats, and temp-folder payloads while prompting for standard unknown utilities.
- **Strict Auto-Termination**: Immediately quarantines any process not matching the Microsoft catalog or your Custom Allowlist (Core Windows files remain protected by the Anti-BSOD guard).
- **Audit & Monitor Only**: Logs findings passively without killing or prompting.

You can also switch the **Golden Baseline Quarantine Vault** isolation mode between **Vault Isolation** (move + `.tsquarantine` + ACL lock), **Soft Suspend**, or **Kill Only**.

### 5. Running the Standalone Background Watchdog (`.ps1`)
- Go to **Full Console → Local Agent** to download or copy **`TaskSentinel-Watchdog.ps1`**.
- This script bakes in your current whitelist, masquerade rules, and Golden Baseline `Quarantine-ProcessBinary` function.
- Launch an elevated PowerShell prompt as Administrator and run:
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\TaskSentinel-Watchdog.ps1
  ```

### 6. Managing Quarantined Files
- Go to **Full Console → Quarantine Vault** to inspect vault storage usage (`1,024 MB` cap), copy **SHA-256** hashes, check remaining **30-day TTL** days, **Restore** false positives with 1 click, **Purge Expired** items, or export the vault manifest as CSV.
