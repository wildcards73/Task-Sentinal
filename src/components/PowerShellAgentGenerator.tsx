import React, { useState } from 'react';
import { Terminal, Copy, Check, Download, ShieldCheck, AlertCircle, Play } from 'lucide-react';
import { AutoTerminationPolicy } from '../types/process';
import { MICROSOFT_KNOWN_BASELINES } from '../data/microsoftBaseline';

interface PowerShellAgentGeneratorProps {
  policy: AutoTerminationPolicy;
}

export const PowerShellAgentGenerator: React.FC<PowerShellAgentGeneratorProps> = ({ policy }) => {
  const [copiedScript, setCopiedScript] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const captureCommand = `$c=[Environment]::ProcessorCount;$s=@{};Get-Process|%{if($_.CPU){$s[$_.Id]=[double]$_.CPU}};Start-Sleep -m 250;Get-Process|?{$_.Path}|%{ $pct=0.0; if($s[$_.Id] -and $_.CPU -gt $s[$_.Id]){$pct=[math]::Round((($_.CPU-$s[$_.Id])/(0.25*$c))*100,1);if($pct -gt 100){$pct=100.0}}; [PSCustomObject]@{pid=$_.Id; name=($_.ProcessName+'.exe'); path=$_.Path; company=$(if($_.Company){$_.Company}else{'Unknown'}); cpuPercent=$pct; memoryMb=[math]::Round($_.WorkingSet64/1MB,1)} } | ConvertTo-Json -Depth 2 | Set-Clipboard`;

  const generatePs1Script = () => {
    const knownNames = Object.keys(MICROSOFT_KNOWN_BASELINES);
    const whitelist = policy.customWhitelist.map(w => `'${w.toLowerCase()}'`).join(', ');

    return `# ==============================================================================
# TaskSentinel - Windows Process Watchdog & Auto-Termination Agent
# Compares active Task Manager processes against the Microsoft Known-Good Catalog
# Mode: ${policy.mode} | BSOD Hard Protection: ${policy.protectWindowsCore ? 'ENABLED' : 'DISABLED'}
# ==============================================================================

#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [int]$IntervalSeconds = 4,
    [string]$LogPath = "$env:ProgramData\\TaskSentinel\\watchdog.log"
)

# Ensure log directory exists
$LogDir = Split-Path $LogPath -Parent
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  TaskSentinel - Windows Process Watchdog Active" -ForegroundColor White
Write-Host "  Baseline: Microsoft WDAC & Sysinternals Catalog" -ForegroundColor Gray
Write-Host "  Mode: ${policy.mode}" -ForegroundColor Yellow
Write-Host "==========================================================" -ForegroundColor Cyan

# Core Protected Windows Processes (Never terminate - prevents BSOD)
$CoreProtected = @('system', 'smss.exe', 'csrss.exe', 'wininit.exe', 'services.exe', 'lsass.exe', 'dwm.exe')

# Golden Baseline Quarantine Vault Setup
$VaultDir = "$env:ProgramData\\TaskSentinel\\Vault"
if (-not (Test-Path $VaultDir)) { New-Item -ItemType Directory -Path $VaultDir -Force | Out-Null }

# Microsoft Known Good Binaries & Canonical Directory
$KnownMsBaselines = @(${knownNames.map(n => `'${n.toLowerCase()}'`).join(', ')})
$CanonicalPaths = @('c:\\windows\\system32', 'c:\\windows\\systemapps', 'c:\\windows\\syswow64', 'c:\\windows')

# Custom Allowlist
$CustomWhitelist = @(${whitelist || "''"})

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $entry = "[$timestamp] [$Level] $Message"
    Add-Content -Path $LogPath -Value $entry
    Write-Host $entry -ForegroundColor $(switch ($Level) { "CRITICAL" {"Red"} "WARN" {"Yellow"} default {"Green"} })
}

function Quarantine-ProcessBinary {
    param([int]$ProcessId, [string]$FilePath, [string]$ProcessName)
    try {
        if ($CoreProtected -contains $ProcessName.ToLower()) {
            Write-Log "Anti-BSOD Guard: Blocked quarantine of core Windows component $ProcessName." "CRITICAL"
            return
        }
        Stop-Process -Id $ProcessId -Force -ErrorAction SilentlyContinue
        if ($FilePath -and (Test-Path $FilePath)) {
            $stamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
            $safeName = [System.IO.Path]::GetFileNameWithoutExtension($ProcessName)
            $vaultFile = Join-Path $VaultDir ($safeName + '_' + $stamp + '.tsquarantine')
            Move-Item -Path $FilePath -Destination $vaultFile -Force
            icacls "$vaultFile" /deny "Everyone:(X)" | Out-Null
            Write-Log "Quarantined binary $ProcessName to Vault: $vaultFile (ACL Deny Execute applied)" "CRITICAL"
        }
    } catch {
        Write-Log "Quarantine warning: $($_.Exception.Message)" "WARN"
    }
}

Write-Log "Watchdog initialized. Scanning running processes every $IntervalSeconds seconds..." "INFO"

while ($true) {
    try {
        $processes = Get-Process -IncludeUserName -ErrorAction SilentlyContinue | Where-Object { $_.Path }

        foreach ($p in $processes) {
            $name = ($p.ProcessName + ".exe").ToLower()
            $path = $p.Path.ToLower()
            $pid = $p.Id

            # 1. Skip core protected system processes
            if ($CoreProtected -contains $name) { continue }

            # 2. Check Custom Whitelist
            $isWhitelisted = $false
            foreach ($rule in $CustomWhitelist) {
                if ($rule -and ($name -eq $rule -or $path -like "*$rule*")) {
                    $isWhitelisted = $true
                    break
                }
            }
            if ($isWhitelisted) { continue }

            # 3. Masquerade Detection (e.g. svchost.exe outside System32)
            $isKnownMsName = $KnownMsBaselines -contains $name
            if ($isKnownMsName) {
                $isCanonical = $false
                foreach ($cp in $CanonicalPaths) {
                    if ($path.StartsWith($cp)) {
                        $isCanonical = $true
                        break
                    }
                }

                if (-not $isCanonical) {
                    Write-Log "CRITICAL MASQUERADE DETECTED: $name (PID $pid) running from non-standard path '$path'!" "CRITICAL"
                    ${
                      policy.killMasqueradesInstantly
                        ? `Write-Log "Quarantining masquerading binary (PID $pid)..." "WARN"
                    Quarantine-ProcessBinary -ProcessId $pid -FilePath $p.Path -ProcessName $name
                    continue`
                        : `# Prompting or logging based on policy`
                    }
                } else {
                    # Legitimate Microsoft process
                    continue
                }
            }

            # 4. Check for trusted digital signature
            $sig = Get-AuthenticodeSignature -FilePath $p.Path -ErrorAction SilentlyContinue
            if ($sig.Status -eq "Valid") {
                $signer = $sig.SignerCertificate.Subject
                if ($signer -match "Microsoft|Google|NVIDIA|Intel|Apple|Discord|Valve|Spotify|Adobe") {
                    continue
                }
            }

            # 5. Unknown Process Encountered!
            Write-Log "UNKNOWN PROCESS DETECTED: $name (PID $pid) at '$path'" "WARN"

            ${
              policy.mode === 'STRICT_AUTO_KILL'
                ? `# Strict auto-kill policy: Golden Baseline quarantine
            Write-Log "Strict policy active: Quarantining unknown PID $pid ($name)..." "WARN"
            Quarantine-ProcessBinary -ProcessId $pid -FilePath $p.Path -ProcessName $name`
                : policy.mode === 'HEURISTIC_AUTO_KILL'
                ? `# Heuristic kill if in temp/appdata or unsigned
            if ($path -like "*\\appdata\\local\\temp\\*" -or $path -like "*\\users\\public\\*" -or $path -like "*\\appdata\\roaming\\*") {
                Write-Log "Heuristic auto-kill: Quarantining suspicious untrusted process (PID $pid)..." "CRITICAL"
                Quarantine-ProcessBinary -ProcessId $pid -FilePath $p.Path -ProcessName $name
            } else {
                # Prompt user in console
                $title = "TaskSentinel Security Alert"
                $msg = "Unknown process detected:\`n\`nName: $name\`nPID: $pid\`nPath: $path\`n\`nDo you want to quarantine this process to the Golden Baseline Vault?"
                Add-Type -AssemblyName System.Windows.Forms
                $result = [System.Windows.Forms.MessageBox]::Show($msg, $title, [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Warning)
                if ($result -eq [System.Windows.Forms.DialogResult]::Yes) {
                    Quarantine-ProcessBinary -ProcessId $pid -FilePath $p.Path -ProcessName $name
                    Write-Log "User confirmed quarantine for PID $pid ($name)." "CRITICAL"
                }
            }`
                : policy.mode === 'PROMPT'
                ? `# Prompt user via native Windows Message Box
            Add-Type -AssemblyName System.Windows.Forms
            $title = "TaskSentinel: Unknown Process Detected"
            $msg = "Unknown process found:\`nName: $name (PID: $pid)\`nPath: $path\`n\`nWould you like to quarantine this process to the Golden Baseline Vault?"
            $result = [System.Windows.Forms.MessageBox]::Show($msg, $title, [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question)
            if ($result -eq [System.Windows.Forms.DialogResult]::Yes) {
                Quarantine-ProcessBinary -ProcessId $pid -FilePath $p.Path -ProcessName $name
                Write-Log "Quarantined PID $pid by user interactive approval." "CRITICAL"
            }`
                : `# Audit only
            Write-Log "Audit Only: Flagged $name ($pid) in log." "INFO"`
            }
        }
    } catch {
        Write-Log "Watchdog loop warning: $($_.Exception.Message)" "WARN"
    }

    Start-Sleep -Seconds $IntervalSeconds
}
`;
  };

  const handleCopyCommand = () => {
    navigator.clipboard.writeText(captureCommand);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 2000);
  };

  const handleCopyScript = () => {
    navigator.clipboard.writeText(generatePs1Script());
    setCopiedScript(true);
    setTimeout(() => setCopiedScript(false), 2000);
  };

  const handleDownloadScript = () => {
    const code = generatePs1Script();
    const blob = new Blob([code], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'TaskSentinel-Watchdog.ps1';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h2 className="text-lg font-bold text-white tracking-tight">Windows PowerShell Watchdog &amp; Live Ingestion</h2>
        <p className="text-xs text-slate-400 mt-1">
          Deploy TaskSentinel directly to your real Windows operating system to monitor Task Manager and auto-terminate unknown processes locally.
        </p>
      </div>

      {/* Step 1: Ingest Live Processes from Local Task Manager */}
      <div className="p-4 bg-slate-900 border border-slate-800 rounded-lg space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span className="w-5 h-5 rounded-full bg-cyan-500/20 text-cyan-400 text-xs font-mono font-bold flex items-center justify-center">
              1
            </span>
            <span className="text-sm font-semibold text-white">Capture Live Task Manager Processes to Clipboard</span>
          </div>
          <button
            onClick={handleCopyCommand}
            className="px-3 py-1.5 text-xs font-medium text-slate-200 hover:text-white bg-slate-800 hover:bg-slate-700 rounded transition-colors flex items-center gap-1.5"
          >
            {copiedCmd ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copiedCmd ? 'Copied Command!' : 'Copy 1-Liner'}</span>
          </button>
        </div>

        <p className="text-xs text-slate-400">
          Open Windows PowerShell on your PC, paste this command, and press Enter. It securely collects active process names, paths, PIDs, and memory to your clipboard, ready to paste into TaskSentinel:
        </p>

        <div className="p-3 bg-slate-950 border border-slate-800 rounded text-xs font-mono text-cyan-300 break-all select-all">
          {captureCommand}
        </div>
      </div>

      {/* Step 2: Dedicated Local Watchdog Script */}
      <div className="p-4 bg-slate-900 border border-slate-800 rounded-lg space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <span className="w-5 h-5 rounded-full bg-cyan-500/20 text-cyan-400 text-xs font-mono font-bold flex items-center justify-center">
              2
            </span>
            <div>
              <span className="text-sm font-semibold text-white">Run Continuous Windows Auto-Termination Watchdog</span>
              <div className="text-[11px] text-slate-400">Customized with your active policy: {policy.mode}</div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleCopyScript}
              className="px-3 py-1.5 text-xs font-medium text-slate-200 hover:text-white bg-slate-800 hover:bg-slate-700 rounded transition-colors flex items-center gap-1.5"
            >
              {copiedScript ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedScript ? 'Script Copied!' : 'Copy Script'}</span>
            </button>

            <button
              onClick={handleDownloadScript}
              className="px-3 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded transition-colors flex items-center gap-1.5 shadow-sm"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download .ps1</span>
            </button>
          </div>
        </div>

        <p className="text-xs text-slate-400 leading-relaxed">
          This PowerShell script runs in the background of your Windows machine. It checks active Task Manager processes every 4 seconds, cross-references your Microsoft baseline catalog, and automatically terminates unverified processes using native Windows <code className="text-slate-300 bg-slate-950 px-1 py-0.5 rounded">Stop-Process -Force</code> or pops up a prompt dialog!
        </p>

        {/* Script Code Preview */}
        <div className="relative">
          <pre className="p-3.5 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-slate-300 overflow-x-auto max-h-80 leading-relaxed">
            {generatePs1Script()}
          </pre>
        </div>

        <div className="flex items-start gap-2 p-3 bg-slate-950/60 border border-slate-800/80 rounded text-xs text-slate-400">
          <AlertCircle className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <span>
            To run: Right-click <strong className="text-slate-200">TaskSentinel-Watchdog.ps1</strong> and select <em className="text-slate-200">&quot;Run with PowerShell&quot;</em> as Administrator. Logs are written to <code className="text-cyan-300">C:\ProgramData\TaskSentinel\watchdog.log</code>.
          </span>
        </div>
      </div>
    </div>
  );
};
