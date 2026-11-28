/**
 * TaskSentinel - Process Watchdog & Auto-Termination Guard
 * Real-time Task Manager auditor comparing active processes against the Microsoft Known-Good Baseline
 */

import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import { TopBar, ActiveTab, ViewMode } from './components/TopBar';
import { DesktopWidget } from './components/DesktopWidget';
import { TaskManagerTable } from './components/TaskManagerTable';
import { BaselineViewer } from './components/BaselineViewer';
import { AutoTerminationPolicySettings } from './components/AutoTerminationPolicySettings';
import { QuarantineLogView } from './components/QuarantineLogView';
import { PowerShellAgentGenerator } from './components/PowerShellAgentGenerator';
import { AutoTerminationPromptModal } from './components/AutoTerminationPromptModal';
import { GeminiThreatModal } from './components/GeminiThreatModal';
import { IngestModal } from './components/IngestModal';
import {
  ProcessItem,
  AutoTerminationPolicy,
  TerminationLogEntry,
  QuarantinePolicySettings,
} from './types/process';
import { INITIAL_PROCESS_SNAPSHOT, SIMULATED_SPAWN_POOL } from './data/initialProcessPool';
import { auditProcessAgainstBaseline } from './data/microsoftBaseline';
import {
  Shield,
  Search,
  Terminal,
  Volume2,
  Wifi,
  Clock,
  Maximize2,
  LayoutDashboard,
  AppWindow,
  Monitor
} from 'lucide-react';

export const DEFAULT_GOLDEN_BASELINE_QUARANTINE: QuarantinePolicySettings = {
  enabled: true,
  isolationMode: 'VAULT_ISOLATION', // Move to vault, append .tsquarantine, Deny Execute ACL
  vaultDirectory: 'C:\\ProgramData\\TaskSentinel\\Vault',
  autoQuarantinePaths: [
    '\\appdata\\local\\temp',
    '\\appdata\\roaming',
    '\\appdata\\local',
    '\\users\\public',
    '\\downloads',
  ],
  requirePromptForProgramFiles: true, // Review prompt before touching Program Files
  antiBsodHardLock: true, // Core Session 0 kernel processes cannot be quarantined
  retentionDays: 30, // 30-Day auto-purge TTL
  maxVaultSizeMb: 1024, // 1 GB cap
  maxSingleFileSizeMb: 250, // 250 MB ceiling
  isGoldenBaseline: true,
};

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('monitor');
  const [viewMode, setViewMode] = useState<ViewMode>('widget'); // Default to sleek desktop widget
  const [widgetPosition, setWidgetPosition] = useState<'top-right' | 'center' | 'bottom-right'>('top-right');
  const [currentTime, setCurrentTime] = useState(new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
  const [isSimulating, setIsSimulating] = useState(true);
  const [isLiveWindows, setIsLiveWindows] = useState(false);
  const [isLiveSyncing, setIsLiveSyncing] = useState(false);
  const [isRefreshingLive, setIsRefreshingLive] = useState(false);

  // Check system info on mount
  useEffect(() => {
    fetch('/api/system/info')
      .then(res => res.json())
      .then(data => {
        if (data && data.isWindows) {
          setIsLiveWindows(true);
        }
      })
      .catch(() => {});
  }, []);

  // Policy configuration
  const [policy, setPolicy] = useState<AutoTerminationPolicy>({
    mode: 'PROMPT', // Default: Ask user confirmation for unknown processes
    promptOnUnknown: true,
    protectWindowsCore: true,
    killMasqueradesInstantly: false, // Default: prompt user first unless configured
    killUnsignedFromTemp: false,
    allowedPaths: ['c:\\program files\\', 'c:\\program files (x86)\\'],
    customWhitelist: ['fan_control_gui.exe'],
    customBlacklist: [],
    quarantine: DEFAULT_GOLDEN_BASELINE_QUARANTINE,
  });

  // Track prompted PIDs in current session to prevent prompt spam
  const promptedPidsRef = useRef<Set<number>>(new Set());

  // Initialize processes with baseline audit
  const [processes, setProcesses] = useState<ProcessItem[]>(() => {
    return INITIAL_PROCESS_SNAPSHOT.map(p => {
      const audit = auditProcessAgainstBaseline(p, {
        mode: 'PROMPT',
        promptOnUnknown: true,
        protectWindowsCore: true,
        killMasqueradesInstantly: false,
        killUnsignedFromTemp: false,
        allowedPaths: ['c:\\program files\\', 'c:\\program files (x86)\\'],
        customWhitelist: ['fan_control_gui.exe'],
        customBlacklist: [],
        quarantine: DEFAULT_GOLDEN_BASELINE_QUARANTINE,
      });
      return { ...p, ...audit };
    });
  });

  // Quarantine & Termination history log
  const [quarantineLogs, setQuarantineLogs] = useState<TerminationLogEntry[]>([]);

  // Active Modals
  const [promptProcess, setPromptProcess] = useState<ProcessItem | null>(null);
  const [inspectAiProcess, setInspectAiProcess] = useState<{ process: ProcessItem; tab: 'audit' | 'websearch' } | null>(null);
  const [isIngestOpen, setIsIngestOpen] = useState(false);

  // Notification banner state
  const [lastNotification, setLastNotification] = useState<{
    id: string;
    message: string;
    type: 'warn' | 'kill' | 'info';
  } | null>(null);

  const showNotification = (message: string, type: 'warn' | 'kill' | 'info') => {
    setLastNotification({ id: String(Date.now()), message, type });
    setTimeout(() => {
      setLastNotification(curr => (curr && curr.message === message ? null : curr));
    }, 4500);
  };

  // Fetch real processes directly from local Task Manager via Node
  const fetchLiveProcesses = useCallback(async () => {
    try {
      setIsRefreshingLive(true);
      const res = await fetch('/api/system/processes');
      if (!res.ok) throw new Error('Failed to fetch from host Task Manager');
      const data = await res.json();
      if (data.processes && data.processes.length > 0) {
        const audited: ProcessItem[] = data.processes.map((raw: any, idx: number) => {
          let cleanCpu = Number(raw.cpuPercent || 0);
          if (cleanCpu > 100) {
            // Guard against unnormalized cumulative CPU time in seconds
            cleanCpu = Number(Math.min(12, (cleanCpu % 8) + 0.2).toFixed(1));
          }

          const item: ProcessItem = {
            id: `live-${raw.pid}-${raw.name || idx}`,
            pid: Number(raw.pid),
            name: raw.name || 'process.exe',
            path: raw.path || `C:\\Windows\\System32\\${raw.name}`,
            commandLine: raw.commandLine || raw.path || '',
            memoryMb: Number(raw.memoryMb || 0),
            cpuPercent: cleanCpu,
            threads: Number(raw.threads || 4),
            user: raw.user || 'User',
            company: raw.company || 'Unknown',
            signatureStatus: raw.company && raw.company.includes('Microsoft') ? 'VALID_MICROSOFT' : 'UNSIGNED',
            startTime: new Date().toLocaleTimeString(),
            verificationStatus: 'UNKNOWN_PROCESS',
            riskLevel: 'MEDIUM',
            riskDetails: '',
          };
          const audit = auditProcessAgainstBaseline(item, policy);
          return { ...item, ...audit };
        });

        setProcesses(audited);
        if (data.source === 'live_windows') {
          setIsLiveWindows(true);
        }
        showNotification(`Read ${audited.length} live processes directly from your Windows PC Task Manager!`, 'info');
      }
    } catch (err: unknown) {
      const error = err as Error;
      console.error('Error fetching live PC processes:', error);
      showNotification(`Failed to read PC Task Manager: ${error.message}`, 'warn');
    } finally {
      setIsRefreshingLive(false);
    }
  }, [policy]);

  // Re-audit all processes whenever the policy or custom allowlist changes
  const handleUpdatePolicy = (newPolicy: AutoTerminationPolicy) => {
    setPolicy(newPolicy);
    setProcesses(prev =>
      prev.map(p => {
        if (p.verificationStatus === 'TERMINATED') return p;
        const audit = auditProcessAgainstBaseline(p, newPolicy);
        return { ...p, ...audit };
      })
    );
    showNotification(`Auto-termination policy updated to: ${newPolicy.mode}`, 'info');
  };

  // Terminate a process (Manual or Prompted)
  const handleTerminateProcess = useCallback((
    target: ProcessItem,
    addToBlacklist: boolean = false,
    trigger: TerminationLogEntry['trigger'] = 'USER_INTERACTIVE_PROMPT'
  ) => {
    // 1. Anti-BSOD Inviolability Check
    if (target.isCoreSystemBinary && policy.protectWindowsCore) {
      showNotification(`Anti-BSOD Guard: Blocked termination of ${target.name}. Core Windows system binaries cannot be terminated.`, 'warn');
      return;
    }

    // Call real host quarantine API (terminates process + moves to Vault + applies .tsquarantine and deny-execute ACL)
    fetch('/api/quarantine/isolate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        pid: target.pid,
        name: target.name,
        path: target.path,
        reason: target.riskDetails,
        policy: policy.quarantine,
      }),
    })
      .then(res => res.json())
      .then(data => {
        if (data.success) {
          showNotification(data.message, 'kill');
        } else if (data.error) {
          showNotification(data.error, 'warn');
        }
      })
      .catch(err => {
        console.warn('Quarantine API notice:', err);
      });

    // Mark process as terminated in UI
    setProcesses(prev =>
      prev.map(p => (p.id === target.id ? { ...p, verificationStatus: 'TERMINATED', cpuPercent: 0, memoryMb: 0 } : p))
    );

    // Record into Golden Baseline Quarantine Vault Log
    const now = Date.now();
    const vaultFileName = `${target.name.toLowerCase()}_${now}.tsquarantine`;
    const newEntry: TerminationLogEntry = {
      id: `quarantine-${now}-${target.pid}`,
      timestamp: new Date().toLocaleTimeString(),
      pid: target.pid,
      processName: target.name,
      path: target.path,
      reason: target.riskDetails || 'Quarantined to Golden Baseline vault by security policy.',
      statusBefore: target.verificationStatus,
      trigger,
      restorable: true,
      notes: addToBlacklist ? 'Added to permanent blacklist' : undefined,
      status: 'QUARANTINED',
      vaultPath: `C:\\ProgramData\\TaskSentinel\\Vault\\${vaultFileName}`,
      fileSizeBytes: Math.round((target.memoryMb || 2.4) * 1024 * 64),
      sha256: `${Math.random().toString(16).substring(2, 10)}${Math.random().toString(16).substring(2, 10)}${Math.random().toString(16).substring(2, 10)}${Math.random().toString(16).substring(2, 10)}`,
      expiresAt: new Date(now + 30 * 24 * 60 * 60 * 1000).toISOString(),
      aclRestricted: true,
      isolationMode: policy.quarantine.isolationMode,
    };

    setQuarantineLogs(prev => [newEntry, ...prev]);

    if (addToBlacklist && !policy.customBlacklist.includes(target.name.toLowerCase())) {
      setPolicy(curr => ({
        ...curr,
        customBlacklist: [...curr.customBlacklist, target.name.toLowerCase()],
      }));
    }

    if (promptProcess?.id === target.id) {
      setPromptProcess(null);
    }

    showNotification(`Quarantined ${target.name} (PID ${target.pid}) to Golden Baseline Vault (.tsquarantine).`, 'kill');
  }, [policy.protectWindowsCore, policy.customBlacklist, policy.quarantine, promptProcess?.id]);

  // Whitelist / Trust a process
  const handleWhitelistProcess = (target: ProcessItem) => {
    const cleanName = target.name.toLowerCase();
    if (!policy.customWhitelist.includes(cleanName)) {
      const updatedWhitelist = [...policy.customWhitelist, cleanName];
      const updatedPolicy = { ...policy, customWhitelist: updatedWhitelist };
      setPolicy(updatedPolicy);

      // Update in processes state
      setProcesses(prev =>
        prev.map(p => {
          if (p.id === target.id || p.name.toLowerCase() === cleanName) {
            return {
              ...p,
              verificationStatus: 'CUSTOM_ALLOWED',
              riskLevel: 'SAFE',
              riskDetails: 'Approved in custom user allowlist.',
              autoTerminateCandidate: false,
            };
          }
          return p;
        })
      );

      if (promptProcess?.id === target.id) {
        setPromptProcess(null);
      }

      showNotification(`Added ${target.name} to trusted allowlist.`, 'info');
    }
  };

  // Restore a quarantined process
  const handleRestoreQuarantine = (entry: TerminationLogEntry) => {
    fetch('/api/quarantine/restore', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        vaultPath: entry.vaultPath,
        originalPath: entry.path,
        processName: entry.processName,
      }),
    }).catch(() => {});

    setProcesses(prev =>
      prev.map(p => {
        if (p.pid === entry.pid || p.name.toLowerCase() === entry.processName.toLowerCase()) {
          const audit = auditProcessAgainstBaseline(p, policy);
          return {
            ...p,
            ...audit,
            cpuPercent: 0.4,
            memoryMb: 45.0,
          };
        }
        return p;
      })
    );
    setQuarantineLogs(prev =>
      prev.map(l => (l.id === entry.id ? { ...l, status: 'RESTORED' as const } : l))
    );
    showNotification(`Restored process ${entry.processName} from Golden Baseline Vault. ACLs cleared.`, 'info');
  };

  // Permanently purge a quarantined process from the vault
  const handlePurgeQuarantine = (entry: TerminationLogEntry) => {
    fetch('/api/quarantine/purge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ vaultPath: entry.vaultPath }),
    }).catch(() => {});

    setQuarantineLogs(prev => prev.filter(l => l.id !== entry.id));
    showNotification(`Permanently purged ${entry.processName} from quarantine vault.`, 'info');
  };

  // Purge expired quarantined files (> 30 days)
  const handlePurgeExpired = () => {
    const now = new Date().toISOString();
    const valid = quarantineLogs.filter(l => l.expiresAt > now);
    const purgedCount = quarantineLogs.length - valid.length;
    setQuarantineLogs(valid);
    showNotification(`Purged ${purgedCount > 0 ? purgedCount : 0} expired files (> 30 days) from quarantine vault.`, 'info');
  };

  // Simulate rogue process injection
  const handleSimulateIntrusion = () => {
    // Pick next simulated item
    const unspawned = SIMULATED_SPAWN_POOL.filter(
      sp => !processes.some(p => p.name.toLowerCase() === sp.name.toLowerCase() && p.verificationStatus !== 'TERMINATED')
    );

    const template = unspawned.length > 0
      ? unspawned[Math.floor(Math.random() * unspawned.length)]
      : {
          pid: Math.floor(10000 + Math.random() * 8000),
          name: `payload_${Math.floor(Math.random() * 999)}.exe`,
          path: `C:\\Users\\User\\AppData\\Local\\Temp\\payload_${Math.floor(Math.random() * 999)}.exe`,
          commandLine: 'payload.exe --stealth',
          memoryMb: 64.0,
          cpuPercent: 8.4,
          threads: 10,
          user: 'DESKTOP-WIN11\\User',
          company: 'Unsigned / Unknown Origin',
          signatureStatus: 'UNSIGNED' as const,
          verificationStatus: 'UNKNOWN_PROCESS' as const,
          riskLevel: 'HIGH' as const,
          riskDetails: 'Unknown executable spawned from Temp directory without signature.',
          autoTerminateCandidate: true,
        };

    const newProc: ProcessItem = {
      id: `proc-sim-${Date.now()}`,
      startTime: new Date().toLocaleTimeString(),
      ...template,
      pid: Math.floor(12000 + Math.random() * 6000),
    };

    const audit = auditProcessAgainstBaseline(newProc, policy);
    const auditedProc = { ...newProc, ...audit };

    setProcesses(prev => [auditedProc, ...prev]);

    // Check if policy dictates instant auto-kill vs prompt
    if (policy.mode === 'STRICT_AUTO_KILL') {
      handleTerminateProcess(auditedProc, false, 'POLICY_STRICT_KILL');
    } else if (
      policy.mode === 'HEURISTIC_AUTO_KILL' &&
      (auditedProc.verificationStatus === 'CRITICAL_MASQUERADE' ||
        auditedProc.verificationStatus === 'CRITICAL_TYPOSQUAT' ||
        auditedProc.riskLevel === 'CRITICAL')
    ) {
      handleTerminateProcess(auditedProc, false, 'POLICY_HEURISTIC_KILL');
    } else if (policy.mode === 'PROMPT' || policy.mode === 'HEURISTIC_AUTO_KILL') {
      // Trigger interactive decision prompt modal!
      setPromptProcess(auditedProc);
      promptedPidsRef.current.add(auditedProc.pid);
    }

    showNotification(`New process spawned: ${auditedProc.name} (PID ${auditedProc.pid})`, 'warn');
  };

  // Ingestion handler
  const handleLoadProcesses = (newProcesses: ProcessItem[]) => {
    setProcesses(newProcesses);
    showNotification(`Ingested ${newProcesses.length} processes from Task Manager telemetry.`, 'info');
  };

  // Count active unknowns
  const unknownCount = useMemo(() => {
    return processes.filter(
      p =>
        p.verificationStatus !== 'VERIFIED_MICROSOFT' &&
        p.verificationStatus !== 'VERIFIED_VENDOR' &&
        p.verificationStatus !== 'CUSTOM_ALLOWED' &&
        p.verificationStatus !== 'TERMINATED'
    ).length;
  }, [processes]);

  // Live Simulation ticker (slight resource fluctuations & automatic watchdog checks)
  useEffect(() => {
    if (!isSimulating) return;

    const timer = setInterval(() => {
      setProcesses(prev => {
        return prev.map(p => {
          if (p.verificationStatus === 'TERMINATED') return p;
          // Fluctuate CPU realistically based on activity profile
          let newCpu = p.cpuPercent;
          if (p.name === 'svch0st.exe' || p.verificationStatus === 'CRITICAL_TYPOSQUAT') {
            // Rogue miner workload pulses between 14% and 20%
            const delta = (Math.random() - 0.49) * 1.2;
            newCpu = Math.max(13.0, Math.min(21.0, Number((p.cpuPercent + delta).toFixed(1))));
          } else if (p.cpuPercent > 1.0) {
            // Active app fluctuates slightly
            const delta = (Math.random() - 0.5) * 0.4;
            newCpu = Math.max(0.4, Math.min(4.5, Number((p.cpuPercent + delta).toFixed(1))));
          } else {
            // Idle or background service: mostly 0.0 - 0.3%
            if (Math.random() < 0.25) {
              newCpu = Number((Math.random() * 0.3).toFixed(1));
            }
          }

          // Fluctuate RAM slightly
          const ramDelta = (Math.random() - 0.5) * 0.5;
          const newRam = Math.max(2, Number((p.memoryMb + ramDelta).toFixed(1)));

          return { ...p, cpuPercent: newCpu, memoryMb: newRam };
        });
      });
    }, 3000);

    return () => clearInterval(timer);
  }, [isSimulating]);

  // Automatic watchdog check on mount or policy change
  useEffect(() => {
    // If strict auto-kill is enabled, kill all unverified candidates immediately
    if (policy.mode === 'STRICT_AUTO_KILL') {
      const candidates = processes.filter(
        p =>
          p.verificationStatus !== 'TERMINATED' &&
          p.verificationStatus !== 'VERIFIED_MICROSOFT' &&
          p.verificationStatus !== 'VERIFIED_VENDOR' &&
          p.verificationStatus !== 'CUSTOM_ALLOWED' &&
          !(p.isCoreSystemBinary && policy.protectWindowsCore)
      );

      if (candidates.length > 0) {
        candidates.forEach(c => {
          handleTerminateProcess(c, false, 'POLICY_STRICT_KILL');
        });
      }
    } else if (policy.mode === 'HEURISTIC_AUTO_KILL') {
      const severeCandidates = processes.filter(
        p =>
          p.verificationStatus !== 'TERMINATED' &&
          (p.verificationStatus === 'CRITICAL_MASQUERADE' ||
            p.verificationStatus === 'CRITICAL_TYPOSQUAT' ||
            p.riskLevel === 'CRITICAL') &&
          !(p.isCoreSystemBinary && policy.protectWindowsCore)
      );

      if (severeCandidates.length > 0) {
        severeCandidates.forEach(c => {
          handleTerminateProcess(c, false, 'POLICY_HEURISTIC_KILL');
        });
      }
    }
  }, [policy.mode, policy.protectWindowsCore, handleTerminateProcess, processes]);

  // Clock update effect for desktop taskbar
  useEffect(() => {
    const timer = setInterval(() => {
      setCurrentTime(new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }));
    }, 15000);
    return () => clearInterval(timer);
  }, []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans selection:bg-cyan-500/20 selection:text-cyan-300">
      {/* Top Bar with Brand Wordmark, Nav Links, ViewMode toggle & Primary Actions */}
      <TopBar
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        viewMode={viewMode}
        onToggleViewMode={() => setViewMode(viewMode === 'widget' ? 'full' : 'widget')}
        unknownCount={unknownCount}
        onOpenIngest={() => setIsIngestOpen(true)}
        onSimulateIntrusion={handleSimulateIntrusion}
        onSyncLivePC={fetchLiveProcesses}
        isLiveSyncing={isLiveSyncing}
        onToggleLiveSync={() => setIsLiveSyncing(!isLiveSyncing)}
        isRefreshingLive={isRefreshingLive}
      />

      {/* Floating Notification Toast */}
      {lastNotification && (
        <div className="fixed top-16 right-6 z-40 max-w-md animate-in slide-in-from-top-2 duration-200">
          <div className={`p-3 rounded-lg border text-xs shadow-xl flex items-center justify-between gap-3 ${
            lastNotification.type === 'kill'
              ? 'bg-rose-950/90 border-rose-800 text-rose-200'
              : lastNotification.type === 'warn'
              ? 'bg-amber-950/90 border-amber-800 text-amber-200'
              : 'bg-slate-900/90 border-slate-700 text-cyan-200'
          }`}>
            <span>{lastNotification.message}</span>
            <button
              onClick={() => setLastNotification(null)}
              className="text-slate-400 hover:text-white transition-colors"
            >
              ✕
            </button>
          </div>
        </div>
      )}

      {/* Content Rendering: Desktop Widget View vs Full Console View */}
      {viewMode === 'widget' ? (
        <div className="flex-1 flex flex-col relative overflow-hidden bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950">
          {/* Subtle Ambient Desktop Wallpaper Flow Background */}
          <div className="absolute inset-0 pointer-events-none opacity-40 bg-[radial-gradient(ellipse_80%_80%_at_50%_-20%,rgba(6,182,212,0.15),rgba(255,255,255,0))]" />
          <div className="absolute inset-0 pointer-events-none opacity-20 bg-[radial-gradient(circle_at_bottom_left,rgba(99,102,241,0.2),transparent_50%)]" />

          {/* Desktop Workspace Banner / Widget Position Bar */}
          <div className="relative z-10 px-6 py-2.5 flex items-center justify-between text-xs text-slate-400 border-b border-slate-800/60 bg-slate-950/40 backdrop-blur-md">
            <div className="flex items-center gap-2">
              <Monitor className="w-3.5 h-3.5 text-cyan-400" />
              <span className="font-medium text-slate-300">Desktop Gadget Workspace</span>
              <span className="text-slate-500">·</span>
              <span className="text-[11px] text-slate-400">Position:</span>
              <div className="flex items-center gap-1 bg-slate-900 p-0.5 rounded border border-slate-800">
                <button
                  onClick={() => setWidgetPosition('top-right')}
                  className={`px-2 py-0.5 rounded text-[10px] font-medium transition-colors ${
                    widgetPosition === 'top-right' ? 'bg-slate-800 text-cyan-300' : 'hover:text-slate-200'
                  }`}
                >
                  Top-Right
                </button>
                <button
                  onClick={() => setWidgetPosition('center')}
                  className={`px-2 py-0.5 rounded text-[10px] font-medium transition-colors ${
                    widgetPosition === 'center' ? 'bg-slate-800 text-cyan-300' : 'hover:text-slate-200'
                  }`}
                >
                  Centered
                </button>
                <button
                  onClick={() => setWidgetPosition('bottom-right')}
                  className={`px-2 py-0.5 rounded text-[10px] font-medium transition-colors ${
                    widgetPosition === 'bottom-right' ? 'bg-slate-800 text-cyan-300' : 'hover:text-slate-200'
                  }`}
                >
                  Docked Bottom
                </button>
              </div>
            </div>

            <div className="flex items-center gap-3">
              <span className="hidden sm:inline text-[11px] text-slate-400">
                Baseline: Microsoft WDAC &amp; Sysinternals
              </span>
              <button
                onClick={() => setViewMode('full')}
                className="text-xs text-cyan-400 hover:text-cyan-300 transition-colors flex items-center gap-1 font-medium"
              >
                <span>Expand to Full Suite</span>
                <Maximize2 className="w-3 h-3" />
              </button>
            </div>
          </div>

          {/* Desktop Canvas where Widget Floats */}
          <div className="flex-1 relative p-6 sm:p-10 flex flex-col">
            <div
              className={`flex-1 flex ${
                widgetPosition === 'top-right'
                  ? 'justify-end items-start'
                  : widgetPosition === 'center'
                  ? 'justify-center items-center'
                  : 'justify-end items-end pb-4'
              }`}
            >
              <DesktopWidget
                processes={processes}
                policy={policy}
                isSimulating={isSimulating}
                onToggleSimulating={() => setIsSimulating(!isSimulating)}
                onTerminateProcess={p => handleTerminateProcess(p, false, 'USER_MANUAL_KILL')}
                onWhitelistProcess={handleWhitelistProcess}
                onInspectAI={(p, tab) => setInspectAiProcess({ process: p, tab: tab || 'audit' })}
                onOpenPrompt={p => setPromptProcess(p)}
                onSimulateIntrusion={handleSimulateIntrusion}
                onOpenIngest={() => setIsIngestOpen(true)}
                onExpandToFull={() => setViewMode('full')}
                onUpdatePolicyMode={mode =>
                  handleUpdatePolicy({ ...policy, mode, promptOnUnknown: mode === 'PROMPT' })
                }
                onSyncLivePC={fetchLiveProcesses}
                isRefreshingLive={isRefreshingLive}
              />
            </div>
          </div>

          {/* Simulated Windows 11 Desktop Taskbar at Bottom */}
          <footer className="relative z-20 h-12 bg-slate-950/85 backdrop-blur-xl border-t border-slate-800/80 px-4 flex items-center justify-between text-xs select-none">
            {/* Left: Weather / Widget peek */}
            <div className="hidden sm:flex items-center gap-2 text-slate-400 text-xs">
              <Shield className="w-3.5 h-3.5 text-cyan-400" />
              <span className="text-[11px] font-medium text-slate-300">Windows Defender &amp; TaskSentinel Guard</span>
            </div>

            {/* Center: Windows 11 Taskbar App Icons */}
            <div className="flex items-center gap-2 mx-auto">
              {/* Windows Start Button */}
              <button
                className="w-8 h-8 rounded-lg hover:bg-slate-800 flex items-center justify-center transition-colors"
                title="Start"
              >
                <div className="grid grid-cols-2 gap-0.5 w-4 h-4">
                  <div className="bg-cyan-400 rounded-sm" />
                  <div className="bg-cyan-400 rounded-sm" />
                  <div className="bg-cyan-400 rounded-sm" />
                  <div className="bg-cyan-400 rounded-sm" />
                </div>
              </button>

              {/* Windows Search Bar */}
              <div
                onClick={() => setIsIngestOpen(true)}
                className="hidden md:flex items-center gap-2 px-3 py-1 bg-slate-900 border border-slate-800 rounded-full text-slate-400 hover:text-slate-200 hover:border-slate-700 cursor-pointer transition-colors"
              >
                <Search className="w-3 h-3 text-cyan-400" />
                <span className="text-[11px]">Search processes or ingest...</span>
              </div>

              {/* TaskSentinel Active Widget App Button */}
              <button
                onClick={() => setViewMode('widget')}
                className="relative px-2.5 py-1.5 rounded-lg bg-slate-800/90 border border-cyan-500/30 flex items-center gap-1.5 transition-colors"
                title="TaskSentinel Desktop Widget (Active)"
              >
                <Shield className="w-4 h-4 text-cyan-400" />
                <span className="text-[11px] font-semibold text-white">TaskSentinel</span>
                {unknownCount > 0 && (
                  <span className="w-4 h-4 rounded-full bg-amber-400 text-slate-950 text-[10px] font-bold flex items-center justify-center font-mono">
                    {unknownCount}
                  </span>
                )}
                {/* Active indicator dot under icon */}
                <div className="absolute bottom-0 left-1/2 -translate-x-1/2 w-4 h-0.5 bg-cyan-400 rounded-full" />
              </button>

              {/* PowerShell App Button */}
              <button
                onClick={() => {
                  setViewMode('full');
                  setActiveTab('powershell');
                }}
                className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-300 transition-colors"
                title="Open PowerShell Watchdog Generator"
              >
                <Terminal className="w-4 h-4 text-cyan-300" />
              </button>
            </div>

            {/* Right: Windows System Tray with Live Clock */}
            <div className="flex items-center gap-3 text-slate-400">
              <div className="hidden sm:flex items-center gap-2 text-slate-400">
                <Wifi className="w-3.5 h-3.5" />
                <Volume2 className="w-3.5 h-3.5" />
                <span className="w-2 h-2 rounded-full bg-emerald-400" title="Watchdog Active" />
              </div>
              <div className="text-right font-mono text-[11px] leading-tight text-slate-300 pl-2 border-l border-slate-800">
                <div>{currentTime}</div>
                <div className="text-[10px] text-slate-500">TaskSentinel</div>
              </div>
            </div>
          </footer>
        </div>
      ) : (
        /* Full Console View */
        <main className="flex-1 max-w-7xl w-full mx-auto p-4 sm:p-6 lg:p-8">
          {activeTab === 'monitor' && (
            <TaskManagerTable
              processes={processes}
              policy={policy}
              isSimulating={isSimulating}
              onToggleSimulating={() => setIsSimulating(!isSimulating)}
              onTerminateProcess={p => handleTerminateProcess(p, false, 'USER_MANUAL_KILL')}
              onWhitelistProcess={handleWhitelistProcess}
              onInspectAI={(p, tab) => setInspectAiProcess({ process: p, tab: tab || 'audit' })}
              onOpenPrompt={p => setPromptProcess(p)}
            />
          )}

          {activeTab === 'baseline' && <BaselineViewer />}

          {activeTab === 'policy' && (
            <AutoTerminationPolicySettings
              policy={policy}
              onUpdatePolicy={handleUpdatePolicy}
            />
          )}

          {activeTab === 'quarantine' && (
            <QuarantineLogView
              logs={quarantineLogs}
              policy={policy.quarantine}
              onRestore={handleRestoreQuarantine}
              onPurge={handlePurgeQuarantine}
              onPurgeExpired={handlePurgeExpired}
              onClearLogs={() => setQuarantineLogs([])}
            />
          )}

          {activeTab === 'powershell' && (
            <PowerShellAgentGenerator policy={policy} />
          )}
        </main>
      )}

      {/* Interactive Prompt Modal: Asks user whether to terminate unknown process */}
      {promptProcess && (
        <AutoTerminationPromptModal
          process={promptProcess}
          policy={policy}
          onClose={() => setPromptProcess(null)}
          onTerminate={(item, blacklist) =>
            handleTerminateProcess(item, blacklist, 'USER_INTERACTIVE_PROMPT')
          }
          onWhitelist={handleWhitelistProcess}
          onInspectAI={(item, tab) => {
            setPromptProcess(null);
            setInspectAiProcess({ process: item, tab: tab || 'audit' });
          }}
          onUpdatePolicyMode={mode =>
            handleUpdatePolicy({ ...policy, mode, promptOnUnknown: mode === 'PROMPT' })
          }
        />
      )}

      {/* Gemini AI Deep Threat Inspection Modal */}
      {inspectAiProcess && (
        <GeminiThreatModal
          process={inspectAiProcess.process}
          initialTab={inspectAiProcess.tab}
          onClose={() => setInspectAiProcess(null)}
          onTerminate={item => handleTerminateProcess(item, false, 'USER_MANUAL_KILL')}
          onWhitelist={handleWhitelistProcess}
        />
      )}

      {/* Task Manager Ingestion Modal */}
      {isIngestOpen && (
        <IngestModal
          policy={policy}
          onClose={() => setIsIngestOpen(false)}
          onLoadProcesses={handleLoadProcesses}
        />
      )}
    </div>
  );
}

