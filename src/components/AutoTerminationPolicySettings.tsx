import React, { useState } from 'react';
import { Shield, ShieldAlert, CheckCircle, Plus, Trash2, Info, Lock, FolderLock, HardDrive, Clock } from 'lucide-react';
import { AutoTerminationPolicy, AutoTerminationMode } from '../types/process';

interface AutoTerminationPolicySettingsProps {
  policy: AutoTerminationPolicy;
  onUpdatePolicy: (updated: AutoTerminationPolicy) => void;
}

export const AutoTerminationPolicySettings: React.FC<AutoTerminationPolicySettingsProps> = ({
  policy,
  onUpdatePolicy,
}) => {
  const [newWhitelistItem, setNewWhitelistItem] = useState('');
  const [newBlacklistItem, setNewBlacklistItem] = useState('');

  const handleModeChange = (mode: AutoTerminationMode) => {
    onUpdatePolicy({
      ...policy,
      mode,
      promptOnUnknown: mode === 'PROMPT' || mode === 'HEURISTIC_AUTO_KILL',
    });
  };

  const handleAddWhitelist = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = newWhitelistItem.trim();
    if (clean && !policy.customWhitelist.includes(clean)) {
      onUpdatePolicy({
        ...policy,
        customWhitelist: [...policy.customWhitelist, clean],
      });
      setNewWhitelistItem('');
    }
  };

  const handleRemoveWhitelist = (item: string) => {
    onUpdatePolicy({
      ...policy,
      customWhitelist: policy.customWhitelist.filter(x => x !== item),
    });
  };

  const handleAddBlacklist = (e: React.FormEvent) => {
    e.preventDefault();
    const clean = newBlacklistItem.trim();
    if (clean && !policy.customBlacklist.includes(clean)) {
      onUpdatePolicy({
        ...policy,
        customBlacklist: [...policy.customBlacklist, clean],
      });
      setNewBlacklistItem('');
    }
  };

  const handleRemoveBlacklist = (item: string) => {
    onUpdatePolicy({
      ...policy,
      customBlacklist: policy.customBlacklist.filter(x => x !== item),
    });
  };

  return (
    <div className="space-y-6 max-w-4xl">
      {/* Header */}
      <div>
        <h2 className="text-lg font-bold text-white tracking-tight">Auto-Termination Policy &amp; Rules</h2>
        <p className="text-xs text-slate-400 mt-1">
          Configure how TaskSentinel handles processes that do not match the official Microsoft Known-Good Baseline.
        </p>
      </div>

      {/* Mode Selector Cards */}
      <div className="space-y-3">
        <label className="text-xs font-semibold uppercase tracking-wider text-slate-400">
          Enforcement Mode
        </label>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {/* Mode 1: Interactive Prompt Mode */}
          <div
            onClick={() => handleModeChange('PROMPT')}
            className={`p-4 rounded-lg border cursor-pointer transition-all ${
              policy.mode === 'PROMPT'
                ? 'bg-cyan-950/20 border-cyan-500/80 shadow-sm'
                : 'bg-slate-900 border-slate-800 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm text-white">Prompt Mode (Interactive)</span>
              <span className={`w-3 h-3 rounded-full border ${policy.mode === 'PROMPT' ? 'bg-cyan-400 border-cyan-300' : 'border-slate-600'}`} />
            </div>
            <p className="text-xs text-slate-400 mt-2 leading-relaxed">
              Whenever an unknown or unverified process is detected, an interactive decision dialog will appear asking if you wish to terminate it immediately or whitelist it.
            </p>
            <div className="mt-3 text-[11px] font-mono text-cyan-400">
              Recommended for standard workstations
            </div>
          </div>

          {/* Mode 2: Heuristic Auto-Kill Mode */}
          <div
            onClick={() => handleModeChange('HEURISTIC_AUTO_KILL')}
            className={`p-4 rounded-lg border cursor-pointer transition-all ${
              policy.mode === 'HEURISTIC_AUTO_KILL'
                ? 'bg-amber-950/20 border-amber-500/80 shadow-sm'
                : 'bg-slate-900 border-slate-800 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm text-white">Smart Heuristic Auto-Kill</span>
              <span className={`w-3 h-3 rounded-full border ${policy.mode === 'HEURISTIC_AUTO_KILL' ? 'bg-amber-400 border-amber-300' : 'border-slate-600'}`} />
            </div>
            <p className="text-xs text-slate-400 mt-2 leading-relaxed">
              Automatically terminates severe threats (masquerading system files, crypto miners, temp folder executables) without waiting, but prompts you for regular unknown software (e.g., custom tools).
            </p>
            <div className="mt-3 text-[11px] font-mono text-amber-400">
              Optimal balance of security &amp; usability
            </div>
          </div>

          {/* Mode 3: Strict Auto-Kill Mode */}
          <div
            onClick={() => handleModeChange('STRICT_AUTO_KILL')}
            className={`p-4 rounded-lg border cursor-pointer transition-all ${
              policy.mode === 'STRICT_AUTO_KILL'
                ? 'bg-rose-950/20 border-rose-500/80 shadow-sm'
                : 'bg-slate-900 border-slate-800 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm text-white">Strict Auto-Termination</span>
              <span className={`w-3 h-3 rounded-full border ${policy.mode === 'STRICT_AUTO_KILL' ? 'bg-rose-500 border-rose-400' : 'border-slate-600'}`} />
            </div>
            <p className="text-xs text-slate-400 mt-2 leading-relaxed">
              Instantly terminates ANY unknown process upon discovery if it is not in the Microsoft Known-Good Catalog or your Custom Allowlist. Zero tolerance for unlisted binaries.
            </p>
            <div className="mt-3 text-[11px] font-mono text-rose-400">
              High-security kiosk / Zero-Trust posture
            </div>
          </div>

          {/* Mode 4: Audit Only */}
          <div
            onClick={() => handleModeChange('AUDIT_ONLY')}
            className={`p-4 rounded-lg border cursor-pointer transition-all ${
              policy.mode === 'AUDIT_ONLY'
                ? 'bg-slate-800/80 border-slate-600 shadow-sm'
                : 'bg-slate-900 border-slate-800 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm text-white">Audit &amp; Monitor Only</span>
              <span className={`w-3 h-3 rounded-full border ${policy.mode === 'AUDIT_ONLY' ? 'bg-slate-400 border-slate-300' : 'border-slate-600'}`} />
            </div>
            <p className="text-xs text-slate-400 mt-2 leading-relaxed">
              Only logs unknown processes into the telemetry console without triggering termination prompts or automatic kills. Passive reconnaissance mode.
            </p>
            <div className="mt-3 text-[11px] font-mono text-slate-400">
              Non-intrusive observation
            </div>
          </div>
        </div>
      </div>

      {/* Safety & Safeguard Rules */}
      <div className="p-4 bg-slate-900 border border-slate-800 rounded-lg space-y-4">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
          <Lock className="w-3.5 h-3.5 text-cyan-400" />
          <span>System Stability &amp; Security Safeguards</span>
        </h3>

        <div className="space-y-3">
          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={policy.protectWindowsCore}
              onChange={e => onUpdatePolicy({ ...policy, protectWindowsCore: e.target.checked })}
              className="mt-1 rounded bg-slate-950 border-slate-700 text-cyan-500 focus:ring-0"
            />
            <div>
              <div className="text-xs font-medium text-white flex items-center gap-1.5">
                <span>BSOD Hard Protection (Protect Windows Core)</span>
                <span className="text-[10px] text-emerald-400 font-mono font-normal">CRITICAL</span>
              </div>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Strictly prohibits terminating core operating system processes (smss.exe, csrss.exe, wininit.exe, lsass.exe) even if requested. Prevents immediate Windows kernel crash.
              </p>
            </div>
          </label>

          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={policy.killMasqueradesInstantly}
              onChange={e => onUpdatePolicy({ ...policy, killMasqueradesInstantly: e.target.checked })}
              className="mt-1 rounded bg-slate-950 border-slate-700 text-cyan-500 focus:ring-0"
            />
            <div>
              <div className="text-xs font-medium text-white">
                Auto-Terminate Masquerades (MITRE T1036.005)
              </div>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Immediately kills any binary calling itself a Microsoft system name (e.g. svchost.exe) when executing outside its legitimate canonical directory.
              </p>
            </div>
          </label>

          <label className="flex items-start gap-3 cursor-pointer">
            <input
              type="checkbox"
              checked={policy.killUnsignedFromTemp}
              onChange={e => onUpdatePolicy({ ...policy, killUnsignedFromTemp: e.target.checked })}
              className="mt-1 rounded bg-slate-950 border-slate-700 text-cyan-500 focus:ring-0"
            />
            <div>
              <div className="text-xs font-medium text-white">
                Auto-Terminate Unsigned Binaries in Temp / AppData
              </div>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Automatically stops executables running from %TEMP%, %APPDATA%, or Public folders without a verified publisher certificate.
              </p>
            </div>
          </label>
        </div>
      </div>

      {/* Golden Baseline Quarantine Vault Configuration */}
      <div className="p-4 bg-slate-900 border border-emerald-900/60 rounded-lg space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <div className="w-6 h-6 rounded bg-emerald-500/20 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
              <FolderLock className="w-3.5 h-3.5" />
            </div>
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-white flex items-center gap-2">
                <span>Golden Baseline Quarantine Vault</span>
                <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950 px-1.5 py-0.5 rounded border border-emerald-800">
                  ACTIVE STANDARDS
                </span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Defines physical isolation rules, file extension renaming, execution ACL revocation, and retention limits.
              </p>
            </div>
          </div>
        </div>

        {/* Isolation Mode Cards */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5 pt-1">
          <div
            onClick={() =>
              onUpdatePolicy({
                ...policy,
                quarantine: { ...policy.quarantine, isolationMode: 'VAULT_ISOLATION' },
              })
            }
            className={`p-3 rounded-lg border cursor-pointer transition-all ${
              policy.quarantine?.isolationMode === 'VAULT_ISOLATION' || !policy.quarantine?.isolationMode
                ? 'bg-emerald-950/30 border-emerald-500/80 text-white'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-emerald-300">Vault Isolation (Golden Baseline)</span>
              <span className="w-2.5 h-2.5 rounded-full bg-emerald-400" />
            </div>
            <p className="text-[11px] text-slate-400 mt-1.5 leading-relaxed">
              Moves binary to <code className="text-slate-300">C:\ProgramData\TaskSentinel\Vault</code>, renames to <code className="text-amber-300">.tsquarantine</code>, and strips execute permissions via <code className="text-emerald-400">icacls /deny Everyone:(X)</code>.
            </p>
          </div>

          <div
            onClick={() =>
              onUpdatePolicy({
                ...policy,
                quarantine: { ...policy.quarantine, isolationMode: 'SOFT_SUSPEND' },
              })
            }
            className={`p-3 rounded-lg border cursor-pointer transition-all ${
              policy.quarantine?.isolationMode === 'SOFT_SUSPEND'
                ? 'bg-cyan-950/30 border-cyan-500/80 text-white'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-cyan-300">Soft Suspend (Process Freeze)</span>
              <span className={`w-2.5 h-2.5 rounded-full ${policy.quarantine?.isolationMode === 'SOFT_SUSPEND' ? 'bg-cyan-400' : 'border border-slate-600'}`} />
            </div>
            <p className="text-[11px] text-slate-400 mt-1.5 leading-relaxed">
              Suspends all execution threads without moving files. Zero risk of file corruption or lost paths. 1-click instant resume.
            </p>
          </div>

          <div
            onClick={() =>
              onUpdatePolicy({
                ...policy,
                quarantine: { ...policy.quarantine, isolationMode: 'PROCESS_TERMINATION_ONLY' },
              })
            }
            className={`p-3 rounded-lg border cursor-pointer transition-all ${
              policy.quarantine?.isolationMode === 'PROCESS_TERMINATION_ONLY'
                ? 'bg-slate-800 border-slate-600 text-white'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-300">Kill Only (No File Action)</span>
              <span className={`w-2.5 h-2.5 rounded-full ${policy.quarantine?.isolationMode === 'PROCESS_TERMINATION_ONLY' ? 'bg-slate-400' : 'border border-slate-600'}`} />
            </div>
            <p className="text-[11px] text-slate-400 mt-1.5 leading-relaxed">
              Stops running memory processes via Task Manager / taskkill without vaulting the executable on disk.
            </p>
          </div>
        </div>

        {/* Golden Baseline Guardrail Checklist */}
        <div className="p-3 bg-slate-950 rounded-lg border border-slate-800/80 space-y-2 text-xs">
          <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
            Active Guardrails &amp; Quotas
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px]">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={policy.quarantine?.requirePromptForProgramFiles ?? true}
                onChange={e =>
                  onUpdatePolicy({
                    ...policy,
                    quarantine: {
                      ...policy.quarantine,
                      requirePromptForProgramFiles: e.target.checked,
                    },
                  })
                }
                className="rounded bg-slate-900 border-slate-700 text-emerald-500 focus:ring-0"
              />
              <span className="text-slate-300">
                Protect <code className="text-slate-200">Program Files</code> (Prompt before isolating)
              </span>
            </label>

            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={policy.quarantine?.antiBsodHardLock ?? true}
                disabled
                className="rounded bg-slate-900 border-slate-700 text-emerald-500 focus:ring-0 opacity-80 cursor-not-allowed"
              />
              <span className="text-emerald-400 font-medium">
                Anti-BSOD Inviolability (Locked ON)
              </span>
            </label>

            <div className="flex items-center gap-2 text-slate-300">
              <Clock className="w-3.5 h-3.5 text-cyan-400" />
              <span>Retention Period: <strong className="text-white font-mono">{policy.quarantine?.retentionDays ?? 30} Days TTL</strong></span>
            </div>

            <div className="flex items-center gap-2 text-slate-300">
              <HardDrive className="w-3.5 h-3.5 text-cyan-400" />
              <span>Vault Storage Limit: <strong className="text-white font-mono">{policy.quarantine?.maxVaultSizeMb ?? 1024} MB (1 GB)</strong></span>
            </div>
          </div>
        </div>
      </div>

      {/* Custom Allowlist & Blacklist Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Whitelist */}
        <div className="p-4 bg-slate-900 border border-slate-800 rounded-lg space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-white flex items-center gap-1.5">
              <CheckCircle className="w-3.5 h-3.5 text-emerald-400" />
              <span>Custom Trusted Allowlist</span>
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              {policy.customWhitelist.length} rules
            </span>
          </div>

          <form onSubmit={handleAddWhitelist} className="flex gap-2">
            <input
              type="text"
              value={newWhitelistItem}
              onChange={e => setNewWhitelistItem(e.target.value)}
              placeholder="e.g. steam.exe or C:\Games\"
              className="flex-1 bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-white placeholder-slate-400 focus:outline-none focus:border-cyan-500"
            />
            <button
              type="submit"
              className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-xs font-medium text-white rounded transition-colors flex items-center gap-1"
            >
              <Plus className="w-3 h-3" />
              <span>Add</span>
            </button>
          </form>

          <div className="space-y-1.5 max-h-40 overflow-y-auto">
            {policy.customWhitelist.length === 0 ? (
              <div className="text-xs text-slate-400 italic py-2">No custom allow rules. Add trusted internal tools here.</div>
            ) : (
              policy.customWhitelist.map(item => (
                <div key={item} className="flex items-center justify-between p-2 bg-slate-950 rounded text-xs font-mono text-slate-300">
                  <span className="truncate">{item}</span>
                  <button
                    onClick={() => handleRemoveWhitelist(item)}
                    className="text-slate-400 hover:text-rose-400 transition-colors p-1"
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Blacklist */}
        <div className="p-4 bg-slate-900 border border-slate-800 rounded-lg space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-white flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
              <span>Permanent Blacklist</span>
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              {policy.customBlacklist.length} rules
            </span>
          </div>

          <form onSubmit={handleAddBlacklist} className="flex gap-2">
            <input
              type="text"
              value={newBlacklistItem}
              onChange={e => setNewBlacklistItem(e.target.value)}
              placeholder="e.g. crypto_miner.exe"
              className="flex-1 bg-slate-950 border border-slate-800 rounded px-2.5 py-1.5 text-xs text-white placeholder-slate-400 focus:outline-none focus:border-rose-500"
            />
            <button
              type="submit"
              className="px-3 py-1.5 bg-rose-950 hover:bg-rose-900 border border-rose-800 text-xs font-medium text-rose-200 rounded transition-colors flex items-center gap-1"
            >
              <Plus className="w-3 h-3" />
              <span>Block</span>
            </button>
          </form>

          <div className="space-y-1.5 max-h-40 overflow-y-auto">
            {policy.customBlacklist.length === 0 ? (
              <div className="text-xs text-slate-400 italic py-2">No custom blacklisted processes.</div>
            ) : (
              policy.customBlacklist.map(item => (
                <div key={item} className="flex items-center justify-between p-2 bg-slate-950 rounded text-xs font-mono text-rose-300">
                  <span className="truncate">{item}</span>
                  <button
                    onClick={() => handleRemoveBlacklist(item)}
                    className="text-slate-400 hover:text-rose-400 transition-colors p-1"
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
