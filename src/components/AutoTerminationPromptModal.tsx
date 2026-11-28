import React, { useState } from 'react';
import { AlertTriangle, ShieldX, CheckCircle, Search, X, CheckSquare, Square, Terminal, Globe, ExternalLink, FolderLock } from 'lucide-react';
import { ProcessItem, AutoTerminationPolicy } from '../types/process';

interface AutoTerminationPromptModalProps {
  process: ProcessItem | null;
  policy: AutoTerminationPolicy;
  onClose: () => void;
  onTerminate: (item: ProcessItem, addToBlacklist: boolean) => void;
  onWhitelist: (item: ProcessItem) => void;
  onInspectAI: (item: ProcessItem, tab?: 'audit' | 'websearch') => void;
  onUpdatePolicyMode: (mode: AutoTerminationPolicy['mode']) => void;
}

export const AutoTerminationPromptModal: React.FC<AutoTerminationPromptModalProps> = ({
  process: item,
  policy,
  onClose,
  onTerminate,
  onWhitelist,
  onInspectAI,
  onUpdatePolicyMode,
}) => {
  const [rememberPreference, setRememberPreference] = useState(false);
  const [selectedAutoMode, setSelectedAutoMode] = useState<'STRICT_AUTO_KILL' | 'HEURISTIC_AUTO_KILL'>('HEURISTIC_AUTO_KILL');

  if (!item) return null;

  const isMasquerade = item.verificationStatus === 'CRITICAL_MASQUERADE';
  const isTyposquat = item.verificationStatus === 'CRITICAL_TYPOSQUAT';

  const handleConfirmTerminate = (blacklist: boolean) => {
    if (rememberPreference) {
      onUpdatePolicyMode(selectedAutoMode);
    }
    onTerminate(item, blacklist);
  };

  const handleConfirmWhitelist = () => {
    onWhitelist(item);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-150">
      <div className="relative w-full max-w-2xl bg-slate-900 border border-slate-700/80 rounded-xl shadow-2xl overflow-hidden">
        {/* Header Banner */}
        <div className={`px-6 py-4 flex items-start justify-between border-b ${
          isMasquerade || isTyposquat || item.riskLevel === 'CRITICAL'
            ? 'bg-rose-950/40 border-rose-800/60 text-rose-200'
            : 'bg-amber-950/40 border-amber-800/60 text-amber-200'
        }`}>
          <div className="flex items-center gap-3">
            <div className={`p-2 rounded-lg ${
              isMasquerade || isTyposquat || item.riskLevel === 'CRITICAL'
                ? 'bg-rose-500/20 text-rose-400'
                : 'bg-amber-500/20 text-amber-400'
            }`}>
              <AlertTriangle className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-white tracking-tight">
                {isMasquerade
                  ? 'Critical Masquerade Attack Detected'
                  : isTyposquat
                  ? 'Binary Typosquat Impersonation Detected'
                  : 'Unknown Process Detected: Terminate Automatically?'}
              </h2>
              <p className="text-xs text-slate-300 mt-0.5">
                Process was compared against the Microsoft Known-Good Baseline and is not verified.
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 transition-colors p-1"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Process Telemetry Card */}
        <div className="p-6 space-y-5">
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 font-mono text-xs space-y-2">
            <div className="flex items-center justify-between border-b border-slate-800/80 pb-2">
              <span className="text-slate-400">Process Name:</span>
              <span className="text-white font-bold text-sm tracking-wide">{item.name}</span>
            </div>

            <div className="flex items-center justify-between border-b border-slate-800/80 pb-2">
              <span className="text-slate-400">Process ID (PID):</span>
              <span className="text-cyan-400 font-semibold">{item.pid}</span>
            </div>

            <div className="flex items-start justify-between border-b border-slate-800/80 pb-2 gap-4">
              <span className="text-slate-400 shrink-0">Executable Path:</span>
              <span className="text-slate-200 break-all text-right font-medium">{item.path}</span>
            </div>

            <div className="flex items-start justify-between border-b border-slate-800/80 pb-2 gap-4">
              <span className="text-slate-400 shrink-0">Command Line:</span>
              <span className="text-slate-300 break-all text-right text-[11px]">{item.commandLine || 'None'}</span>
            </div>

            <div className="flex items-center justify-between border-b border-slate-800/80 pb-2">
              <span className="text-slate-400">Publisher / Signer:</span>
              <span className={item.company.includes('Microsoft') ? 'text-cyan-400' : 'text-amber-300'}>
                {item.company} ({item.signatureStatus})
              </span>
            </div>

            <div className="flex items-center justify-between pt-1">
              <span className="text-slate-400">Memory / CPU:</span>
              <span className="text-slate-300">
                {item.memoryMb.toFixed(1)} MB · {item.cpuPercent.toFixed(1)}% CPU
              </span>
            </div>
          </div>

          {/* Anomaly & Risk Explanation */}
          <div className={`p-3.5 rounded-lg border text-xs leading-relaxed ${
            isMasquerade || isTyposquat
              ? 'bg-rose-950/20 border-rose-800/50 text-rose-200'
              : 'bg-amber-950/20 border-amber-800/50 text-amber-200'
          }`}>
            <p className="font-semibold mb-1 flex items-center gap-1.5">
              <span>Risk Assessment:</span>
              <span className="font-mono uppercase">{item.riskLevel}</span>
            </p>
            <p className="text-slate-300">{item.riskDetails}</p>
          </div>

          {/* PowerShell Command Preview */}
          <div className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg text-xs font-mono text-slate-400 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2 overflow-hidden truncate">
              <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span className="truncate text-slate-300">
                taskkill /F /PID {item.pid} &amp;&amp; Stop-Process -Id {item.pid} -Force
              </span>
            </div>
            <span className="text-[11px] text-slate-400 shrink-0">Native Kill</span>
          </div>

          {/* Auto-Termination Preference Option */}
          <div className="pt-2 border-t border-slate-800 space-y-2">
            <button
              type="button"
              onClick={() => setRememberPreference(!rememberPreference)}
              className="flex items-center gap-2 text-xs text-slate-300 hover:text-white transition-colors"
            >
              {rememberPreference ? (
                <CheckSquare className="w-4 h-4 text-cyan-400" />
              ) : (
                <Square className="w-4 h-4 text-slate-400" />
              )}
              <span>Always terminate unknown processes automatically in future sessions</span>
            </button>

            {rememberPreference && (
              <div className="pl-6 space-y-1.5 text-xs text-slate-400">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="radio"
                    name="autoModeSelect"
                    checked={selectedAutoMode === 'HEURISTIC_AUTO_KILL'}
                    onChange={() => setSelectedAutoMode('HEURISTIC_AUTO_KILL')}
                    className="text-cyan-500 focus:ring-0"
                  />
                  <span>Heuristic Mode: Auto-terminate masquerading/high-risk only, prompt for safe-looking tools</span>
                </label>
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="radio"
                    name="autoModeSelect"
                    checked={selectedAutoMode === 'STRICT_AUTO_KILL'}
                    onChange={() => setSelectedAutoMode('STRICT_AUTO_KILL')}
                    className="text-cyan-500 focus:ring-0"
                  />
                  <span>Strict Mode: Instantly kill ALL unverified processes without asking</span>
                </label>
              </div>
            )}
          </div>

          {/* Action Buttons */}
          <div className="flex flex-wrap items-center justify-between gap-2.5 pt-3 border-t border-slate-800">
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() => onInspectAI(item, 'websearch')}
                className="px-3 py-2 text-xs font-medium text-emerald-300 bg-emerald-950/60 hover:bg-emerald-900/60 border border-emerald-800/80 rounded-lg transition-colors flex items-center gap-1.5"
                title="Perform live Google Search crawl & check security threat databases"
              >
                <Globe className="w-3.5 h-3.5 text-emerald-400" />
                <span>Web Search Feedback</span>
              </button>

              <button
                onClick={() => onInspectAI(item, 'audit')}
                className="px-3 py-2 text-xs font-medium text-cyan-300 bg-cyan-950/60 hover:bg-cyan-900/60 border border-cyan-800/80 rounded-lg transition-colors flex items-center gap-1.5"
              >
                <Search className="w-3.5 h-3.5" />
                <span>AI Threat Audit</span>
              </button>

              <button
                onClick={handleConfirmWhitelist}
                className="px-3 py-2 text-xs font-medium text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors flex items-center gap-1.5"
              >
                <CheckCircle className="w-3.5 h-3.5 text-emerald-400" />
                <span>Trust &amp; Add to Allowlist</span>
              </button>
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={onClose}
                className="px-3 py-2 text-xs font-medium text-slate-400 hover:text-slate-200 transition-colors"
              >
                Ignore Once
              </button>

              <button
                onClick={() => handleConfirmTerminate(false)}
                title="Terminates running process and moves binary to C:\ProgramData\TaskSentinel\Vault with .tsquarantine extension and execute permissions denied"
                className="px-4 py-2 text-xs font-semibold text-white bg-rose-600 hover:bg-rose-500 rounded-lg shadow-sm transition-colors flex items-center gap-1.5"
              >
                <FolderLock className="w-3.5 h-3.5 text-rose-200" />
                <span>Quarantine to Vault</span>
              </button>

              <button
                onClick={() => handleConfirmTerminate(true)}
                title="Quarantine process binary and blacklist this executable name permanently"
                className="px-3 py-2 text-xs font-semibold text-rose-300 bg-rose-950/60 hover:bg-rose-900/70 border border-rose-800 rounded-lg transition-colors flex items-center gap-1.5"
              >
                <span>Quarantine &amp; Blacklist</span>
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
