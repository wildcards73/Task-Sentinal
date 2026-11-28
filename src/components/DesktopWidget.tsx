import React, { useState } from 'react';
import {
  Shield,
  ShieldAlert,
  AlertTriangle,
  Power,
  Maximize2,
  Minimize2,
  RefreshCw,
  PlusCircle,
  Terminal,
  Search,
  Sparkles,
  CheckCircle,
  ChevronDown,
  ChevronUp,
  Sliders,
  Pin,
  X,
  Radio,
  Globe
} from 'lucide-react';
import { ProcessItem, AutoTerminationPolicy, ProcessVerificationStatus } from '../types/process';

interface DesktopWidgetProps {
  processes: ProcessItem[];
  policy: AutoTerminationPolicy;
  isSimulating: boolean;
  onToggleSimulating: () => void;
  onTerminateProcess: (process: ProcessItem) => void;
  onWhitelistProcess: (process: ProcessItem) => void;
  onInspectAI: (process: ProcessItem, tab?: 'audit' | 'websearch') => void;
  onOpenPrompt: (process: ProcessItem) => void;
  onSimulateIntrusion: () => void;
  onOpenIngest: () => void;
  onExpandToFull: () => void;
  onUpdatePolicyMode: (mode: AutoTerminationPolicy['mode']) => void;
  onSyncLivePC: () => void;
  isRefreshingLive: boolean;
}

export const DesktopWidget: React.FC<DesktopWidgetProps> = ({
  processes,
  policy,
  isSimulating,
  onToggleSimulating,
  onTerminateProcess,
  onWhitelistProcess,
  onInspectAI,
  onOpenPrompt,
  onSimulateIntrusion,
  onOpenIngest,
  onExpandToFull,
  onUpdatePolicyMode,
  onSyncLivePC,
  isRefreshingLive,
}) => {
  const [isPinned, setIsPinned] = useState(true);
  const [search, setSearch] = useState('');
  const [filterMode, setFilterMode] = useState<'flagged' | 'all'>('flagged');
  const [isMinimized, setIsMinimized] = useState(false);
  const [widgetSize, setWidgetSize] = useState<'compact' | 'medium'>('compact');

  // Filter processes for the widget
  const activeProcesses = processes.filter(p => p.verificationStatus !== 'TERMINATED');

  const flaggedProcesses = activeProcesses.filter(
    p =>
      p.verificationStatus === 'UNKNOWN_PROCESS' ||
      p.verificationStatus === 'CRITICAL_MASQUERADE' ||
      p.verificationStatus === 'CRITICAL_TYPOSQUAT'
  );

  const displayedProcesses = (filterMode === 'flagged' ? flaggedProcesses : activeProcesses)
    .filter(p => {
      if (!search) return true;
      const q = search.toLowerCase();
      return p.name.toLowerCase().includes(q) || p.pid.toString().includes(q) || p.path.toLowerCase().includes(q);
    });

  // System resource sums
  const totalCpu = Math.min(100, activeProcesses.reduce((acc, p) => acc + p.cpuPercent, 0));
  const totalRamGb = activeProcesses.reduce((acc, p) => acc + p.memoryMb, 0) / 1024;
  const masqueradeCount = activeProcesses.filter(
    p => p.verificationStatus === 'CRITICAL_MASQUERADE' || p.verificationStatus === 'CRITICAL_TYPOSQUAT'
  ).length;

  const renderStatusDot = (status: ProcessVerificationStatus) => {
    switch (status) {
      case 'VERIFIED_MICROSOFT':
        return <span className="w-2 h-2 rounded-full bg-emerald-400 shrink-0" title="Verified Microsoft Core" />;
      case 'VERIFIED_VENDOR':
        return <span className="w-2 h-2 rounded-full bg-cyan-400 shrink-0" title="Verified Trusted Vendor" />;
      case 'CRITICAL_MASQUERADE':
      case 'CRITICAL_TYPOSQUAT':
        return <span className="w-2 h-2 rounded-full bg-rose-500 animate-pulse shrink-0" title="Critical Masquerade Impersonation" />;
      case 'CUSTOM_ALLOWED':
        return <span className="w-2 h-2 rounded-full bg-teal-400 shrink-0" title="User Whitelisted" />;
      default:
        return <span className="w-2 h-2 rounded-full bg-amber-400 shrink-0" title="Unknown / Unverified Process" />;
    }
  };

  return (
    <div className={`transition-all duration-200 select-none ${
      widgetSize === 'medium' ? 'w-full max-w-lg' : 'w-full max-w-sm'
    }`}>
      {/* Widget Outer Container with Windows 11 Acrylic Glass Border */}
      <div className="bg-slate-900/95 backdrop-blur-xl border border-slate-700/80 rounded-2xl shadow-2xl overflow-hidden ring-1 ring-white/10 text-slate-100 flex flex-col">
        {/* Desktop Widget Titlebar */}
        <div className="px-4 py-3 bg-slate-950/70 border-b border-slate-800 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 overflow-hidden truncate">
            <div className="w-6 h-6 rounded-lg bg-cyan-500/20 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shrink-0">
              <Shield className="w-3.5 h-3.5" />
            </div>
            <div className="truncate">
              <div className="text-xs font-bold text-white tracking-tight flex items-center gap-1.5 truncate">
                <span>TaskSentinel</span>
                <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950/70 border border-cyan-800/80 px-1.5 py-0.2 rounded">
                  WIDGET
                </span>
              </div>
            </div>
          </div>

          {/* Window Control Buttons */}
          <div className="flex items-center gap-1 text-slate-400">
            <button
              onClick={() => setIsPinned(!isPinned)}
              title={isPinned ? 'Widget Pinned on Desktop' : 'Unpin Widget'}
              className={`p-1.5 rounded-md hover:text-white transition-colors ${
                isPinned ? 'text-cyan-400 bg-cyan-500/10' : 'hover:bg-slate-800'
              }`}
            >
              <Pin className="w-3.5 h-3.5" />
            </button>

            <button
              onClick={() => setWidgetSize(widgetSize === 'compact' ? 'medium' : 'compact')}
              title={widgetSize === 'compact' ? 'Expand Widget Width' : 'Compact Widget'}
              className="p-1.5 rounded-md hover:bg-slate-800 hover:text-white transition-colors"
            >
              <Sliders className="w-3.5 h-3.5" />
            </button>

            <button
              onClick={() => setIsMinimized(!isMinimized)}
              title={isMinimized ? 'Expand Widget' : 'Minimize Widget'}
              className="p-1.5 rounded-md hover:bg-slate-800 hover:text-white transition-colors"
            >
              {isMinimized ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronUp className="w-3.5 h-3.5" />}
            </button>

            <button
              onClick={onExpandToFull}
              title="Open Full Console Suite"
              className="p-1.5 rounded-md hover:bg-slate-800 hover:text-white transition-colors"
            >
              <Maximize2 className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Minimized Peek Mode */}
        {isMinimized ? (
          <div className="p-3 bg-slate-900/90 flex items-center justify-between text-xs font-mono">
            <div className="flex items-center gap-2">
              <span className={`w-2 h-2 rounded-full ${flaggedProcesses.length > 0 ? 'bg-amber-400 animate-ping' : 'bg-emerald-400'}`} />
              <span className="text-slate-300">
                {flaggedProcesses.length > 0
                  ? `${flaggedProcesses.length} Unknowns Flagged`
                  : 'System Baseline Healthy'}
              </span>
            </div>
            <button
              onClick={() => setIsMinimized(false)}
              className="text-cyan-400 hover:underline text-[11px]"
            >
              Expand
            </button>
          </div>
        ) : (
          <>
            {/* Live HUD Telemetry Strip */}
            <div className="p-3.5 bg-slate-950/40 border-b border-slate-800/80 space-y-3">
              {/* CPU & RAM mini bars */}
              <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                <div className="p-2 bg-slate-950/80 rounded-lg border border-slate-800">
                  <div className="flex justify-between text-[11px] text-slate-400">
                    <span>CPU LOAD</span>
                    <span className="text-slate-200 tabular-nums">{totalCpu.toFixed(1)}%</span>
                  </div>
                  <div className="w-full bg-slate-800 h-1.5 rounded-full mt-1.5 overflow-hidden">
                    <div
                      className={`h-full transition-all duration-300 ${
                        totalCpu > 70 ? 'bg-rose-500' : totalCpu > 30 ? 'bg-amber-400' : 'bg-cyan-400'
                      }`}
                      style={{ width: `${Math.min(100, totalCpu)}%` }}
                    />
                  </div>
                </div>

                <div className="p-2 bg-slate-950/80 rounded-lg border border-slate-800">
                  <div className="flex justify-between text-[11px] text-slate-400">
                    <span>RAM USED</span>
                    <span className="text-slate-200 tabular-nums">{totalRamGb.toFixed(2)} GB</span>
                  </div>
                  <div className="w-full bg-slate-800 h-1.5 rounded-full mt-1.5 overflow-hidden">
                    <div
                      className="h-full bg-emerald-400 transition-all duration-300"
                      style={{ width: `${Math.min(100, (totalRamGb / 16) * 100)}%` }}
                    />
                  </div>
                </div>
              </div>

              {/* Mode & Policy Switcher */}
              <div className="flex items-center justify-between gap-2 pt-1 text-xs">
                <div className="flex items-center gap-1.5">
                  <span className="text-[11px] text-slate-400 font-sans">Policy:</span>
                  <select
                    value={policy.mode}
                    onChange={e => onUpdatePolicyMode(e.target.value as any)}
                    className="bg-slate-950 border border-slate-800 rounded px-2 py-0.5 text-xs text-cyan-300 font-mono focus:outline-none focus:border-cyan-500"
                  >
                    <option value="PROMPT">Prompt on Unknown</option>
                    <option value="HEURISTIC_AUTO_KILL">Heuristic Auto-Kill</option>
                    <option value="STRICT_AUTO_KILL">Strict Auto-Kill</option>
                    <option value="AUDIT_ONLY">Audit Only</option>
                  </select>
                </div>

                <div className="flex items-center gap-1">
                  <button
                    onClick={onSyncLivePC}
                    disabled={isRefreshingLive}
                    title="Read live processes directly from your PC Task Manager"
                    className="p-1 rounded text-emerald-400 hover:bg-emerald-500/10 transition-colors"
                  >
                    <Radio className={`w-3.5 h-3.5 ${isRefreshingLive ? 'animate-spin' : ''}`} />
                  </button>
                  <button
                    onClick={onToggleSimulating}
                    title={isSimulating ? 'Pause Telemetry' : 'Resume Telemetry'}
                    className={`p-1 rounded text-xs transition-colors ${
                      isSimulating ? 'text-cyan-400 hover:bg-cyan-500/10' : 'text-slate-500 hover:bg-slate-800'
                    }`}
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${isSimulating ? 'animate-spin' : ''}`} style={{ animationDuration: '4s' }} />
                  </button>
                  <button
                    onClick={onSimulateIntrusion}
                    title="Simulate Rogue Process Spawn"
                    className="p-1 rounded text-amber-400 hover:bg-amber-500/10 transition-colors"
                  >
                    <PlusCircle className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </div>

            {/* Critical Alert Banner if Unknown or Masquerading process is live */}
            {flaggedProcesses.length > 0 && (
              <div className="p-3 bg-rose-950/30 border-b border-rose-800/60 flex items-start justify-between gap-2 text-xs">
                <div className="flex items-start gap-2">
                  <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold text-rose-200">
                      {masqueradeCount > 0
                        ? `${masqueradeCount} Critical Masquerade Detected!`
                        : `${flaggedProcesses.length} Unknown Process${flaggedProcesses.length > 1 ? 'es' : ''} Active`}
                    </div>
                    <div className="text-[11px] text-slate-300 mt-0.5">
                      Review below to terminate or trust.
                    </div>
                  </div>
                </div>

                {policy.mode === 'PROMPT' && flaggedProcesses[0] && (
                  <button
                    onClick={() => onOpenPrompt(flaggedProcesses[0])}
                    className="px-2.5 py-1 text-[11px] font-semibold text-white bg-rose-600 hover:bg-rose-500 rounded shadow-sm transition-colors whitespace-nowrap shrink-0"
                  >
                    Decision Prompt
                  </button>
                )}
              </div>
            )}

            {/* Filter & Search Bar */}
            <div className="p-2.5 border-b border-slate-800/80 flex items-center justify-between gap-2">
              <div className="flex items-center gap-1 bg-slate-950 p-0.5 rounded-md border border-slate-800">
                <button
                  onClick={() => setFilterMode('flagged')}
                  className={`px-2 py-0.5 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
                    filterMode === 'flagged'
                      ? 'bg-slate-800 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Flagged ({flaggedProcesses.length})
                </button>
                <button
                  onClick={() => setFilterMode('all')}
                  className={`px-2 py-0.5 text-[11px] font-medium rounded transition-colors whitespace-nowrap ${
                    filterMode === 'all'
                      ? 'bg-slate-800 text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  All ({activeProcesses.length})
                </button>
              </div>

              <div className="relative flex-1">
                <Search className="w-3 h-3 text-slate-400 absolute left-2 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={search}
                  onChange={e => setSearch(e.target.value)}
                  placeholder="Filter processes..."
                  className="w-full bg-slate-950 border border-slate-800 rounded pl-6 pr-2 py-0.5 text-[11px] text-slate-200 placeholder-slate-400 focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            {/* Compact Process List */}
            <div className="max-h-72 overflow-y-auto divide-y divide-slate-800/60 font-mono text-xs">
              {displayedProcesses.length === 0 ? (
                <div className="py-8 text-center text-slate-400">
                  <p className="text-xs font-sans text-slate-300">
                    {filterMode === 'flagged' ? 'No unverified processes running' : 'No processes found'}
                  </p>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    {filterMode === 'flagged' && 'All processes match the Microsoft Known-Good Catalog.'}
                  </p>
                </div>
              ) : (
                displayedProcesses.map(proc => {
                  const isFlagged =
                    proc.verificationStatus === 'UNKNOWN_PROCESS' ||
                    proc.verificationStatus === 'CRITICAL_MASQUERADE' ||
                    proc.verificationStatus === 'CRITICAL_TYPOSQUAT';

                  return (
                    <div
                      key={proc.id}
                      className={`p-2.5 hover:bg-slate-800/40 transition-colors flex items-center justify-between gap-2.5 ${
                        isFlagged ? 'bg-amber-950/15' : ''
                      }`}
                    >
                      {/* Left: Indicator, Name & PID */}
                      <div className="flex items-center gap-2 overflow-hidden truncate">
                        {renderStatusDot(proc.verificationStatus)}
                        <div className="truncate">
                          <div className="flex items-center gap-1.5 truncate">
                            <span className={`font-semibold truncate ${isFlagged ? 'text-amber-200' : 'text-slate-200'}`}>
                              {proc.name}
                            </span>
                            <span className="text-[10px] text-slate-400 tabular-nums">
                              #{proc.pid}
                            </span>
                          </div>
                          <div className="text-[10px] text-slate-400 truncate max-w-[200px]" title={proc.path}>
                            {proc.path}
                          </div>
                        </div>
                      </div>

                      {/* Right: Quick Action Buttons */}
                      <div className="flex items-center gap-1 shrink-0">
                        {/* Prompt modal trigger */}
                        {isFlagged && (
                          <button
                            onClick={() => onOpenPrompt(proc)}
                            title="Open Decision Prompt for this unknown process"
                            className="p-1 text-amber-400 hover:bg-amber-500/20 rounded transition-colors"
                          >
                            <AlertTriangle className="w-3.5 h-3.5" />
                          </button>
                        )}

                        {/* AI inspect */}
                        <button
                          onClick={() => onInspectAI(proc, 'audit')}
                          title="Audit with Gemini AI"
                          className="p-1 text-slate-400 hover:text-cyan-300 hover:bg-cyan-500/10 rounded transition-colors"
                        >
                          <Sparkles className="w-3.5 h-3.5" />
                        </button>

                        {/* Web Search */}
                        <button
                          onClick={() => onInspectAI(proc, 'websearch')}
                          title="Web Search & Threat Community Feedback"
                          className="p-1 text-slate-400 hover:text-emerald-300 hover:bg-emerald-500/10 rounded transition-colors"
                        >
                          <Globe className="w-3.5 h-3.5" />
                        </button>

                        {/* Whitelist */}
                        {isFlagged && (
                          <button
                            onClick={() => onWhitelistProcess(proc)}
                            title="Trust and whitelist"
                            className="p-1 text-slate-400 hover:text-emerald-300 hover:bg-emerald-500/10 rounded transition-colors"
                          >
                            <CheckCircle className="w-3.5 h-3.5" />
                          </button>
                        )}

                        {/* Terminate Button */}
                        <button
                          onClick={() => onTerminateProcess(proc)}
                          disabled={proc.isCoreSystemBinary && policy.protectWindowsCore}
                          title={
                            proc.isCoreSystemBinary && policy.protectWindowsCore
                              ? 'Protected Core Windows Process (Anti-BSOD Guard Active)'
                              : `Quarantine PID ${proc.pid} to Golden Baseline Vault`
                          }
                          className={`p-1 rounded transition-colors ${
                            proc.isCoreSystemBinary && policy.protectWindowsCore
                              ? 'text-slate-600 cursor-not-allowed'
                              : 'text-rose-400 hover:bg-rose-500/20 hover:text-rose-300'
                          }`}
                        >
                          <Power className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  );
                })
              )}
            </div>

            {/* Widget Footer */}
            <div className="px-3.5 py-2.5 bg-slate-950/70 border-t border-slate-800 flex items-center justify-between text-[11px] text-slate-400">
              <div className="flex items-center gap-2">
                <button
                  onClick={onSyncLivePC}
                  disabled={isRefreshingLive}
                  className="text-emerald-400 hover:text-emerald-300 font-semibold transition-colors flex items-center gap-1"
                  title="Query your actual Windows PC Task Manager in real time"
                >
                  <Radio className={`w-3 h-3 ${isRefreshingLive ? 'animate-spin' : ''}`} />
                  <span>{isRefreshingLive ? 'Reading PC...' : 'Read PC'}</span>
                </button>
                <span>·</span>
                <span className="truncate">{activeProcesses.length} running</span>
              </div>

              <button
                onClick={onExpandToFull}
                className="text-cyan-400 hover:text-cyan-300 transition-colors flex items-center gap-1 font-medium"
              >
                <span>Full Console</span>
                <Maximize2 className="w-3 h-3" />
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
