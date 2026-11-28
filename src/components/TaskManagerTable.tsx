import React, { useState, useMemo } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Search,
  RefreshCw,
  Power,
  Sparkles,
  CheckCircle,
  ExternalLink,
  ChevronDown,
  ChevronUp,
  Cpu,
  Layers,
  Globe
} from 'lucide-react';
import { ProcessItem, ProcessVerificationStatus, AutoTerminationPolicy } from '../types/process';

interface TaskManagerTableProps {
  processes: ProcessItem[];
  policy: AutoTerminationPolicy;
  isSimulating: boolean;
  onToggleSimulating: () => void;
  onTerminateProcess: (process: ProcessItem) => void;
  onWhitelistProcess: (process: ProcessItem) => void;
  onInspectAI: (process: ProcessItem, tab?: 'audit' | 'websearch') => void;
  onOpenPrompt: (process: ProcessItem) => void;
}

type SortField = 'name' | 'pid' | 'cpuPercent' | 'memoryMb' | 'riskLevel' | 'verificationStatus';
type SortDirection = 'asc' | 'desc';

export const TaskManagerTable: React.FC<TaskManagerTableProps> = ({
  processes,
  policy,
  isSimulating,
  onToggleSimulating,
  onTerminateProcess,
  onWhitelistProcess,
  onInspectAI,
  onOpenPrompt,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'UNKNOWN' | 'MASQUERADE' | 'MICROSOFT' | 'VENDOR' | 'TERMINATED'>('ALL');
  const [sortField, setSortField] = useState<SortField>('cpuPercent');
  const [sortDirection, setSortDirection] = useState<SortDirection>('desc');
  const [expandedPid, setExpandedPid] = useState<number | null>(null);

  // Stats calculation
  const stats = useMemo(() => {
    let verifiedMs = 0;
    let verifiedVendor = 0;
    let unknownCount = 0;
    let masquerades = 0;
    let terminated = 0;
    let totalCpu = 0;
    let totalRam = 0;

    for (const p of processes) {
      if (p.verificationStatus === 'TERMINATED') {
        terminated++;
      } else {
        totalCpu += p.cpuPercent;
        totalRam += p.memoryMb;
        if (p.verificationStatus === 'VERIFIED_MICROSOFT') verifiedMs++;
        else if (p.verificationStatus === 'VERIFIED_VENDOR') verifiedVendor++;
        else if (p.verificationStatus === 'CRITICAL_MASQUERADE' || p.verificationStatus === 'CRITICAL_TYPOSQUAT') {
          masquerades++;
          unknownCount++;
        } else {
          unknownCount++;
        }
      }
    }

    return {
      total: processes.length - terminated,
      verifiedMs,
      verifiedVendor,
      unknownCount,
      masquerades,
      terminated,
      totalCpu: Math.min(100, totalCpu),
      totalRam: totalRam / 1024,
    };
  }, [processes]);

  // Filter & sort
  const filteredProcesses = useMemo(() => {
    return processes.filter(p => {
      // Status filter
      if (statusFilter === 'UNKNOWN') {
        if (p.verificationStatus === 'VERIFIED_MICROSOFT' || p.verificationStatus === 'VERIFIED_VENDOR' || p.verificationStatus === 'TERMINATED') {
          return false;
        }
      } else if (statusFilter === 'MASQUERADE') {
        if (p.verificationStatus !== 'CRITICAL_MASQUERADE' && p.verificationStatus !== 'CRITICAL_TYPOSQUAT') {
          return false;
        }
      } else if (statusFilter === 'MICROSOFT') {
        if (p.verificationStatus !== 'VERIFIED_MICROSOFT') return false;
      } else if (statusFilter === 'VENDOR') {
        if (p.verificationStatus !== 'VERIFIED_VENDOR') return false;
      } else if (statusFilter === 'TERMINATED') {
        if (p.verificationStatus !== 'TERMINATED') return false;
      } else if (statusFilter === 'ALL') {
        // Exclude terminated from default "all" unless user specifically selects or searches
        if (p.verificationStatus === 'TERMINATED' && !searchQuery) return false;
      }

      // Search query filter
      if (!searchQuery) return true;
      const q = searchQuery.toLowerCase();
      return (
        p.name.toLowerCase().includes(q) ||
        p.pid.toString().includes(q) ||
        p.path.toLowerCase().includes(q) ||
        p.company.toLowerCase().includes(q) ||
        p.riskDetails.toLowerCase().includes(q)
      );
    }).sort((a, b) => {
      let valA: string | number = a[sortField];
      let valB: string | number = b[sortField];

      if (sortField === 'riskLevel') {
        const riskWeights = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, SAFE: 0 };
        valA = riskWeights[a.riskLevel];
        valB = riskWeights[b.riskLevel];
      }

      if (valA < valB) return sortDirection === 'asc' ? -1 : 1;
      if (valA > valB) return sortDirection === 'asc' ? 1 : -1;
      return 0;
    });
  }, [processes, statusFilter, searchQuery, sortField, sortDirection]);

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDirection(sortDirection === 'asc' ? 'desc' : 'asc');
    } else {
      setSortField(field);
      setSortDirection('desc');
    }
  };

  const renderStatusBadge = (status: ProcessVerificationStatus) => {
    switch (status) {
      case 'VERIFIED_MICROSOFT':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Microsoft Core</span>
          </span>
        );
      case 'VERIFIED_VENDOR':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-400">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Verified 3rd-Party</span>
          </span>
        );
      case 'CRITICAL_MASQUERADE':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400">
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>Masquerade Attack</span>
          </span>
        );
      case 'CRITICAL_TYPOSQUAT':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400">
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>Typosquat Binary</span>
          </span>
        );
      case 'CUSTOM_ALLOWED':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-teal-400">
            <CheckCircle className="w-3.5 h-3.5" />
            <span>User Allowed</span>
          </span>
        );
      case 'TERMINATED':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 line-through">
            <Power className="w-3.5 h-3.5" />
            <span>Terminated</span>
          </span>
        );
      case 'UNKNOWN_PROCESS':
      default:
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400">
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>Unknown / Unverified</span>
          </span>
        );
    }
  };

  return (
    <div className="space-y-4">
      {/* Metric Tiles strip (Clean, 60-30-10 discipline, zero-pill) */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
        <div className="p-3.5 bg-slate-900 border border-slate-800 rounded-lg">
          <div className="text-xs text-slate-400">Active Processes</div>
          <div className="text-xl font-bold font-mono text-white mt-1 tabular-nums">{stats.total}</div>
          <div className="text-[11px] text-slate-400 mt-0.5">Tracked in memory</div>
        </div>

        <div className="p-3.5 bg-slate-900 border border-slate-800 rounded-lg">
          <div className="text-xs text-slate-400">Verified Microsoft</div>
          <div className="text-xl font-bold font-mono text-emerald-400 mt-1 tabular-nums">{stats.verifiedMs}</div>
          <div className="text-[11px] text-slate-400 mt-0.5">Matched canonical baseline</div>
        </div>

        <div className="p-3.5 bg-slate-900 border border-slate-800 rounded-lg">
          <div className="text-xs text-slate-400">Verified Vendors</div>
          <div className="text-xl font-bold font-mono text-cyan-400 mt-1 tabular-nums">{stats.verifiedVendor}</div>
          <div className="text-[11px] text-slate-400 mt-0.5">Signed by Google, NVIDIA, etc.</div>
        </div>

        <div className="p-3.5 bg-slate-900 border border-slate-800 rounded-lg">
          <div className="text-xs text-slate-400">Unknown / Unverified</div>
          <div className={`text-xl font-bold font-mono mt-1 tabular-nums ${stats.unknownCount > 0 ? 'text-amber-400' : 'text-slate-400'}`}>
            {stats.unknownCount}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">Pending termination prompt</div>
        </div>

        <div className="p-3.5 bg-slate-900 border border-slate-800 rounded-lg">
          <div className="text-xs text-slate-400">Masquerade Attacks</div>
          <div className={`text-xl font-bold font-mono mt-1 tabular-nums ${stats.masquerades > 0 ? 'text-rose-400' : 'text-slate-400'}`}>
            {stats.masquerades}
          </div>
          <div className="text-[11px] text-slate-400 mt-0.5">Impersonating system files</div>
        </div>

        <div className="p-3.5 bg-slate-900 border border-slate-800 rounded-lg">
          <div className="text-xs text-slate-400">Auto-Terminated</div>
          <div className="text-xl font-bold font-mono text-slate-300 mt-1 tabular-nums">{stats.terminated}</div>
          <div className="text-[11px] text-slate-400 mt-0.5">Quarantined by watchdog</div>
        </div>
      </div>

      {/* Control Bar: Filter tabs + Search + Simulation toggle */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 p-2 bg-slate-900 border border-slate-800 rounded-lg">
        {/* Interactive Segmented Filters */}
        <div className="flex items-center gap-1 overflow-x-auto pb-1 sm:pb-0">
          <button
            onClick={() => setStatusFilter('ALL')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              statusFilter === 'ALL'
                ? 'bg-slate-800 text-white shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            All Running ({stats.total})
          </button>

          <button
            onClick={() => setStatusFilter('UNKNOWN')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              statusFilter === 'UNKNOWN'
                ? 'bg-amber-950/70 text-amber-300 border border-amber-800/80 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Unknown ({stats.unknownCount})
          </button>

          <button
            onClick={() => setStatusFilter('MASQUERADE')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              statusFilter === 'MASQUERADE'
                ? 'bg-rose-950/70 text-rose-300 border border-rose-800/80 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Masquerades ({stats.masquerades})
          </button>

          <button
            onClick={() => setStatusFilter('MICROSOFT')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              statusFilter === 'MICROSOFT'
                ? 'bg-emerald-950/70 text-emerald-300 border border-emerald-800/80 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Microsoft Core ({stats.verifiedMs})
          </button>

          <button
            onClick={() => setStatusFilter('VENDOR')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              statusFilter === 'VENDOR'
                ? 'bg-cyan-950/70 text-cyan-300 border border-cyan-800/80 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Vendors ({stats.verifiedVendor})
          </button>

          {stats.terminated > 0 && (
            <button
              onClick={() => setStatusFilter('TERMINATED')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                statusFilter === 'TERMINATED'
                  ? 'bg-slate-800 text-slate-300 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Terminated ({stats.terminated})
            </button>
          )}
        </div>

        {/* Right zone: Search & Live Telemetry Switch */}
        <div className="flex items-center gap-2">
          <div className="relative flex-1 sm:w-64">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={e => setSearchQuery(e.target.value)}
              placeholder="Filter by name, PID, path..."
              className="w-full bg-slate-950 border border-slate-800 rounded-md pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-400 focus:outline-none focus:border-cyan-500/80 transition-colors"
            />
          </div>

          <button
            onClick={onToggleSimulating}
            title={isSimulating ? 'Pause live resource telemetry' : 'Resume live CPU/RAM telemetry updates'}
            className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
              isSimulating
                ? 'bg-cyan-500/10 border-cyan-500/30 text-cyan-300'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isSimulating ? 'animate-spin' : ''}`} style={{ animationDuration: '3s' }} />
            <span>{isSimulating ? 'Live Telemetry' : 'Paused'}</span>
          </button>
        </div>
      </div>

      {/* Main Process Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-lg overflow-hidden shadow-sm">
        <div className="overflow-x-auto max-h-[640px]">
          <table className="w-full text-left text-xs border-collapse">
            <thead className="bg-slate-950 text-slate-400 font-mono text-[11px] sticky top-0 z-10 border-b border-slate-800">
              <tr>
                <th
                  onClick={() => handleSort('verificationStatus')}
                  className="py-2.5 px-3 cursor-pointer hover:text-white transition-colors select-none"
                >
                  <div className="flex items-center gap-1">
                    <span>Baseline Status</span>
                    {sortField === 'verificationStatus' && (sortDirection === 'asc' ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />)}
                  </div>
                </th>
                <th
                  onClick={() => handleSort('name')}
                  className="py-2.5 px-3 cursor-pointer hover:text-white transition-colors select-none"
                >
                  <div className="flex items-center gap-1">
                    <span>Process Name</span>
                    {sortField === 'name' && (sortDirection === 'asc' ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />)}
                  </div>
                </th>
                <th
                  onClick={() => handleSort('pid')}
                  className="py-2.5 px-3 text-right cursor-pointer hover:text-white transition-colors select-none"
                >
                  <div className="flex items-center justify-end gap-1">
                    <span>PID</span>
                    {sortField === 'pid' && (sortDirection === 'asc' ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />)}
                  </div>
                </th>
                <th
                  onClick={() => handleSort('cpuPercent')}
                  className="py-2.5 px-3 text-right cursor-pointer hover:text-white transition-colors select-none"
                >
                  <div className="flex items-center justify-end gap-1">
                    <span>CPU (%)</span>
                    {sortField === 'cpuPercent' && (sortDirection === 'asc' ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />)}
                  </div>
                </th>
                <th
                  onClick={() => handleSort('memoryMb')}
                  className="py-2.5 px-3 text-right cursor-pointer hover:text-white transition-colors select-none"
                >
                  <div className="flex items-center justify-end gap-1">
                    <span>RAM (MB)</span>
                    {sortField === 'memoryMb' && (sortDirection === 'asc' ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />)}
                  </div>
                </th>
                <th className="py-2.5 px-3">Executable Path &amp; Publisher</th>
                <th className="py-2.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredProcesses.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-12 text-center text-slate-400">
                    <p className="font-medium text-slate-300">No processes match the active filter</p>
                    <p className="text-xs text-slate-400 mt-1">Try resetting the search query or selecting &quot;All Running&quot;.</p>
                  </td>
                </tr>
              ) : (
                filteredProcesses.map(p => {
                  const isExpanded = expandedPid === p.pid;
                  const isFlagged = p.verificationStatus === 'UNKNOWN_PROCESS' || p.verificationStatus === 'CRITICAL_MASQUERADE' || p.verificationStatus === 'CRITICAL_TYPOSQUAT';
                  const isTerminated = p.verificationStatus === 'TERMINATED';

                  return (
                    <React.Fragment key={p.id}>
                      <tr
                        className={`transition-colors font-mono ${
                          isTerminated
                            ? 'opacity-40 bg-slate-950/50'
                            : isFlagged
                            ? 'bg-amber-950/10 hover:bg-amber-950/20'
                            : 'hover:bg-slate-800/50'
                        }`}
                      >
                        {/* Status */}
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          {renderStatusBadge(p.verificationStatus)}
                        </td>

                        {/* Name & Protected Badge */}
                        <td className="py-2.5 px-3 font-semibold text-slate-200">
                          <div className="flex items-center gap-1.5">
                            <span className={isFlagged ? 'text-amber-200 font-bold' : ''}>{p.name}</span>
                            {p.isCoreSystemBinary && (
                              <span className="text-[10px] text-cyan-400 font-normal font-sans" title="Protected Windows Core Component (BSOD Protected)">
                                · Core
                              </span>
                            )}
                          </div>
                        </td>

                        {/* PID */}
                        <td className="py-2.5 px-3 text-right tabular-nums text-slate-400 font-medium">
                          {p.pid}
                        </td>

                        {/* CPU */}
                        <td className={`py-2.5 px-3 text-right tabular-nums font-medium ${
                          p.cpuPercent > 10 ? 'text-rose-400 font-bold' : p.cpuPercent > 2 ? 'text-amber-400' : 'text-slate-400'
                        }`}>
                          {p.cpuPercent.toFixed(1)}%
                        </td>

                        {/* RAM */}
                        <td className="py-2.5 px-3 text-right tabular-nums text-slate-300">
                          {p.memoryMb >= 1000
                            ? `${(p.memoryMb / 1024).toFixed(2)} GB`
                            : `${p.memoryMb.toFixed(1)} MB`}
                        </td>

                        {/* Path & Publisher */}
                        <td className="py-2.5 px-3 max-w-xs truncate text-[11px]">
                          <div className="truncate text-slate-300" title={p.path}>
                            {p.path}
                          </div>
                          <div className="text-slate-400 truncate text-[10px] flex items-center gap-1 mt-0.5">
                            <span>{p.company || 'Unknown Publisher'}</span>
                            <span>·</span>
                            <span>{p.user}</span>
                          </div>
                        </td>

                        {/* Actions */}
                        <td className="py-2.5 px-3 text-right whitespace-nowrap">
                          {!isTerminated ? (
                            <div className="flex items-center justify-end gap-1.5">
                              {/* Prompt / Review */}
                              {isFlagged && (
                                <button
                                  onClick={() => onOpenPrompt(p)}
                                  className="px-2 py-1 text-[11px] font-sans font-medium text-amber-300 bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 rounded transition-colors"
                                  title="Review unknown process & decide auto-termination"
                                >
                                  Decision Prompt
                                </button>
                              )}

                              {/* AI Inspect */}
                              <button
                                onClick={() => onInspectAI(p, 'audit')}
                                className="p-1 text-slate-400 hover:text-cyan-300 hover:bg-cyan-500/10 rounded transition-colors"
                                title="Run Gemini AI Threat Analysis against Microsoft specs"
                              >
                                <Sparkles className="w-3.5 h-3.5" />
                              </button>

                              {/* Web Search & Community Feedback */}
                              <button
                                onClick={() => onInspectAI(p, 'websearch')}
                                className="p-1 text-slate-400 hover:text-emerald-300 hover:bg-emerald-500/10 rounded transition-colors"
                                title="Live Web Search & Community Feedback (VirusTotal, BleepingComputer)"
                              >
                                <Globe className="w-3.5 h-3.5" />
                              </button>

                              {/* Allow / Whitelist */}
                              {isFlagged && (
                                <button
                                  onClick={() => onWhitelistProcess(p)}
                                  className="p-1 text-slate-400 hover:text-emerald-300 hover:bg-emerald-500/10 rounded transition-colors"
                                  title="Add to trusted user allowlist"
                                >
                                  <CheckCircle className="w-3.5 h-3.5" />
                                </button>
                              )}

                              {/* Quarantine / End Process */}
                              <button
                                onClick={() => onTerminateProcess(p)}
                                disabled={p.isCoreSystemBinary && policy.protectWindowsCore}
                                className={`px-2 py-1 text-[11px] font-sans font-medium rounded transition-colors flex items-center gap-1 ${
                                  p.isCoreSystemBinary && policy.protectWindowsCore
                                    ? 'text-slate-600 bg-slate-800/50 cursor-not-allowed'
                                    : 'text-rose-300 bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30'
                                }`}
                                title={
                                  p.isCoreSystemBinary && policy.protectWindowsCore
                                    ? 'Anti-BSOD Guard: Protected Windows Core system component'
                                    : `Quarantine PID ${p.pid} to Golden Baseline Vault (.tsquarantine)`
                                }
                              >
                                <Power className="w-3 h-3" />
                                <span>Quarantine</span>
                              </button>

                              {/* Expand Row */}
                              <button
                                onClick={() => setExpandedPid(isExpanded ? null : p.pid)}
                                className="p-1 text-slate-400 hover:text-slate-200 transition-colors"
                              >
                                {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                              </button>
                            </div>
                          ) : (
                            <span className="text-[11px] text-slate-400 font-sans">Killed</span>
                          )}
                        </td>
                      </tr>

                      {/* Expanded telemetry details row */}
                      {isExpanded && (
                        <tr className="bg-slate-950/80 border-b border-slate-800 font-mono text-[11px]">
                          <td colSpan={7} className="p-4 space-y-2.5">
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-slate-300">
                              <div>
                                <span className="text-slate-400">Full Image Path: </span>
                                <span className="text-slate-200 break-all">{p.path}</span>
                              </div>
                              <div>
                                <span className="text-slate-400">Command Line: </span>
                                <span className="text-slate-200 break-all">{p.commandLine || 'None'}</span>
                              </div>
                              <div>
                                <span className="text-slate-400">Parent Process: </span>
                                <span className="text-slate-200">{p.parentName ? `${p.parentName} (PID ${p.parentPid})` : 'System / Root'}</span>
                              </div>
                              <div>
                                <span className="text-slate-400">Security Context: </span>
                                <span className="text-slate-200">{p.user} · Signature: {p.signatureStatus}</span>
                              </div>
                            </div>

                            <div className="pt-2 border-t border-slate-800 text-xs">
                              <span className="text-slate-400">Baseline Audit Verdict: </span>
                              <span className={isFlagged ? 'text-amber-300' : 'text-slate-300'}>{p.riskDetails}</span>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
