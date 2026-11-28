import React, { useState, useMemo } from 'react';
import {
  ShieldX,
  Download,
  RotateCcw,
  Clock,
  Trash2,
  Lock,
  HardDrive,
  CheckCircle,
  FileText,
  AlertTriangle,
  FolderLock,
  Copy,
  Check,
  Search,
  Sparkles
} from 'lucide-react';
import { TerminationLogEntry, QuarantinePolicySettings } from '../types/process';

interface QuarantineLogViewProps {
  logs: TerminationLogEntry[];
  policy?: QuarantinePolicySettings;
  onRestore: (entry: TerminationLogEntry) => void;
  onPurge?: (entry: TerminationLogEntry) => void;
  onPurgeExpired?: () => void;
  onClearLogs: () => void;
  onInspectAI?: (name: string, path: string) => void;
}

export const QuarantineLogView: React.FC<QuarantineLogViewProps> = ({
  logs,
  policy,
  onRestore,
  onPurge,
  onPurgeExpired,
  onClearLogs,
  onInspectAI,
}) => {
  const [copiedHash, setCopiedHash] = useState<string | null>(null);
  const [filterSearch, setFilterSearch] = useState('');
  const [statusTab, setStatusTab] = useState<'ALL' | 'QUARANTINED' | 'RESTORED'>('ALL');

  // Compute vault storage metrics
  const vaultMetrics = useMemo(() => {
    const activeQuarantined = logs.filter(l => l.status === 'QUARANTINED' || !l.status);
    const restored = logs.filter(l => l.status === 'RESTORED');
    const totalBytes = activeQuarantined.reduce((acc, l) => acc + (l.fileSizeBytes || 250000), 0);
    const totalMb = Number((totalBytes / (1024 * 1024)).toFixed(2));
    const maxMb = policy?.maxVaultSizeMb || 1024;
    const quotaPct = Math.min(100, Number(((totalMb / maxMb) * 100).toFixed(1)));

    return {
      activeCount: activeQuarantined.length,
      restoredCount: restored.length,
      totalMb,
      maxMb,
      quotaPct,
    };
  }, [logs, policy]);

  const filteredLogs = useMemo(() => {
    return logs.filter(log => {
      if (statusTab === 'QUARANTINED' && log.status === 'RESTORED') return false;
      if (statusTab === 'RESTORED' && log.status !== 'RESTORED') return false;

      if (!filterSearch) return true;
      const q = filterSearch.toLowerCase();
      return (
        log.processName.toLowerCase().includes(q) ||
        log.path.toLowerCase().includes(q) ||
        (log.vaultPath && log.vaultPath.toLowerCase().includes(q)) ||
        (log.sha256 && log.sha256.toLowerCase().includes(q))
      );
    });
  }, [logs, statusTab, filterSearch]);

  const handleCopyHash = (hash: string) => {
    navigator.clipboard.writeText(hash);
    setCopiedHash(hash);
    setTimeout(() => setCopiedHash(null), 2000);
  };

  const exportCsv = () => {
    if (logs.length === 0) return;
    const headers = ['Timestamp', 'PID', 'ProcessName', 'OriginalPath', 'VaultPath', 'Status', 'SHA256', 'ExpiresAt', 'Trigger', 'Reason'];
    const rows = logs.map(l => [
      `"${l.timestamp}"`,
      l.pid,
      `"${l.processName}"`,
      `"${l.path}"`,
      `"${l.vaultPath || 'N/A'}"`,
      `"${l.status || 'QUARANTINED'}"`,
      `"${l.sha256 || 'N/A'}"`,
      `"${l.expiresAt || 'N/A'}"`,
      `"${l.trigger}"`,
      `"${l.reason.replace(/"/g, '""')}"`,
    ]);
    const csvContent = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `TaskSentinel_Vault_Manifest_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  const calculateDaysRemaining = (expiresAt?: string) => {
    if (!expiresAt) return '30d remaining';
    const diff = new Date(expiresAt).getTime() - Date.now();
    const days = Math.ceil(diff / (1000 * 60 * 60 * 24));
    if (days <= 0) return 'Expired';
    return `${days}d remaining`;
  };

  return (
    <div className="space-y-5 max-w-6xl">
      {/* Top Banner */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-lg font-bold text-white tracking-tight">Golden Baseline Quarantine Vault</h2>
            <span className="px-2 py-0.5 text-[10px] font-mono font-semibold bg-emerald-950/80 border border-emerald-800 text-emerald-300 rounded">
              GOLDEN BASELINE ACTIVE
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Isolated executables relocated to <code className="text-slate-300 font-mono">C:\ProgramData\TaskSentinel\Vault\</code> with execution ACLs stripped and 30-Day TTL retention.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {logs.length > 0 && (
            <>
              {onPurgeExpired && (
                <button
                  onClick={onPurgeExpired}
                  className="px-3 py-1.5 text-xs font-medium text-amber-300 hover:text-white bg-amber-950/40 border border-amber-800/80 rounded-lg transition-colors flex items-center gap-1.5"
                  title="Purge files older than 30 days"
                >
                  <Clock className="w-3.5 h-3.5 text-amber-400" />
                  <span>Purge Expired</span>
                </button>
              )}

              <button
                onClick={exportCsv}
                className="px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-slate-900 border border-slate-800 rounded-lg transition-colors flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Manifest</span>
              </button>

              <button
                onClick={onClearLogs}
                className="px-3 py-1.5 text-xs font-medium text-slate-400 hover:text-rose-400 transition-colors"
              >
                Clear Log
              </button>
            </>
          )}
        </div>
      </div>

      {/* Golden Baseline Vault Telemetry Tiles */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="p-3.5 bg-slate-900 border border-slate-800 rounded-lg space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="flex items-center gap-1.5">
              <HardDrive className="w-3.5 h-3.5 text-cyan-400" />
              <span>Vault Storage</span>
            </span>
            <span className="font-mono text-slate-200 tabular-nums">{vaultMetrics.totalMb} MB</span>
          </div>
          <div className="text-xl font-bold font-mono text-white tabular-nums">
            {vaultMetrics.quotaPct}% <span className="text-xs font-sans font-normal text-slate-400">of {vaultMetrics.maxMb} MB</span>
          </div>
          <div className="w-full bg-slate-800 h-1.5 rounded-full overflow-hidden">
            <div
              className={`h-full transition-all duration-300 ${
                vaultMetrics.quotaPct > 80 ? 'bg-rose-500' : 'bg-cyan-400'
              }`}
              style={{ width: `${vaultMetrics.quotaPct}%` }}
            />
          </div>
        </div>

        <div className="p-3.5 bg-slate-900 border border-slate-800 rounded-lg space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="flex items-center gap-1.5">
              <FolderLock className="w-3.5 h-3.5 text-amber-400" />
              <span>Isolated Binaries</span>
            </span>
          </div>
          <div className="text-xl font-bold font-mono text-amber-400 tabular-nums">
            {vaultMetrics.activeCount} <span className="text-xs font-sans font-normal text-slate-400">in vault</span>
          </div>
          <div className="text-[11px] text-slate-400">
            Renamed with <code className="font-mono text-amber-300">.tsquarantine</code>
          </div>
        </div>

        <div className="p-3.5 bg-slate-900 border border-slate-800 rounded-lg space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-emerald-400" />
              <span>ACL Permissions</span>
            </span>
          </div>
          <div className="text-xl font-bold font-mono text-emerald-400 tracking-tight">
            Execute Revoked
          </div>
          <div className="text-[11px] text-slate-400">
            <code className="font-mono text-emerald-300">icacls /deny Everyone:(X)</code>
          </div>
        </div>

        <div className="p-3.5 bg-slate-900 border border-slate-800 rounded-lg space-y-1">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5 text-cyan-400" />
              <span>Retention Window</span>
            </span>
          </div>
          <div className="text-xl font-bold font-mono text-white tabular-nums">
            30 Days TTL
          </div>
          <div className="text-[11px] text-slate-400">
            Auto-purge with 1-click restore
          </div>
        </div>
      </div>

      {/* Search & Status Filters */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 p-2 bg-slate-900 border border-slate-800 rounded-lg">
        <div className="flex items-center gap-1">
          <button
            onClick={() => setStatusTab('ALL')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
              statusTab === 'ALL'
                ? 'bg-slate-800 text-white shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            All Manifest ({logs.length})
          </button>
          <button
            onClick={() => setStatusTab('QUARANTINED')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
              statusTab === 'QUARANTINED'
                ? 'bg-amber-950/70 text-amber-300 border border-amber-800 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            In Vault ({vaultMetrics.activeCount})
          </button>
          <button
            onClick={() => setStatusTab('RESTORED')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
              statusTab === 'RESTORED'
                ? 'bg-emerald-950/70 text-emerald-300 border border-emerald-800 shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Restored ({vaultMetrics.restoredCount})
          </button>
        </div>

        <div className="relative min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={filterSearch}
            onChange={e => setFilterSearch(e.target.value)}
            placeholder="Filter process, path, hash..."
            className="w-full pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-md text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {logs.length === 0 ? (
        <div className="p-12 text-center bg-slate-900 border border-slate-800 rounded-lg">
          <FolderLock className="w-9 h-9 text-slate-600 mx-auto mb-2" />
          <h3 className="text-sm font-semibold text-slate-300">Quarantine Vault is Empty</h3>
          <p className="text-xs text-slate-400 max-w-md mx-auto mt-1">
            When unknown or malicious processes are terminated, their executables are safely relocated here, renamed with <code className="font-mono text-cyan-400">.tsquarantine</code>, and stripped of execution rights.
          </p>
        </div>
      ) : (
        <div className="bg-slate-900 border border-slate-800 rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead className="bg-slate-950 text-slate-400 font-mono text-[11px] border-b border-slate-800">
                <tr>
                  <th className="py-2.5 px-3">Status / Expiry</th>
                  <th className="py-2.5 px-3">Process &amp; Origin</th>
                  <th className="py-2.5 px-3">Quarantine Vault Location</th>
                  <th className="py-2.5 px-3">SHA-256 Hash</th>
                  <th className="py-2.5 px-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {filteredLogs.map(log => {
                  const isRestored = log.status === 'RESTORED';
                  return (
                    <tr key={log.id} className="hover:bg-slate-800/40 font-mono">
                      {/* Status & Expiry */}
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          {isRestored ? (
                            <span className="px-2 py-0.5 text-[10px] font-sans font-medium rounded bg-emerald-950/70 border border-emerald-800 text-emerald-300 flex items-center gap-1">
                              <CheckCircle className="w-2.5 h-2.5" />
                              <span>RESTORED</span>
                            </span>
                          ) : (
                            <span className="px-2 py-0.5 text-[10px] font-sans font-medium rounded bg-amber-950/70 border border-amber-800 text-amber-300 flex items-center gap-1">
                              <Lock className="w-2.5 h-2.5" />
                              <span>VAULT LOCKED</span>
                            </span>
                          )}
                        </div>
                        <div className="text-[10px] text-slate-500 mt-1 flex items-center gap-1">
                          <Clock className="w-2.5 h-2.5" />
                          <span>{calculateDaysRemaining(log.expiresAt)}</span>
                        </div>
                      </td>

                      {/* Process & Origin */}
                      <td className="py-2.5 px-3">
                        <div className="font-semibold text-white flex items-center gap-1.5">
                          <span>{log.processName}</span>
                          <span className="text-[10px] text-cyan-400 font-normal">PID {log.pid}</span>
                        </div>
                        <div className="text-[10px] text-slate-400 max-w-xs truncate" title={log.path}>
                          {log.path}
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5 max-w-xs truncate" title={log.reason}>
                          {log.reason}
                        </div>
                      </td>

                      {/* Vault Path */}
                      <td className="py-2.5 px-3">
                        <div className="text-slate-300 max-w-xs truncate font-mono text-[11px]" title={log.vaultPath}>
                          {log.vaultPath || 'C:\\ProgramData\\TaskSentinel\\Vault\\' + log.processName + '.tsquarantine'}
                        </div>
                        <div className="flex items-center gap-2 text-[10px] text-slate-400 mt-0.5">
                          <span className="text-emerald-400 font-sans">ACL: Deny Execute</span>
                          <span>·</span>
                          <span>{((log.fileSizeBytes || 240000) / 1024).toFixed(0)} KB</span>
                        </div>
                      </td>

                      {/* SHA-256 */}
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="flex items-center gap-1">
                          <span className="text-slate-400 font-mono text-[10px]">
                            {log.sha256 ? `${log.sha256.substring(0, 12)}...` : 'e3b0c442...'}
                          </span>
                          {log.sha256 && (
                            <button
                              onClick={() => handleCopyHash(log.sha256!)}
                              className="p-1 hover:text-white text-slate-500 rounded"
                              title="Copy SHA-256 Hash"
                            >
                              {copiedHash === log.sha256 ? (
                                <Check className="w-3 h-3 text-emerald-400" />
                              ) : (
                                <Copy className="w-3 h-3" />
                              )}
                            </button>
                          )}
                        </div>
                      </td>

                      {/* Actions */}
                      <td className="py-2.5 px-3 text-right whitespace-nowrap">
                        <div className="flex items-center justify-end gap-1.5">
                          {isRestored ? (
                            <span className="text-[11px] text-slate-500 italic">Reinstated</span>
                          ) : (
                            <button
                              onClick={() => onRestore(log)}
                              className="px-2.5 py-1 text-[11px] font-sans font-medium text-cyan-300 hover:text-white bg-slate-800 hover:bg-slate-700 rounded transition-colors inline-flex items-center gap-1"
                              title="Restore binary to original path and remove execution block"
                            >
                              <RotateCcw className="w-3 h-3" />
                              <span>Restore</span>
                            </button>
                          )}

                          {onPurge && !isRestored && (
                            <button
                              onClick={() => onPurge(log)}
                              className="p-1.5 text-slate-400 hover:text-rose-400 hover:bg-rose-950/40 rounded transition-colors"
                              title="Permanently purge file from vault"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
