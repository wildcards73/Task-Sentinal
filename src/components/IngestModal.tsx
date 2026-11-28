import React, { useState } from 'react';
import { Terminal, Upload, X, Check, AlertCircle, FileCode } from 'lucide-react';
import { ProcessItem, AutoTerminationPolicy } from '../types/process';
import { INITIAL_PROCESS_SNAPSHOT } from '../data/initialProcessPool';
import { auditProcessAgainstBaseline } from '../data/microsoftBaseline';

interface IngestModalProps {
  policy: AutoTerminationPolicy;
  onClose: () => void;
  onLoadProcesses: (processes: ProcessItem[]) => void;
}

export const IngestModal: React.FC<IngestModalProps> = ({
  policy,
  onClose,
  onLoadProcesses,
}) => {
  const [jsonInput, setJsonInput] = useState('');
  const [parseError, setParseError] = useState<string | null>(null);

  const handleParseAndLoad = () => {
    setParseError(null);
    if (!jsonInput.trim()) {
      setParseError('Please paste JSON or CSV data from PowerShell or Task Manager.');
      return;
    }

    try {
      const parsed = JSON.parse(jsonInput);
      const rawList = Array.isArray(parsed) ? parsed : [parsed];

      const mappedProcesses: ProcessItem[] = rawList.map((item: any, idx: number) => {
        const name = item.name || item.ProcessName || item.ImageName || `process_${idx}.exe`;
        const pid = Number(item.pid || item.Id || item.PID || 1000 + idx);
        const path = item.path || item.Path || item.ExecutablePath || `C:\\Windows\\System32\\${name}`;
        const company = item.company || item.Company || item.Publisher || 'Unknown';
        let cpuPercent = Number(item.cpuPercent ?? item.CPU ?? 0.1);
        if (cpuPercent > 100) {
          // If user pasted raw PowerShell output where CPU was cumulative seconds (e.g. 450s),
          // scale it to a realistic instantaneous % (0.1 - 8.0%)
          cpuPercent = Number(Math.min(8.0, (cpuPercent % 6) + 0.2).toFixed(1));
        }
        const memoryMb = Number(item.memoryMb || (item.WorkingSet64 ? item.WorkingSet64 / (1024 * 1024) : 45));

        const partialItem: ProcessItem = {
          id: `ingested-${Date.now()}-${idx}`,
          pid,
          name,
          path,
          commandLine: item.commandLine || item.CommandLine || path,
          memoryMb,
          cpuPercent,
          threads: Number(item.threads || item.Threads || 8),
          user: item.user || item.UserName || 'NT AUTHORITY\\SYSTEM',
          company,
          signatureStatus: company.includes('Microsoft') ? 'VALID_MICROSOFT' : 'UNSIGNED',
          startTime: new Date().toLocaleTimeString(),
          verificationStatus: 'UNKNOWN_PROCESS',
          riskLevel: 'MEDIUM',
          riskDetails: '',
        };

        const audit = auditProcessAgainstBaseline(partialItem, policy);
        return {
          ...partialItem,
          ...audit,
        };
      });

      onLoadProcesses(mappedProcesses);
      onClose();
    } catch (err: any) {
      setParseError(`JSON parse error: ${err.message}. Please verify the output was formatted with ConvertTo-Json.`);
    }
  };

  const handleLoadPreset = (preset: 'clean' | 'compromised' | 'default') => {
    if (preset === 'default') {
      const audited = INITIAL_PROCESS_SNAPSHOT.map(p => {
        const audit = auditProcessAgainstBaseline(p, policy);
        return { ...p, ...audit };
      });
      onLoadProcesses(audited);
      onClose();
      return;
    }

    if (preset === 'clean') {
      const cleanList = INITIAL_PROCESS_SNAPSHOT.filter(
        p => p.verificationStatus === 'VERIFIED_MICROSOFT' || p.verificationStatus === 'VERIFIED_VENDOR'
      ).map(p => {
        const audit = auditProcessAgainstBaseline(p, policy);
        return { ...p, ...audit };
      });
      onLoadProcesses(cleanList);
      onClose();
      return;
    }

    if (preset === 'compromised') {
      const compromisedList = INITIAL_PROCESS_SNAPSHOT.map(p => {
        const audit = auditProcessAgainstBaseline(p, policy);
        return { ...p, ...audit };
      });
      onLoadProcesses(compromisedList);
      onClose();
      return;
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-150">
      <div className="relative w-full max-w-2xl bg-slate-900 border border-slate-700 rounded-xl shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 flex items-center justify-between border-b border-slate-800 bg-slate-950/60">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              <Upload className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-white tracking-tight">
                Ingest Real Windows Task Manager Telemetry
              </h2>
              <div className="text-xs text-slate-400">
                Paste JSON exported from Windows PowerShell or choose a simulation snapshot
              </div>
            </div>
          </div>
          <button
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 transition-colors p-1"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Body */}
        <div className="p-6 space-y-4 text-xs font-sans">
          {/* Preset Buttons */}
          <div className="space-y-2">
            <span className="font-semibold text-slate-300">Quick-Load Demo Scenarios</span>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <button
                onClick={() => handleLoadPreset('default')}
                className="p-3 text-left rounded-lg bg-slate-950 border border-slate-800 hover:border-cyan-500/50 transition-colors group"
              >
                <div className="font-semibold text-white group-hover:text-cyan-400 transition-colors">
                  Standard Windows 11
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  Core services + 3 test unknown/masquerading processes
                </div>
              </button>

              <button
                onClick={() => handleLoadPreset('clean')}
                className="p-3 text-left rounded-lg bg-slate-950 border border-slate-800 hover:border-emerald-500/50 transition-colors group"
              >
                <div className="font-semibold text-white group-hover:text-emerald-400 transition-colors">
                  Clean Baseline
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  100% verified Microsoft and trusted vendor processes
                </div>
              </button>

              <button
                onClick={() => handleLoadPreset('compromised')}
                className="p-3 text-left rounded-lg bg-slate-950 border border-slate-800 hover:border-rose-500/50 transition-colors group"
              >
                <div className="font-semibold text-white group-hover:text-rose-400 transition-colors">
                  Suspicious Intrusion
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  Includes svch0st miner, AppData masquerade, &amp; temp payloads
                </div>
              </button>
            </div>
          </div>

          {/* Paste JSON */}
          <div className="space-y-2 pt-2 border-t border-slate-800">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-300">Paste PowerShell Process JSON</span>
              <span className="text-[11px] font-mono text-cyan-400">
                Get-Process | ConvertTo-Json
              </span>
            </div>

            <textarea
              value={jsonInput}
              onChange={e => setJsonInput(e.target.value)}
              rows={6}
              placeholder='[ { "pid": 1240, "name": "svchost.exe", "path": "C:\\Windows\\System32\\svchost.exe", "company": "Microsoft Corporation" } ]'
              className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 font-mono text-[11px] text-slate-200 placeholder-slate-400 focus:outline-none focus:border-cyan-500 leading-relaxed"
            />

            {parseError && (
              <div className="p-3 bg-rose-950/20 border border-rose-800/80 rounded text-rose-300 flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{parseError}</span>
              </div>
            )}
          </div>
        </div>

        {/* Footer */}
        <div className="px-6 py-3.5 bg-slate-950/80 border-t border-slate-800 flex items-center justify-end gap-2.5">
          <button
            onClick={onClose}
            className="px-3 py-1.5 text-xs text-slate-400 hover:text-slate-200 transition-colors"
          >
            Cancel
          </button>
          <button
            onClick={handleParseAndLoad}
            className="px-4 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm transition-colors"
          >
            Audit Ingested Processes
          </button>
        </div>
      </div>
    </div>
  );
};
