import React, { useState, useMemo } from 'react';
import { ShieldCheck, Search, Info, ExternalLink, ShieldAlert, CheckCircle, Plus } from 'lucide-react';
import { MICROSOFT_KNOWN_BASELINES, TRUSTED_VENDOR_SIGNERS } from '../data/microsoftBaseline';
import { MicrosoftKnownBinary } from '../types/process';

interface BaselineViewerProps {
  onAddCustomBinary?: (binary: MicrosoftKnownBinary) => void;
}

export const BaselineViewer: React.FC<BaselineViewerProps> = () => {
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [activeTab, setActiveTab] = useState<'microsoft' | 'vendors'>('microsoft');

  const baselineList = useMemo(() => {
    return Object.values(MICROSOFT_KNOWN_BASELINES).filter(item => {
      if (categoryFilter !== 'ALL' && item.category !== categoryFilter) return false;
      if (!search) return true;
      const q = search.toLowerCase();
      return (
        item.name.toLowerCase().includes(q) ||
        item.description.toLowerCase().includes(q) ||
        item.canonicalPaths.some(p => p.toLowerCase().includes(q))
      );
    });
  }, [categoryFilter, search]);

  const vendorList = useMemo(() => {
    return Object.entries(TRUSTED_VENDOR_SIGNERS).filter(([vendor, info]) => {
      if (!search) return true;
      const q = search.toLowerCase();
      return vendor.toLowerCase().includes(q) || info.company.toLowerCase().includes(q) || info.category.toLowerCase().includes(q);
    });
  }, [search]);

  return (
    <div className="space-y-6 max-w-5xl">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-bold text-white tracking-tight">Microsoft Known-Good Baseline Catalog</h2>
          <p className="text-xs text-slate-400 mt-1">
            Official Windows system binary catalog derived from Microsoft Learn Windows Internals, Sysinternals, and WDAC policies.
          </p>
        </div>

        {/* Catalog Tab toggle */}
        <div className="flex items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg">
          <button
            onClick={() => setActiveTab('microsoft')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              activeTab === 'microsoft'
                ? 'bg-slate-800 text-white shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Microsoft Core ({Object.keys(MICROSOFT_KNOWN_BASELINES).length})
          </button>
          <button
            onClick={() => setActiveTab('vendors')}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
              activeTab === 'vendors'
                ? 'bg-slate-800 text-white shadow-sm'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Trusted 3rd Parties ({Object.keys(TRUSTED_VENDOR_SIGNERS).length})
          </button>
        </div>
      </div>

      {/* Search & Categories Bar */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 p-2 bg-slate-900 border border-slate-800 rounded-lg">
        {activeTab === 'microsoft' ? (
          <div className="flex items-center gap-1 overflow-x-auto pb-1 sm:pb-0">
            {['ALL', 'KERNEL_CORE', 'SUBSYSTEM', 'SYSTEM_SERVICE', 'SHELL_DESKTOP', 'SECURITY', 'UTILITY'].map(cat => (
              <button
                key={cat}
                onClick={() => setCategoryFilter(cat)}
                className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  categoryFilter === cat
                    ? 'bg-slate-800 text-white'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {cat.replace('_', ' ')}
              </button>
            ))}
          </div>
        ) : (
          <div className="text-xs text-slate-400 px-2">
            Recognized hardware vendors and approved software publishers
          </div>
        )}

        <div className="relative sm:w-64">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={e => setSearch(e.target.value)}
            placeholder="Search catalog by name or path..."
            className="w-full bg-slate-950 border border-slate-800 rounded-md pl-8 pr-3 py-1 text-xs text-slate-200 placeholder-slate-400 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Catalog Display */}
      {activeTab === 'microsoft' ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {baselineList.map(item => (
            <div
              key={item.name}
              className="p-4 bg-slate-900 border border-slate-800 rounded-lg space-y-2.5 font-mono text-xs"
            >
              <div className="flex items-center justify-between font-sans">
                <div className="flex items-center gap-2">
                  <span className="font-mono font-bold text-sm text-white">{item.name}</span>
                  {item.isProtectedCore ? (
                    <span className="text-[10px] text-emerald-400 border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 rounded font-mono">
                      Protected Core
                    </span>
                  ) : (
                    <span className="text-[10px] text-cyan-400 border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 rounded font-mono">
                      Service
                    </span>
                  )}
                </div>
                <span className="text-[10px] text-slate-400 font-sans">
                  {item.category}
                </span>
              </div>

              <p className="text-slate-300 font-sans text-xs leading-relaxed">
                {item.description}
              </p>

              <div className="pt-2 border-t border-slate-800/80 space-y-1 text-[11px]">
                <div className="flex items-start gap-2">
                  <span className="text-slate-400 shrink-0">Canonical Path:</span>
                  <span className="text-slate-300 break-all">{item.canonicalPaths.join(', ')}</span>
                </div>

                {item.allowedParentNames && (
                  <div className="flex items-center gap-2">
                    <span className="text-slate-400 shrink-0">Valid Parent:</span>
                    <span className="text-cyan-400">{item.allowedParentNames.join(' or ')}</span>
                  </div>
                )}

                <div className="flex items-center gap-2">
                  <span className="text-slate-400 shrink-0">Masquerade Severity:</span>
                  <span className={item.riskIfOutsideCanonicalPath === 'CRITICAL' ? 'text-rose-400 font-bold' : 'text-amber-400'}>
                    {item.riskIfOutsideCanonicalPath} (outside system path)
                  </span>
                </div>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {vendorList.map(([key, info]) => (
            <div key={key} className="p-3.5 bg-slate-900 border border-slate-800 rounded-lg space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-xs text-white">{info.company}</span>
                <ShieldCheck className="w-4 h-4 text-cyan-400" />
              </div>
              <div className="text-[11px] text-slate-400">{info.category}</div>
              <div className="text-[10px] font-mono text-slate-400 pt-1 border-t border-slate-800">
                Matched certificate keyword: {key}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
