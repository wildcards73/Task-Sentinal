import React from 'react';
import { Shield, Radio, Terminal, FileText, Settings, ShieldAlert, PlusCircle, LayoutDashboard, AppWindow, FolderLock } from 'lucide-react';

export type ActiveTab = 'monitor' | 'baseline' | 'policy' | 'quarantine' | 'powershell';
export type ViewMode = 'widget' | 'full';

interface TopBarProps {
  activeTab: ActiveTab;
  setActiveTab: (tab: ActiveTab) => void;
  viewMode: ViewMode;
  onToggleViewMode: () => void;
  unknownCount: number;
  onOpenIngest: () => void;
  onSimulateIntrusion: () => void;
  onSyncLivePC: () => void;
  isLiveSyncing: boolean;
  onToggleLiveSync: () => void;
  isRefreshingLive: boolean;
}

export const TopBar: React.FC<TopBarProps> = ({
  activeTab,
  setActiveTab,
  viewMode,
  onToggleViewMode,
  unknownCount,
  onOpenIngest,
  onSimulateIntrusion,
  onSyncLivePC,
  isLiveSyncing,
  onToggleLiveSync,
  isRefreshingLive,
}) => {
  return (
    <header className="flex items-center justify-between gap-8 px-6 py-3.5 bg-slate-900 border-b border-slate-800 text-slate-100">
      {/* Zone 1: Brand Wordmark (Single text element with icon) */}
      <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
        <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
          <Shield className="w-4 h-4" />
        </div>
        <span className="text-base font-bold tracking-tight text-white">
          TaskSentinel
        </span>
      </div>

      {/* Zone 2: Navigation Links (single line, no wrapping) */}
      <nav className="hidden lg:flex items-center gap-6 text-sm font-medium text-slate-400">
        <button
          onClick={() => setActiveTab('monitor')}
          className={`flex items-center gap-2 transition-colors whitespace-nowrap shrink-0 ${
            activeTab === 'monitor' ? 'text-cyan-400 font-semibold' : 'hover:text-slate-200'
          }`}
        >
          <Radio className="w-4 h-4" />
          <span>Active Processes</span>
          {unknownCount > 0 && (
            <span className="text-xs font-mono font-bold text-amber-400 bg-amber-400/10 px-1.5 py-0.5 rounded">
              {unknownCount}
            </span>
          )}
        </button>

        <button
          onClick={() => setActiveTab('baseline')}
          className={`flex items-center gap-2 transition-colors whitespace-nowrap shrink-0 ${
            activeTab === 'baseline' ? 'text-cyan-400 font-semibold' : 'hover:text-slate-200'
          }`}
        >
          <ShieldAlert className="w-4 h-4" />
          <span>Microsoft Baseline</span>
        </button>

        <button
          onClick={() => setActiveTab('policy')}
          className={`flex items-center gap-2 transition-colors whitespace-nowrap shrink-0 ${
            activeTab === 'policy' ? 'text-cyan-400 font-semibold' : 'hover:text-slate-200'
          }`}
        >
          <Settings className="w-4 h-4" />
          <span>Termination Policy</span>
        </button>

        <button
          onClick={() => setActiveTab('quarantine')}
          className={`flex items-center gap-2 transition-colors whitespace-nowrap shrink-0 ${
            activeTab === 'quarantine' ? 'text-cyan-400 font-semibold' : 'hover:text-slate-200'
          }`}
        >
          <FolderLock className="w-4 h-4 text-emerald-400" />
          <span>Quarantine Vault</span>
        </button>

        <button
          onClick={() => setActiveTab('powershell')}
          className={`flex items-center gap-2 transition-colors whitespace-nowrap shrink-0 ${
            activeTab === 'powershell' ? 'text-cyan-400 font-semibold' : 'hover:text-slate-200'
          }`}
        >
          <Terminal className="w-4 h-4" />
          <span>Windows Watchdog Script</span>
        </button>
      </nav>

      {/* Zone 3: Primary Action & Controls */}
      <div className="flex items-center gap-2.5 shrink-0">
        <button
          onClick={onSyncLivePC}
          disabled={isRefreshingLive}
          title="Fetch real running processes directly from your PC Task Manager via local Node engine"
          className="px-3 py-1.5 text-xs font-semibold text-emerald-300 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/30 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
        >
          <Radio className={`w-3.5 h-3.5 text-emerald-400 ${isRefreshingLive ? 'animate-spin' : ''}`} />
          <span>{isRefreshingLive ? 'Reading PC...' : 'Read PC Task Manager'}</span>
        </button>

        <button
          onClick={onToggleViewMode}
          className={`px-3 py-1.5 text-xs font-medium rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0 border ${
            viewMode === 'widget'
              ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
              : 'bg-slate-800 text-slate-300 border-slate-700 hover:text-white'
          }`}
          title={viewMode === 'widget' ? 'Switch to Full Console Mode' : 'Switch to Desktop Widget Mode'}
        >
          {viewMode === 'widget' ? <LayoutDashboard className="w-3.5 h-3.5" /> : <AppWindow className="w-3.5 h-3.5" />}
          <span>{viewMode === 'widget' ? 'Full Suite' : 'Widget Mode'}</span>
        </button>

        <button
          onClick={onSimulateIntrusion}
          title="Simulate a rogue or masquerading process spawning in background"
          className="px-3 py-1.5 text-xs font-medium text-amber-300 bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
        >
          <PlusCircle className="w-3.5 h-3.5" />
          <span>Simulate Spawn</span>
        </button>
      </div>
    </header>
  );
};
