import React, { useState, useEffect } from 'react';
import {
  Sparkles,
  Globe,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  X,
  Power,
  CheckCircle,
  RefreshCw,
  ExternalLink,
  Search,
  BookOpen
} from 'lucide-react';
import { ProcessItem, GeminiProcessAnalysis } from '../types/process';

interface WebSearchResult {
  processName: string;
  searchedAt: string;
  summary: string;
  citations: Array<{ title: string; url: string }>;
  webSearchQueries: string[];
  externalLinks: {
    virusTotal: string;
    bleepingComputer: string;
    fileNet: string;
    microsoftCommunity: string;
    googleSearch: string;
  };
  source: string;
}

interface GeminiThreatModalProps {
  process: ProcessItem | null;
  initialTab?: 'audit' | 'websearch';
  onClose: () => void;
  onTerminate: (item: ProcessItem) => void;
  onWhitelist: (item: ProcessItem) => void;
}

export const GeminiThreatModal: React.FC<GeminiThreatModalProps> = ({
  process: item,
  initialTab = 'audit',
  onClose,
  onTerminate,
  onWhitelist,
}) => {
  const [activeTab, setActiveTab] = useState<'audit' | 'websearch'>(initialTab);

  // Baseline / Gemini analysis state
  const [loading, setLoading] = useState(false);
  const [analysis, setAnalysis] = useState<GeminiProcessAnalysis | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Web search state
  const [webLoading, setWebLoading] = useState(false);
  const [webResult, setWebResult] = useState<WebSearchResult | null>(null);
  const [webError, setWebError] = useState<string | null>(null);

  // Fetch threat audit on process open
  useEffect(() => {
    if (!item) {
      setAnalysis(null);
      setWebResult(null);
      setError(null);
      setWebError(null);
      return;
    }

    let isMounted = true;
    setLoading(true);
    setError(null);

    fetch('/api/analyze-process', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        processName: item.name,
        path: item.path,
        commandLine: item.commandLine,
        company: item.company,
        signatureStatus: item.signatureStatus,
        pid: item.pid,
        parentName: item.parentName,
        cpuPercent: item.cpuPercent,
        memoryMb: item.memoryMb,
      }),
    })
      .then(res => {
        if (!res.ok) throw new Error(`Server returned status ${res.status}`);
        return res.json();
      })
      .then(data => {
        if (isMounted) {
          setAnalysis(data);
          setLoading(false);
        }
      })
      .catch(err => {
        if (isMounted) {
          console.error('Threat analysis error:', err);
          setError(err.message || 'Could not analyze process');
          setLoading(false);
        }
      });

    return () => {
      isMounted = false;
    };
  }, [item]);

  // Execute or trigger Web Search
  const fetchWebSearch = () => {
    if (!item) return;
    setWebLoading(true);
    setWebError(null);

    fetch('/api/web-search-process', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        processName: item.name,
        path: item.path,
        company: item.company,
        pid: item.pid,
      }),
    })
      .then(res => {
        if (!res.ok) throw new Error(`Search request failed with status ${res.status}`);
        return res.json();
      })
      .then(data => {
        setWebResult(data);
        setWebLoading(false);
      })
      .catch(err => {
        console.error('Web search error:', err);
        setWebError(err.message || 'Could not complete web search');
        setWebLoading(false);
      });
  };

  // If user switches to websearch tab and no result yet, auto-fetch
  useEffect(() => {
    if (activeTab === 'websearch' && !webResult && !webLoading && item) {
      fetchWebSearch();
    }
  }, [activeTab, item, webResult, webLoading]);

  if (!item) return null;

  const getRiskScoreColor = (score: number) => {
    if (score >= 75) return 'text-rose-400 bg-rose-500/10 border-rose-500/30';
    if (score >= 40) return 'text-amber-400 bg-amber-500/10 border-amber-500/30';
    return 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30';
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-150">
      <div className="relative w-full max-w-2xl bg-slate-900 border border-slate-700 rounded-xl shadow-2xl overflow-hidden max-h-[90vh] flex flex-col">
        {/* Header */}
        <div className="px-6 py-4 flex items-center justify-between border-b border-slate-800 bg-slate-950/70">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400">
              {activeTab === 'audit' ? <Sparkles className="w-4 h-4" /> : <Globe className="w-4 h-4" />}
            </div>
            <div>
              <h2 className="text-base font-semibold text-white tracking-tight">
                Process Intelligence &amp; Lookup
              </h2>
              <div className="text-xs text-slate-400 font-mono">
                {item.name} · PID {item.pid}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Tab Switcher */}
            <div className="flex items-center gap-1 p-1 bg-slate-950 rounded-lg border border-slate-800 text-xs">
              <button
                onClick={() => setActiveTab('audit')}
                className={`px-3 py-1 rounded font-medium transition-colors flex items-center gap-1.5 ${
                  activeTab === 'audit'
                    ? 'bg-slate-800 text-white shadow-sm'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
                <span>Threat Audit</span>
              </button>

              <button
                onClick={() => setActiveTab('websearch')}
                className={`px-3 py-1 rounded font-medium transition-colors flex items-center gap-1.5 ${
                  activeTab === 'websearch'
                    ? 'bg-slate-800 text-white shadow-sm'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Globe className="w-3.5 h-3.5 text-emerald-400" />
                <span>Web &amp; Community Search</span>
              </button>
            </div>

            <button
              onClick={onClose}
              className="text-slate-400 hover:text-slate-200 transition-colors p-1"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Modal Body */}
        <div className="p-6 space-y-4 overflow-y-auto flex-1 text-xs">
          {/* TAB 1: Baseline Threat Audit */}
          {activeTab === 'audit' && (
            <>
              {loading && (
                <div className="py-16 text-center space-y-3">
                  <RefreshCw className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
                  <div className="text-sm font-semibold text-slate-200">
                    Auditing against Microsoft Learn Windows Internals &amp; WDAC...
                  </div>
                  <p className="text-xs text-slate-400 max-w-sm mx-auto">
                    Comparing binary signatures, expected parent hierarchies, and canonical filesystem paths.
                  </p>
                </div>
              )}

              {error && (
                <div className="p-4 bg-rose-950/20 border border-rose-800/80 rounded-lg text-xs text-rose-300 space-y-2">
                  <div className="font-semibold flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4" />
                    <span>AI Threat Inspection Unavailable</span>
                  </div>
                  <p>{error}</p>
                </div>
              )}

              {!loading && analysis && (
                <div className="space-y-4 font-sans">
                  {/* Verdict Banner */}
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-4 bg-slate-950 border border-slate-800 rounded-lg">
                    <div>
                      <div className="text-slate-400 text-[11px] uppercase tracking-wider font-semibold">
                        Verdict
                      </div>
                      <div className="text-base font-bold text-white mt-0.5 flex items-center gap-2">
                        <span>{analysis.classification}</span>
                        {analysis.isMasquerading && (
                          <span className="text-xs font-mono font-medium text-rose-400 bg-rose-500/10 px-2 py-0.5 rounded border border-rose-500/20">
                            Masquerade Impersonation
                          </span>
                        )}
                      </div>
                      <p className="text-slate-300 mt-1 text-xs max-w-md">{analysis.summary}</p>
                    </div>

                    <div className={`p-3 rounded-lg border text-center shrink-0 ${getRiskScoreColor(analysis.riskScore)}`}>
                      <div className="text-2xl font-bold font-mono tabular-nums leading-none">
                        {analysis.riskScore}
                      </div>
                      <div className="text-[10px] uppercase font-mono tracking-wider mt-1">
                        Risk / 100
                      </div>
                    </div>
                  </div>

                  {/* Threat Details */}
                  {analysis.threatDetails && analysis.threatDetails.length > 0 && (
                    <div className="p-3.5 bg-slate-950 border border-slate-800 rounded-lg space-y-2">
                      <span className="font-semibold text-slate-200">Identified Risk Indicators</span>
                      <ul className="space-y-1 text-slate-300 list-disc list-inside">
                        {analysis.threatDetails.map((td, i) => (
                          <li key={i}>{td}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* MITRE ATT&CK Matrix */}
                  {analysis.mitreAttAndCkTechniques && analysis.mitreAttAndCkTechniques.length > 0 && (
                    <div className="p-3.5 bg-slate-950 border border-slate-800 rounded-lg space-y-2">
                      <span className="font-semibold text-slate-200">MITRE ATT&amp;CK Mapping</span>
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {analysis.mitreAttAndCkTechniques.map((tech, i) => (
                          <span
                            key={i}
                            className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-slate-300 font-mono text-[11px]"
                          >
                            {tech}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Microsoft Documentation Notes */}
                  <div className="p-3.5 bg-slate-950 border border-slate-800 rounded-lg space-y-1.5">
                    <span className="font-semibold text-slate-200">Microsoft Documentation Notes</span>
                    <p className="text-slate-300 leading-relaxed">
                      {analysis.microsoftDocumentationNotes}
                    </p>
                  </div>
                </div>
              )}
            </>
          )}

          {/* TAB 2: Live Web Search & Community Feedback */}
          {activeTab === 'websearch' && (
            <div className="space-y-4 font-sans">
              {webLoading && (
                <div className="py-16 text-center space-y-3">
                  <RefreshCw className="w-8 h-8 text-emerald-400 animate-spin mx-auto" />
                  <div className="text-sm font-semibold text-slate-200">
                    Searching VirusTotal, BleepingComputer, &amp; Microsoft Forums...
                  </div>
                  <p className="text-xs text-slate-400 max-w-sm mx-auto">
                    Live Google Search grounding is querying security repositories for feedback on <code className="text-cyan-300">{item.name}</code>.
                  </p>
                </div>
              )}

              {webError && (
                <div className="p-4 bg-rose-950/20 border border-rose-800/80 rounded-lg text-xs text-rose-300 space-y-2">
                  <div className="font-semibold flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4" />
                    <span>Web Search Failed</span>
                  </div>
                  <p>{webError}</p>
                </div>
              )}

              {!webLoading && webResult && (
                <div className="space-y-4">
                  {/* Summary Callout */}
                  <div className="p-4 bg-slate-950 border border-slate-800 rounded-lg space-y-2">
                    <div className="flex items-center justify-between text-[11px] text-slate-400 border-b border-slate-800/80 pb-2">
                      <span className="font-semibold text-white flex items-center gap-1.5">
                        <Globe className="w-3.5 h-3.5 text-emerald-400" />
                        <span>Security Community &amp; Threat Database Intelligence</span>
                      </span>
                      <span className="font-mono">Searched at {webResult.searchedAt}</span>
                    </div>

                    <div className="text-slate-200 text-xs leading-relaxed whitespace-pre-wrap">
                      {webResult.summary}
                    </div>
                  </div>

                  {/* Web Citations & Sources */}
                  {webResult.citations && webResult.citations.length > 0 && (
                    <div className="p-3.5 bg-slate-950 border border-slate-800 rounded-lg space-y-2">
                      <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                        <BookOpen className="w-3.5 h-3.5 text-cyan-400" />
                        <span>Live Web Citations &amp; Grounded Sources</span>
                      </span>

                      <div className="space-y-1.5 pt-1">
                        {webResult.citations.map((c, i) => (
                          <a
                            key={i}
                            href={c.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="flex items-center justify-between p-2 rounded bg-slate-900 border border-slate-800 hover:border-cyan-500/50 hover:bg-slate-800/60 transition-colors text-slate-300 group"
                          >
                            <span className="truncate group-hover:text-cyan-300 transition-colors font-medium">
                              {c.title}
                            </span>
                            <ExternalLink className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400 shrink-0 ml-2" />
                          </a>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* 1-Click External Lookup Threat Portals */}
                  <div className="p-3.5 bg-slate-950 border border-slate-800 rounded-lg space-y-2.5">
                    <span className="font-semibold text-slate-200">Direct External Threat Portals</span>
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                      <a
                        href={webResult.externalLinks.virusTotal}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="p-2.5 rounded bg-slate-900 border border-slate-800 hover:border-cyan-500 hover:bg-slate-800 text-center transition-colors group"
                      >
                        <div className="font-semibold text-white group-hover:text-cyan-300 transition-colors">
                          VirusTotal
                        </div>
                        <div className="text-[10px] text-slate-400 mt-0.5">Antivirus Engines</div>
                      </a>

                      <a
                        href={webResult.externalLinks.bleepingComputer}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="p-2.5 rounded bg-slate-900 border border-slate-800 hover:border-amber-500 hover:bg-slate-800 text-center transition-colors group"
                      >
                        <div className="font-semibold text-white group-hover:text-amber-300 transition-colors">
                          BleepingComputer
                        </div>
                        <div className="text-[10px] text-slate-400 mt-0.5">Startup Database</div>
                      </a>

                      <a
                        href={webResult.externalLinks.fileNet}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="p-2.5 rounded bg-slate-900 border border-slate-800 hover:border-emerald-500 hover:bg-slate-800 text-center transition-colors group"
                      >
                        <div className="font-semibold text-white group-hover:text-emerald-300 transition-colors">
                          File.net
                        </div>
                        <div className="text-[10px] text-slate-400 mt-0.5">Process Encyclopedia</div>
                      </a>

                      <a
                        href={webResult.externalLinks.microsoftCommunity}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="p-2.5 rounded bg-slate-900 border border-slate-800 hover:border-blue-500 hover:bg-slate-800 text-center transition-colors group"
                      >
                        <div className="font-semibold text-white group-hover:text-blue-300 transition-colors">
                          Microsoft Learn
                        </div>
                        <div className="text-[10px] text-slate-400 mt-0.5">Official Knowledge</div>
                      </a>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Footer Actions */}
        <div className="px-6 py-3.5 bg-slate-950/80 border-t border-slate-800 flex items-center justify-between">
          <button
            onClick={onClose}
            className="px-3 py-1.5 text-xs text-slate-400 hover:text-slate-200 transition-colors"
          >
            Close
          </button>

          <div className="flex items-center gap-2">
            <button
              onClick={() => {
                onWhitelist(item);
                onClose();
              }}
              className="px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors flex items-center gap-1.5"
            >
              <CheckCircle className="w-3.5 h-3.5 text-emerald-400" />
              <span>Trust &amp; Whitelist</span>
            </button>

            <button
              onClick={() => {
                onTerminate(item);
                onClose();
              }}
              className="px-4 py-1.5 text-xs font-semibold text-white bg-rose-600 hover:bg-rose-500 rounded-lg shadow-sm transition-colors flex items-center gap-1.5"
            >
              <Power className="w-3.5 h-3.5" />
              <span>Terminate Process</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
