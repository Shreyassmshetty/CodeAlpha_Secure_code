/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useEffect, useState } from 'react';
import {
  Code2,
  Download,
  FolderGit2,
  GitCompareArrows,
  LayoutDashboard,
  Menu,
  Play,
  Shield,
  X,
} from 'lucide-react';
import { BeforeAfterCompare } from './components/BeforeAfterCompare';
import { DashboardFindings } from './components/DashboardFindings';
import { DeliverablesView } from './components/DeliverablesView';
import { ExportReportsView } from './components/ExportReportsView';
import { ScannerWorkspace } from './components/ScannerWorkspace';
import type {
  ActiveView,
  ScanReport,
  ToolAvailabilityMap,
  UploadedPythonFile,
} from './types/security';

const NAV_ITEMS: Array<{ id: ActiveView; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: 'scanner', label: 'Code Scanner', icon: Code2 },
  { id: 'dashboard', label: 'Dashboard & Findings', icon: LayoutDashboard },
  { id: 'compare', label: 'Before & After', icon: GitCompareArrows },
  { id: 'export', label: 'Export Reports', icon: Download },
  { id: 'deliverables', label: 'Flask Deliverables', icon: FolderGit2 },
];

const VIEW_BREADCRUMB: Record<ActiveView, string> = {
  scanner: 'Code Scanner',
  dashboard: 'Dashboard & Findings',
  compare: 'Before & After Comparison',
  export: 'Export Reports',
  deliverables: 'Flask Deliverables',
};

export default function App() {
  const [activeView, setActiveView] = useState<ActiveView>('scanner');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [editorFilename, setEditorFilename] = useState('vulnerable_app.py');
  const [editorCode, setEditorCode] = useState('');
  const [uploadedFiles, setUploadedFiles] = useState<UploadedPythonFile[]>([]);
  const [toolsAvailability, setToolsAvailability] = useState<ToolAvailabilityMap | null>(null);

  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);

  useEffect(() => {
    let mounted = true;

    // Fetch live static analysis tool availability
    fetch('/api/tools')
      .then((res) => res.json())
      .then((data) => {
        if (mounted && data?.ast_engine) {
          setToolsAvailability(data);
        }
      })
      .catch(() => {
        // Keep null if offline
      });

    // Preload the sample vulnerable Python app so the user can test immediately
    fetch('/api/sample')
      .then((res) => res.json())
      .then((data) => {
        if (mounted && typeof data?.content === 'string') {
          setEditorFilename(data.filename || 'vulnerable_app.py');
          setEditorCode(data.content);
        }
      })
      .catch(() => {
        // Ignore if unavailable
      });

    return () => {
      mounted = false;
    };
  }, []);

  const handleLoadSample = async () => {
    setScanError(null);
    try {
      const res = await fetch('/api/sample');
      const data = await res.json();
      if (data?.content) {
        setEditorFilename(data.filename || 'vulnerable_app.py');
        setEditorCode(data.content);
      }
    } catch {
      setScanError('Unable to load the sample vulnerable Python file.');
    }
  };

  const handleRunScan = async () => {
    setScanError(null);

    const payloadFiles: Array<{ filename: string; content: string }> = uploadedFiles.map((f) => ({
      filename: f.filename,
      content: f.content,
    }));

    if (editorCode.trim().length > 0) {
      const trimmedName = editorFilename.trim() || 'snippet.py';
      const normalizedName = trimmedName.endsWith('.py') ? trimmedName : `${trimmedName}.py`;
      payloadFiles.push({ filename: normalizedName, content: editorCode });
    }

    if (payloadFiles.length === 0) {
      setActiveView('scanner');
      setScanError('Paste Python code or upload at least one .py file before running a scan.');
      return;
    }

    setIsScanning(true);
    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ files: payloadFiles }),
      });
      const data = await res.json();
      if (!res.ok) {
        setScanError(data?.error || 'Static analysis scan failed.');
        setActiveView('scanner');
        return;
      }

      setReport(data as ScanReport);
      setSelectedFindingId(data.findings?.[0]?.id ?? null);
      setActiveView('dashboard');
    } catch {
      setScanError('Network error while contacting the static analysis service.');
      setActiveView('scanner');
    } finally {
      setIsScanning(false);
    }
  };

  const handleOpenComparison = (findingId: string) => {
    setSelectedFindingId(findingId);
    setActiveView('compare');
  };

  const totalTargets = uploadedFiles.length + (editorCode.trim().length > 0 ? 1 : 0);

  return (
    <div className="min-h-screen bg-[#0B0F17] text-slate-100 flex">
      {/* Mobile Sidebar Overlay */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      {/* Sidebar Navigation (252px desktop) */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-[252px] shrink-0 border-r border-slate-800/90 bg-[#0D131F] flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        {/* Single-line Brand Wordmark */}
        <div className="flex h-16 items-center justify-between border-b border-slate-800/90 px-5">
          <button
            type="button"
            onClick={() => {
              setActiveView('scanner');
              setMobileNavOpen(false);
            }}
            className="flex items-center gap-2.5 text-left whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Shield className="h-5 w-5 text-blue-500 shrink-0" />
            <span className="font-display text-base font-bold tracking-tight text-slate-100">
              SecureCode
            </span>
          </button>

          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Close navigation"
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav aria-label="Primary navigation" className="flex-1 px-3 py-5 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeView === item.id;
            const findingCount = item.id === 'dashboard' && report ? report.summary.total_vulnerabilities : null;

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveView(item.id);
                  setMobileNavOpen(false);
                }}
                className={`w-full flex items-center justify-between gap-2 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  isActive
                    ? 'bg-[#161F2E] text-slate-100'
                    : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
                }`}
              >
                <span className="flex items-center gap-3 min-w-0">
                  <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-blue-400' : 'text-slate-500'}`} />
                  <span className="truncate">{item.label}</span>
                </span>
                {findingCount !== null && (
                  <span className="font-mono text-xs text-slate-400 tabular-nums">
                    {findingCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Quiet Internship Attribution Footer */}
        <div className="border-t border-slate-800/80 px-5 py-4 text-xs text-slate-500 space-y-1">
          <div className="font-medium text-slate-400">CodeAlpha Internship</div>
          <div>Python Static Security Review</div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Contextual Breadcrumb (left) + 1 Primary Action (right) */}
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between gap-8 border-b border-slate-800/90 bg-[#0B0F17]/95 backdrop-blur px-5 lg:px-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="rounded-md p-2 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 whitespace-nowrap shrink-0">SecureCode</span>
              <span className="text-slate-600" aria-hidden="true">/</span>
              <span className="font-medium text-slate-100 truncate">
                {VIEW_BREADCRUMB[activeView]}
              </span>
            </div>
          </div>

          <div className="flex items-center shrink-0">
            <button
              type="button"
              onClick={handleRunScan}
              disabled={isScanning || totalTargets === 0}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5 fill-current" />
              {isScanning ? 'Scanning...' : 'Run Security Scan'}
            </button>
          </div>
        </header>

        {/* Main Viewport */}
        <main className="flex-1 mx-auto w-full max-w-[1360px] px-5 py-7 lg:px-8">
          {activeView === 'scanner' && (
            <ScannerWorkspace
              editorFilename={editorFilename}
              editorCode={editorCode}
              uploadedFiles={uploadedFiles}
              toolsAvailability={toolsAvailability}
              isScanning={isScanning}
              scanError={scanError}
              onEditorFilenameChange={setEditorFilename}
              onEditorCodeChange={setEditorCode}
              onAddUploadedFiles={(files) => setUploadedFiles((prev) => [...prev, ...files])}
              onRemoveUploadedFile={(id) =>
                setUploadedFiles((prev) => prev.filter((item) => item.id !== id))
              }
              onClearAll={() => {
                setEditorCode('');
                setUploadedFiles([]);
                setScanError(null);
              }}
              onLoadSample={handleLoadSample}
              onRunScan={handleRunScan}
            />
          )}

          {activeView === 'dashboard' && (
            <DashboardFindings
              report={report}
              selectedFindingId={selectedFindingId}
              onSelectFinding={setSelectedFindingId}
              onOpenComparison={handleOpenComparison}
              onGoToScanner={() => setActiveView('scanner')}
            />
          )}

          {activeView === 'compare' && (
            <BeforeAfterCompare
              report={report}
              selectedFindingId={selectedFindingId}
              onSelectFinding={setSelectedFindingId}
              onGoToScanner={() => setActiveView('scanner')}
            />
          )}

          {activeView === 'export' && (
            <ExportReportsView report={report} onGoToScanner={() => setActiveView('scanner')} />
          )}

          {activeView === 'deliverables' && <DeliverablesView />}
        </main>
      </div>
    </div>
  );
}
