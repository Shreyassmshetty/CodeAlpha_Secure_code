import React, { useEffect, useState } from 'react';
import { BookOpen, Check, Copy, Download, FileCode2, Terminal } from 'lucide-react';
import type { DeliverableFile } from '../types/security';
import { downloadTextFile } from '../utils/reportExport';

export function DeliverablesView() {
  const [deliverables, setDeliverables] = useState<DeliverableFile[]>([]);
  const [selectedId, setSelectedId] = useState<string>('flask-app');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetch('/api/deliverables')
      .then((res) => {
        if (!res.ok) throw new Error('Failed to load deliverables');
        return res.json();
      })
      .then((data) => {
        if (!active) return;
        setDeliverables(data.deliverables || []);
        setLoading(false);
      })
      .catch(() => {
        if (!active) return;
        setError('Unable to load project deliverables.');
        setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const selectedFile = deliverables.find((d) => d.id === selectedId) || deliverables[0] || null;

  const handleCopy = (id: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1800);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
          Flask Project Deliverables &amp; Documentation
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Complete CodeAlpha Cyber Security Internship package — Python AST analyzer, Flask backend, standalone frontend templates, requirements, sample vulnerable app, and local setup instructions.
        </p>
      </div>

      {/* How Vulnerability Detection Works + Local Setup */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-800/90 bg-[#111827] p-6">
          <div className="flex items-center gap-2 text-slate-100">
            <BookOpen className="h-4 w-4 text-blue-400" />
            <h2 className="text-sm font-semibold">How Vulnerability Detection Works</h2>
          </div>
          <ol className="mt-4 space-y-3 text-xs leading-relaxed text-slate-400 list-decimal pl-5">
            <li>
              <strong className="text-slate-200">File Validation &amp; Isolation:</strong> Incoming files are strictly validated for the <code className="font-mono text-slate-300">.py</code> extension, UTF-8 text encoding, binary null-byte rejection, and 100 KB size caps before being placed in an ephemeral temporary directory deleted immediately after scanning.
            </li>
            <li>
              <strong className="text-slate-200">Non-Executing Python AST Traversal:</strong> <code className="font-mono text-slate-300">ast_scanner.py</code> parses source text with <code className="font-mono text-slate-300">ast.parse()</code>—never executing target code—and inspects imports, variable assignments, dictionary literals, function calls, and exception handlers across all 10 security categories.
            </li>
            <li>
              <strong className="text-slate-200">Bandit &amp; Semgrep Integration:</strong> <code className="font-mono text-slate-300">tool_runner.py</code> checks system PATH for <code className="font-mono text-slate-300">bandit</code> and <code className="font-mono text-slate-300">semgrep</code>. When installed, both run safely with <code className="font-mono text-slate-300">shell=False</code> and merge real findings; when absent, installation instructions are shown without faking scans.
            </li>
            <li>
              <strong className="text-slate-200">Scoring &amp; Remediation Mapping:</strong> Every finding receives severity, exact line context, security impact, Before/After secure refactoring, and feeds an approximate project metric with a clear non-guarantee disclaimer.
            </li>
          </ol>
        </section>

        <section className="rounded-xl border border-slate-800/90 bg-[#111827] p-6">
          <div className="flex items-center gap-2 text-slate-100">
            <Terminal className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold">Running the Flask App Locally</h2>
          </div>
          <pre className="mt-4 overflow-x-auto rounded-lg border border-slate-800 bg-[#0B0F17] p-4 font-mono text-xs leading-6 text-slate-300">
{`# 1. Navigate into the Flask internship project
cd flask_project

# 2. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\\Scripts\\activate

# 3. Install Flask, Bandit, Semgrep, and ReportLab
pip install -r requirements.txt

# 4. Run SecureCode locally on http://127.0.0.1:5000
python3 app.py`}
          </pre>
        </section>
      </div>

      {/* Interactive File Explorer for All Deliverables */}
      <section className="rounded-xl border border-slate-800/90 bg-[#111827] overflow-hidden">
        <div className="border-b border-slate-800/90 px-5 py-3.5 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">Complete Project Files &amp; Purpose</h2>
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {deliverables.length} files included
          </span>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-slate-400">Loading project deliverables...</div>
        ) : error ? (
          <div className="p-8 text-center text-xs text-rose-400">{error}</div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-12">
            {/* File list */}
            <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-slate-800/90 max-h-[560px] overflow-y-auto divide-y divide-slate-800/70">
              {deliverables.map((file) => {
                const isSelected = selectedFile?.id === file.id;
                return (
                  <button
                    key={file.id}
                    type="button"
                    onClick={() => setSelectedId(file.id)}
                    className={`w-full px-4 py-3 text-left transition-colors cursor-pointer ${
                      isSelected ? 'bg-blue-950/40' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center gap-2 font-mono text-xs font-medium text-slate-100 truncate">
                      <FileCode2 className="h-3.5 w-3.5 text-slate-500 shrink-0" />
                      <span className="truncate">{file.label}</span>
                    </div>
                    <p className="mt-1 text-[11px] leading-relaxed text-slate-400 line-clamp-2">
                      {file.purpose}
                    </p>
                  </button>
                );
              })}
            </div>

            {/* Source Viewer */}
            {selectedFile && (
              <div className="lg:col-span-8 flex flex-col">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 bg-[#0D131F] px-5 py-3">
                  <div className="min-w-0">
                    <div className="font-mono text-xs font-semibold text-slate-100 truncate">
                      {selectedFile.label}
                    </div>
                    <div className="mt-0.5 text-xs text-slate-400">{selectedFile.purpose}</div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleCopy(selectedFile.id, selectedFile.content)}
                      className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#161F2E] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 cursor-pointer"
                    >
                      {copiedId === selectedFile.id ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          Copy
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        downloadTextFile(
                          selectedFile.content,
                          selectedFile.label.split('/').pop() || 'file.txt'
                        )
                      }
                      className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#161F2E] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 cursor-pointer"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Download
                    </button>
                  </div>
                </div>
                <pre className="max-h-[500px] overflow-auto bg-[#0B0F17] p-5 font-mono text-xs leading-6 text-slate-300">
                  {selectedFile.content}
                </pre>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
