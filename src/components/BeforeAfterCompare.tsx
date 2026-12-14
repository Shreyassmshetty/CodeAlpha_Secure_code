import React, { useMemo, useState } from 'react';
import { ArrowRight, Check, Copy, GitCompareArrows } from 'lucide-react';
import type { Finding, ScanReport, SeverityLevel } from '../types/security';

interface BeforeAfterCompareProps {
  report: ScanReport | null;
  selectedFindingId: string | null;
  onSelectFinding: (id: string) => void;
  onGoToScanner: () => void;
}

const SEVERITY_TEXT_COLOR: Record<SeverityLevel, string> = {
  Critical: 'text-rose-400',
  High: 'text-orange-400',
  Medium: 'text-amber-400',
  Low: 'text-sky-400',
};

export function BeforeAfterCompare({
  report,
  selectedFindingId,
  onSelectFinding,
  onGoToScanner,
}: BeforeAfterCompareProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const activeFinding: Finding | null = useMemo(() => {
    if (!report || report.findings.length === 0) return null;
    return report.findings.find((f) => f.id === selectedFindingId) || report.findings[0];
  }, [report, selectedFindingId]);

  const handleCopy = (key: string, text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  if (!report || report.findings.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800/90 bg-[#111827] p-12 text-center">
        <GitCompareArrows className="mx-auto h-10 w-10 text-slate-500" />
        <h2 className="mt-4 text-lg font-semibold text-slate-100">No Remediation Comparisons Available</h2>
        <p className="mx-auto mt-2 max-w-md text-sm text-slate-400">
          Run a static security scan on Python source code (or load the sample vulnerable application) to inspect side-by-side vulnerable vs. secure code refactorings.
        </p>
        <button
          type="button"
          onClick={onGoToScanner}
          className="mt-6 inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
        >
          Go to Scanner
          <ArrowRight className="h-4 w-4" />
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
          Before &amp; After Code Comparison
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Side-by-side secure coding remediation examples showing the detected vulnerable pattern, the hardened replacement, and why the change closes the risk.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-start">
        {/* Finding Selector List */}
        <div className="xl:col-span-4 rounded-xl border border-slate-800/90 bg-[#111827] overflow-hidden">
          <div className="border-b border-slate-800/90 px-4 py-3 flex items-center justify-between">
            <h2 className="text-xs font-semibold text-slate-200">Detected Findings</h2>
            <span className="font-mono text-xs text-slate-400 tabular-nums">
              {report.findings.length} total
            </span>
          </div>
          <ul className="max-h-[620px] overflow-y-auto divide-y divide-slate-800/70">
            {report.findings.map((finding) => {
              const isSelected = activeFinding?.id === finding.id;
              return (
                <li key={finding.id}>
                  <button
                    type="button"
                    onClick={() => onSelectFinding(finding.id)}
                    className={`w-full px-4 py-3 text-left transition-colors cursor-pointer ${
                      isSelected ? 'bg-blue-950/40' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-slate-400 tabular-nums">{finding.id}</span>
                      <span className={`font-semibold ${SEVERITY_TEXT_COLOR[finding.severity]}`}>
                        {finding.severity}
                      </span>
                    </div>
                    <div className="mt-1 text-xs font-medium text-slate-100 line-clamp-1">
                      {finding.vulnerability_name}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-500 tabular-nums">
                      {finding.file_name} · Line {finding.line_number}
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>

        {/* Comparison Workbench */}
        {activeFinding && (
          <div className="xl:col-span-8 space-y-6">
            <div className="rounded-xl border border-slate-800/90 bg-[#111827] overflow-hidden">
              <div className="border-b border-slate-800/90 px-6 py-4">
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
                  <span>{activeFinding.id}</span>
                  <span aria-hidden="true">·</span>
                  <span className={`font-semibold ${SEVERITY_TEXT_COLOR[activeFinding.severity]}`}>
                    {activeFinding.severity}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{activeFinding.category}</span>
                  <span aria-hidden="true">·</span>
                  <span>
                    {activeFinding.file_name} : Line {activeFinding.line_number}
                  </span>
                </div>
                <h2 className="mt-1.5 text-lg font-semibold text-slate-100">
                  {activeFinding.vulnerability_name}
                </h2>
              </div>

              {/* Side-by-side Before / After Code */}
              <div className="grid grid-cols-1 lg:grid-cols-2 divide-y lg:divide-y-0 lg:divide-x divide-slate-800/90">
                {/* Before */}
                <div className="flex flex-col">
                  <div className="flex items-center justify-between border-b border-slate-800/80 bg-[#0D131F] px-5 py-2.5">
                    <span className="text-xs font-semibold text-rose-400">
                      Before — Vulnerable Code
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopy('before', activeFinding.before_code)}
                      className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-200 cursor-pointer"
                    >
                      {copiedKey === 'before' ? (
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
                  </div>
                  <pre className="flex-1 overflow-x-auto bg-[#0B0F17] p-5 font-mono text-xs leading-6 text-rose-200">
                    {activeFinding.before_code}
                  </pre>
                  <div className="border-t border-slate-800/70 bg-[#0D131F]/60 px-5 py-3">
                    <div className="text-[11px] font-medium text-slate-400 mb-1.5">
                      Detected Source Context
                    </div>
                    <pre className="overflow-x-auto font-mono text-[11px] leading-5 text-slate-400">
                      {activeFinding.code_snippet}
                    </pre>
                  </div>
                </div>

                {/* After */}
                <div className="flex flex-col">
                  <div className="flex items-center justify-between border-b border-slate-800/80 bg-[#0D131F] px-5 py-2.5">
                    <span className="text-xs font-semibold text-emerald-400">
                      After — Corrected Secure Code
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopy('after', activeFinding.after_code)}
                      className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-200 cursor-pointer"
                    >
                      {copiedKey === 'after' ? (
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
                  </div>
                  <pre className="flex-1 overflow-x-auto bg-[#0B0F17] p-5 font-mono text-xs leading-6 text-emerald-200">
                    {activeFinding.after_code}
                  </pre>
                </div>
              </div>

              {/* Explanation of Changes */}
              <div className="border-t border-slate-800/90 p-6 grid grid-cols-1 md:grid-cols-3 gap-6 bg-[#111827]">
                <div>
                  <h3 className="text-xs font-semibold text-slate-200">Explanation of Changes</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                    {activeFinding.change_explanation}
                  </p>
                </div>
                <div>
                  <h3 className="text-xs font-semibold text-slate-200">Root Cause</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                    {activeFinding.explanation}
                  </p>
                </div>
                <div>
                  <h3 className="text-xs font-semibold text-slate-200">Risk Mitigated</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                    {activeFinding.security_impact}
                  </p>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
