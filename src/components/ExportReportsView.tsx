import React from 'react';
import { ArrowRight, Download, FileJson, FileText, ShieldCheck } from 'lucide-react';
import type { ScanReport } from '../types/security';
import { downloadJsonReport, downloadPdfReport } from '../utils/reportExport';

interface ExportReportsViewProps {
  report: ScanReport | null;
  onGoToScanner: () => void;
}

export function ExportReportsView({ report, onGoToScanner }: ExportReportsViewProps) {
  if (!report) {
    return (
      <div className="rounded-xl border border-slate-800/90 bg-[#111827] p-12 text-center">
        <FileText className="mx-auto h-10 w-10 text-slate-500" />
        <h2 className="mt-4 text-lg font-semibold text-slate-100">No Report Ready to Export</h2>
        <p className="mx-auto mt-2 max-w-md text-sm text-slate-400">
          Complete a static security scan first to export your findings in downloadable JSON and formatted PDF formats.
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
          Export Security Reports
        </h1>
        <p className="mt-1 text-sm text-slate-400">
          Download structured static analysis findings for internship submission, CI archiving, or remediation tracking.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
        {/* PDF Export */}
        <div className="rounded-xl border border-slate-800/90 bg-[#111827] p-6 flex flex-col justify-between gap-5">
          <div>
            <div className="flex items-center gap-2.5">
              <FileText className="h-5 w-5 text-blue-400" />
              <h2 className="text-base font-semibold text-slate-100">PDF Audit Report</h2>
            </div>
            <p className="mt-2 text-sm text-slate-400 leading-relaxed">
              Multi-page printable document including executive summary, severity breakdown, approximate score disclaimer, tool execution status, and detailed remediation examples for every finding.
            </p>
            <div className="mt-3 text-xs font-mono text-slate-500 tabular-nums">
              {report.summary.total_files_scanned} file(s) · {report.summary.total_vulnerabilities} finding(s) · Format: A4 PDF
            </div>
          </div>

          <button
            type="button"
            onClick={() => downloadPdfReport(report)}
            className="inline-flex w-fit items-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="h-4 w-4" />
            Download PDF Report
          </button>
        </div>

        {/* JSON Export */}
        <div className="rounded-xl border border-slate-800/90 bg-[#111827] p-6 flex flex-col justify-between gap-5">
          <div>
            <div className="flex items-center gap-2.5">
              <FileJson className="h-5 w-5 text-emerald-400" />
              <h2 className="text-base font-semibold text-slate-100">Structured JSON Report</h2>
            </div>
            <p className="mt-2 text-sm text-slate-400 leading-relaxed">
              Machine-readable JSON containing exact rule IDs, file locations, line numbers, code snippets, Before/After examples, tool status metadata, and severity counts.
            </p>
            <div className="mt-3 text-xs font-mono text-slate-500 tabular-nums">
              {(new Blob([JSON.stringify(report, null, 2)]).size / 1024).toFixed(1)} KB · UTF-8 JSON
            </div>
          </div>

          <button
            type="button"
            onClick={() => downloadJsonReport(report)}
            className="inline-flex w-fit items-center gap-2 rounded-lg border border-slate-700 bg-[#161F2E] px-5 py-2.5 text-sm font-semibold text-slate-100 transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="h-4 w-4" />
            Download JSON Report
          </button>
        </div>
      </div>

      {/* Live JSON Preview */}
      <div className="rounded-xl border border-slate-800/90 bg-[#111827] overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-800/90 px-5 py-3.5">
          <h2 className="text-sm font-semibold text-slate-100">JSON Report Preview</h2>
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            <span>Generated from real static analysis</span>
          </div>
        </div>
        <pre className="max-h-[420px] overflow-auto bg-[#0B0F17] p-5 font-mono text-xs leading-5 text-slate-300">
          {JSON.stringify(report, null, 2)}
        </pre>
      </div>
    </div>
  );
}
