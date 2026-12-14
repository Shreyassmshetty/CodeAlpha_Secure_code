import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Download,
  FileText,
  Info,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { Finding, ScanReport, SeverityLevel } from '../types/security';
import { downloadJsonReport, downloadPdfReport } from '../utils/reportExport';

interface DashboardFindingsProps {
  report: ScanReport | null;
  selectedFindingId: string | null;
  onSelectFinding: (findingId: string) => void;
  onOpenComparison: (findingId: string) => void;
  onGoToScanner: () => void;
}

const SEVERITY_TEXT_COLOR: Record<SeverityLevel, string> = {
  Critical: 'text-rose-400',
  High: 'text-orange-400',
  Medium: 'text-amber-400',
  Low: 'text-sky-400',
};

const SEVERITY_FILTERS: Array<'All' | SeverityLevel> = ['All', 'Critical', 'High', 'Medium', 'Low'];

export function DashboardFindings({
  report,
  selectedFindingId,
  onSelectFinding,
  onOpenComparison,
  onGoToScanner,
}: DashboardFindingsProps) {
  const [severityFilter, setSeverityFilter] = useState<'All' | SeverityLevel>('All');
  const [categoryFilter, setCategoryFilter] = useState<string>('All');
  const [searchQuery, setSearchQuery] = useState('');

  const categories = useMemo(() => {
    if (!report) return [];
    const set = new Set(report.findings.map((f) => f.category));
    return Array.from(set).sort();
  }, [report]);

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    const q = searchQuery.trim().toLowerCase();
    return report.findings.filter((f) => {
      if (severityFilter !== 'All' && f.severity !== severityFilter) return false;
      if (categoryFilter !== 'All' && f.category !== categoryFilter) return false;
      if (q) {
        const hay = `${f.id} ${f.vulnerability_name} ${f.category} ${f.file_name} ${f.rule_id} ${f.vulnerable_line}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report, severityFilter, categoryFilter, searchQuery]);

  const activeFinding: Finding | null = useMemo(() => {
    if (!report || report.findings.length === 0) return null;
    return (
      filteredFindings.find((f) => f.id === selectedFindingId) ||
      report.findings.find((f) => f.id === selectedFindingId) ||
      filteredFindings[0] ||
      report.findings[0]
    );
  }, [report, filteredFindings, selectedFindingId]);

  if (!report) {
    return (
      <div className="rounded-xl border border-slate-800/90 bg-[#111827] p-12 text-center">
        <ShieldAlert className="mx-auto h-10 w-10 text-slate-500" />
        <h2 className="mt-4 text-lg font-semibold text-slate-100">No Security Scan Run Yet</h2>
        <p className="mx-auto mt-2 max-w-md text-sm text-slate-400">
          Paste Python code or upload <code className="font-mono text-slate-300">.py</code> files in the Scanner workspace to inspect vulnerabilities, view severity statistics, and generate security reports.
        </p>
        <button
          type="button"
          onClick={onGoToScanner}
          className="mt-6 inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-blue-500 whitespace-nowrap shrink-0 cursor-pointer"
        >
          Open Scanner Workspace
          <ArrowRight className="h-4 w-4" />
        </button>
      </div>
    );
  }

  const { summary, tools, parse_errors: parseErrors } = report;
  const counts = summary.severity_counts;

  const scoreColor =
    summary.score >= 85 && counts.critical === 0
      ? 'text-emerald-400'
      : summary.score >= 60 && counts.critical === 0
        ? 'text-amber-400'
        : 'text-rose-400';

  return (
    <div className="space-y-6">
      {/* Header Row */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Security Dashboard &amp; Findings
          </h1>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span>Scanned {new Date(report.report_metadata.generated_at).toLocaleString()}</span>
            <span aria-hidden="true">·</span>
            <span>All results require manual security verification</span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => downloadJsonReport(report)}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700/80 bg-[#161F2E] px-4 py-2 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="h-4 w-4 text-slate-400" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={() => downloadPdfReport(report)}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700/80 bg-[#161F2E] px-4 py-2 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileText className="h-4 w-4 text-blue-400" />
            Export PDF
          </button>
        </div>
      </div>

      {/* Parse errors if any */}
      {parseErrors.length > 0 && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-950/25 px-4 py-3 text-sm text-amber-200">
          <div className="flex items-center gap-2 font-medium">
            <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0" />
            Python Syntax Parse Notice
          </div>
          <ul className="mt-1.5 list-disc pl-6 text-xs text-amber-300/90 space-y-1">
            {parseErrors.map((err, i) => (
              <li key={i}>{err}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Unified KPI Strip (Single elevation, flat dividers, tabular numerals) */}
      <section className="rounded-xl border border-slate-800/90 bg-[#111827] overflow-hidden">
        <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-7 divide-y sm:divide-y-0 sm:divide-x divide-slate-800/80">
          <div className="p-5">
            <div className="text-xs text-slate-400">Files Scanned</div>
            <div className="mt-2 font-mono text-2xl font-semibold text-slate-100 tabular-nums">
              {summary.total_files_scanned}
            </div>
          </div>

          <div className="p-5">
            <div className="text-xs text-slate-400">Total Findings</div>
            <div className="mt-2 font-mono text-2xl font-semibold text-slate-100 tabular-nums">
              {summary.total_vulnerabilities}
            </div>
          </div>

          <div className="p-5">
            <div className="text-xs text-rose-400 font-medium">Critical</div>
            <div className="mt-2 font-mono text-2xl font-semibold text-rose-400 tabular-nums">
              {counts.critical}
            </div>
          </div>

          <div className="p-5">
            <div className="text-xs text-orange-400 font-medium">High</div>
            <div className="mt-2 font-mono text-2xl font-semibold text-orange-400 tabular-nums">
              {counts.high}
            </div>
          </div>

          <div className="p-5">
            <div className="text-xs text-amber-400 font-medium">Medium</div>
            <div className="mt-2 font-mono text-2xl font-semibold text-amber-400 tabular-nums">
              {counts.medium}
            </div>
          </div>

          <div className="p-5">
            <div className="text-xs text-sky-400 font-medium">Low</div>
            <div className="mt-2 font-mono text-2xl font-semibold text-sky-400 tabular-nums">
              {counts.low}
            </div>
          </div>

          <div className="p-5 col-span-2 sm:col-span-4 xl:col-span-1 bg-[#161F2E]/60">
            <div className="text-xs text-slate-400">Approx. Security Score</div>
            <div className={`mt-2 font-mono text-2xl font-semibold tabular-nums ${scoreColor}`}>
              {summary.score}
              <span className="text-sm font-normal text-slate-500"> / 100</span>
            </div>
            <div className="mt-1 text-xs text-slate-400">{summary.rating}</div>
          </div>
        </div>

        {/* Explicit Security Score Disclaimer & Engine Execution Summary */}
        <div className="border-t border-slate-800/80 bg-[#0D131F] px-5 py-3.5 flex flex-col gap-3">
          <div className="flex items-start gap-2.5 text-xs text-slate-400 leading-relaxed">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-blue-400" />
            <p>{summary.disclaimer}</p>
          </div>

          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-slate-800/60 pt-3 text-xs">
            {([tools.ast_engine, tools.bandit, tools.semgrep] as const).map((eng) => (
              <div key={eng.name} className="flex items-center gap-2">
                <span className="font-medium text-slate-200">{eng.name}:</span>
                <span
                  className={
                    eng.executed
                      ? 'text-emerald-400 font-medium'
                      : 'text-amber-400 font-medium'
                  }
                >
                  {eng.executed
                    ? `Executed (${eng.findings_count ?? 0} findings)`
                    : `Not installed — run "${eng.install_command}" locally`}
                </span>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Filter & Search Bar */}
      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
        <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-[#111827] p-1">
          {SEVERITY_FILTERS.map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSeverityFilter(sev)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                severityFilter === sev
                  ? 'bg-blue-600 text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <select
            aria-label="Filter by category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="rounded-lg border border-slate-800 bg-[#111827] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
          >
            <option value="All">All Categories</option>
            {categories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>

          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search findings, files, rules..."
              className="w-64 rounded-lg border border-slate-800 bg-[#111827] py-2 pl-9 pr-3 text-xs text-slate-200 placeholder:text-slate-500 focus:border-blue-500 focus:outline-none"
            />
          </div>
        </div>
      </div>

      {/* Findings Table + Detail Inspector */}
      {report.findings.length === 0 ? (
        <div className="rounded-xl border border-slate-800/90 bg-[#111827] p-10 text-center">
          <ShieldCheck className="mx-auto h-9 w-9 text-emerald-400" />
          <h3 className="mt-3 text-base font-semibold text-slate-100">
            No Static Vulnerabilities Detected
          </h3>
          <p className="mx-auto mt-1.5 max-w-lg text-sm text-slate-400">
            The active static analysis rules did not match any known vulnerable patterns in the scanned files. Remember that static analysis is one layer of defense—continue performing manual review and testing.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-start">
          {/* Findings Table (7 cols) */}
          <div className="xl:col-span-7 rounded-xl border border-slate-800/90 bg-[#111827] overflow-hidden">
            <div className="flex items-center justify-between border-b border-slate-800/90 px-5 py-3.5">
              <h2 className="text-sm font-semibold text-slate-100">Security Findings Table</h2>
              <span className="font-mono text-xs text-slate-400 tabular-nums">
                Showing {filteredFindings.length} of {report.findings.length}
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800/80 bg-[#0D131F] text-xs font-medium text-slate-400">
                    <th className="px-4 py-3">ID</th>
                    <th className="px-4 py-3">Severity</th>
                    <th className="px-4 py-3">Vulnerability</th>
                    <th className="px-4 py-3">Location</th>
                    <th className="px-4 py-3 text-right">Engine</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-xs">
                  {filteredFindings.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                        No findings match your active filter criteria.
                      </td>
                    </tr>
                  ) : (
                    filteredFindings.map((finding) => {
                      const isSelected = activeFinding?.id === finding.id;
                      return (
                        <tr
                          key={finding.id}
                          onClick={() => onSelectFinding(finding.id)}
                          className={`cursor-pointer transition-colors ${
                            isSelected ? 'bg-blue-950/35' : 'hover:bg-slate-800/40'
                          }`}
                        >
                          <td className="px-4 py-3 font-mono text-slate-400 tabular-nums whitespace-nowrap">
                            {finding.id}
                          </td>
                          <td className={`px-4 py-3 font-semibold whitespace-nowrap ${SEVERITY_TEXT_COLOR[finding.severity]}`}>
                            {finding.severity}
                          </td>
                          <td className="px-4 py-3">
                            <div className="font-medium text-slate-100">{finding.vulnerability_name}</div>
                            <div className="mt-0.5 text-slate-500">{finding.category}</div>
                          </td>
                          <td className="px-4 py-3 font-mono text-slate-300 tabular-nums whitespace-nowrap">
                            {finding.file_name}:{finding.line_number}
                          </td>
                          <td className="px-4 py-3 text-right text-slate-400 whitespace-nowrap">
                            {finding.tool}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Detail Inspector (5 cols) */}
          {activeFinding && (
            <div className="xl:col-span-5 rounded-xl border border-slate-800/90 bg-[#111827] overflow-hidden">
              <div className="border-b border-slate-800/90 px-5 py-4">
                <div className="flex items-center gap-2 text-xs text-slate-400 font-mono">
                  <span>{activeFinding.id}</span>
                  <span aria-hidden="true">·</span>
                  <span className={`font-semibold ${SEVERITY_TEXT_COLOR[activeFinding.severity]}`}>
                    {activeFinding.severity}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{activeFinding.rule_id}</span>
                </div>
                <h3 className="mt-1.5 text-base font-semibold text-slate-100">
                  {activeFinding.vulnerability_name}
                </h3>
                <div className="mt-1 text-xs text-slate-400 font-mono tabular-nums">
                  {activeFinding.file_name} · Line {activeFinding.line_number} · {activeFinding.tool}
                </div>
              </div>

              <div className="divide-y divide-slate-800/80 text-sm">
                {/* Vulnerable Code Snippet */}
                <div className="p-5">
                  <div className="text-xs font-semibold text-slate-300 mb-2">
                    Vulnerable Code Snippet
                  </div>
                  <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-[#0B0F17] p-3.5 font-mono text-xs leading-relaxed text-rose-200">
                    {activeFinding.code_snippet}
                  </pre>
                </div>

                {/* Explanation & Impact */}
                <div className="p-5 space-y-4">
                  <div>
                    <div className="text-xs font-semibold text-slate-300">Explanation</div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">
                      {activeFinding.explanation}
                    </p>
                  </div>
                  <div>
                    <div className="text-xs font-semibold text-slate-300">Potential Security Impact</div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">
                      {activeFinding.security_impact}
                    </p>
                  </div>
                  <div>
                    <div className="text-xs font-semibold text-slate-300">Recommended Solution</div>
                    <p className="mt-1 text-xs leading-relaxed text-slate-300">
                      {activeFinding.recommended_solution}
                    </p>
                  </div>
                </div>

                {/* Secure Code Example */}
                <div className="p-5">
                  <div className="flex items-center justify-between mb-2">
                    <div className="text-xs font-semibold text-emerald-400">Secure Code Example</div>
                    <button
                      type="button"
                      onClick={() => onOpenComparison(activeFinding.id)}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-400 hover:text-blue-300 transition-colors cursor-pointer"
                    >
                      Compare Before &amp; After
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                  <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-[#0B0F17] p-3.5 font-mono text-xs leading-relaxed text-emerald-200">
                    {activeFinding.after_code}
                  </pre>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
