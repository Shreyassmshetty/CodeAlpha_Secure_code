import { jsPDF } from 'jspdf';
import type { ScanReport } from '../types/security';

export function downloadJsonReport(report: ScanReport, filename = 'securecode-security-report.json'): void {
  const jsonText = JSON.stringify(report, null, 2);
  const blob = new Blob([jsonText], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function downloadTextFile(content: string, filename: string): void {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function downloadPdfReport(report: ScanReport, filename = 'securecode-security-report.pdf'): void {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 44;
  const maxWidth = pageWidth - margin * 2;
  let y = 52;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageHeight - 48) {
      doc.addPage();
      y = 52;
    }
  };

  const writeWrapped = (text: string, fontSize: number, style: 'normal' | 'bold' = 'normal', color: [number, number, number] = [30, 41, 59], lineGap = 1.35) => {
    doc.setFont('helvetica', style);
    doc.setFontSize(fontSize);
    doc.setTextColor(color[0], color[1], color[2]);
    const lines = doc.splitTextToSize(text, maxWidth) as string[];
    const step = fontSize * lineGap;
    for (const line of lines) {
      ensureSpace(step + 4);
      doc.text(line, margin, y);
      y += step;
    }
  };

  // Header
  writeWrapped('SecureCode – Automated Secure Coding Review Report', 17, 'bold', [15, 23, 42]);
  y += 4;
  writeWrapped(`Generated: ${new Date(report.report_metadata.generated_at).toLocaleString()}`, 9.5, 'normal', [100, 116, 139]);
  y += 6;
  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y, pageWidth - margin, y);
  y += 16;

  // Executive Summary
  writeWrapped('Executive Summary', 13, 'bold', [15, 23, 42]);
  y += 4;
  const s = report.summary;
  const c = s.severity_counts;
  writeWrapped(
    `Files Scanned: ${s.total_files_scanned}   |   Total Findings: ${s.total_vulnerabilities}   |   Approximate Security Score: ${s.score} / 100 (${s.rating})`,
    10,
    'bold',
    [30, 58, 138]
  );
  y += 2;
  writeWrapped(
    `Severity Breakdown — Critical: ${c.critical}   ·   High: ${c.high}   ·   Medium: ${c.medium}   ·   Low: ${c.low}`,
    10,
    'normal',
    [51, 65, 85]
  );
  y += 6;
  writeWrapped(`Disclaimer: ${s.disclaimer}`, 8.5, 'normal', [100, 116, 139]);
  y += 12;

  // Tool Engine Status
  writeWrapped('Static Analysis Engines', 12, 'bold', [15, 23, 42]);
  y += 4;
  const engines = [report.tools.ast_engine, report.tools.bandit, report.tools.semgrep];
  for (const eng of engines) {
    writeWrapped(
      `${eng.name} [${eng.status.toUpperCase()}]: ${eng.message}`,
      9,
      'normal',
      [51, 65, 85]
    );
    y += 2;
  }
  y += 10;

  // Detailed Findings
  writeWrapped('Detailed Security Findings', 13, 'bold', [15, 23, 42]);
  y += 6;

  if (report.findings.length === 0) {
    writeWrapped('No static analysis findings were identified in the scanned files. Manual review is still recommended.', 10, 'normal', [22, 163, 74]);
  } else {
    for (const f of report.findings) {
      ensureSpace(120);
      doc.setDrawColor(226, 232, 240);
      doc.line(margin, y, pageWidth - margin, y);
      y += 14;

      const sevColor: [number, number, number] =
        f.severity === 'Critical'
          ? [190, 18, 60]
          : f.severity === 'High'
            ? [194, 65, 12]
            : f.severity === 'Medium'
              ? [161, 98, 7]
              : [3, 105, 161];

      writeWrapped(
        `${f.id} [${f.severity.toUpperCase()}] ${f.vulnerability_name}`,
        11,
        'bold',
        sevColor
      );
      writeWrapped(
        `File: ${f.file_name} · Line ${f.line_number} · Category: ${f.category} · Engine: ${f.tool} (${f.rule_id})`,
        8.5,
        'normal',
        [100, 116, 139]
      );
      y += 4;

      writeWrapped(`Vulnerable Line: ${f.vulnerable_line || f.before_code}`, 8.5, 'bold', [15, 23, 42]);
      y += 3;
      writeWrapped(`Explanation: ${f.explanation}`, 9, 'normal', [51, 65, 85]);
      y += 2;
      writeWrapped(`Potential Security Impact: ${f.security_impact}`, 9, 'normal', [51, 65, 85]);
      y += 2;
      writeWrapped(`Recommended Solution: ${f.recommended_solution}`, 9, 'normal', [21, 128, 61]);
      y += 3;

      doc.setFont('courier', 'normal');
      doc.setFontSize(8);
      doc.setTextColor(30, 41, 59);
      const codeLines = doc.splitTextToSize(`Secure Example:\n${f.after_code}`, maxWidth - 12) as string[];
      for (const cl of codeLines) {
        ensureSpace(12);
        doc.text(cl, margin + 8, y);
        y += 11;
      }
      y += 8;
    }
  }

  doc.save(filename);
}
