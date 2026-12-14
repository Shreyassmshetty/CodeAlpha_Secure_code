import React, { useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  Code2,
  Copy,
  FileCode2,
  Play,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
} from 'lucide-react';
import type { ToolAvailabilityMap, UploadedPythonFile } from '../types/security';

interface ScannerWorkspaceProps {
  editorFilename: string;
  editorCode: string;
  uploadedFiles: UploadedPythonFile[];
  toolsAvailability: ToolAvailabilityMap | null;
  isScanning: boolean;
  scanError: string | null;
  onEditorFilenameChange: (name: string) => void;
  onEditorCodeChange: (code: string) => void;
  onAddUploadedFiles: (files: UploadedPythonFile[]) => void;
  onRemoveUploadedFile: (id: string) => void;
  onClearAll: () => void;
  onLoadSample: () => void;
  onRunScan: () => void;
}

const MAX_FILE_BYTES = 100 * 1024;
const MAX_FILES = 10;

export function ScannerWorkspace({
  editorFilename,
  editorCode,
  uploadedFiles,
  toolsAvailability,
  isScanning,
  scanError,
  onEditorFilenameChange,
  onEditorCodeChange,
  onAddUploadedFiles,
  onRemoveUploadedFile,
  onClearAll,
  onLoadSample,
  onRunScan,
}: ScannerWorkspaceProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const lineCount = Math.max(1, editorCode.split('\n').length);

  const processIncomingFiles = async (fileList: FileList | File[]) => {
    setUploadError(null);
    const incoming = Array.from(fileList);
    if (incoming.length === 0) return;

    if (uploadedFiles.length + incoming.length > MAX_FILES) {
      setUploadError(`You can queue up to ${MAX_FILES} Python files per scan.`);
      return;
    }

    const accepted: UploadedPythonFile[] = [];
    for (const file of incoming) {
      const cleanedName = file.name.trim().replace(/\s+/g, '_');
      if (!cleanedName.endsWith('.py')) {
        setUploadError(`Rejected "${file.name}": only .py Python source files are allowed.`);
        continue;
      }
      if (!/^[A-Za-z0-9._-]+\.py$/.test(cleanedName)) {
        setUploadError(`Rejected "${file.name}": filename contains unsupported characters.`);
        continue;
      }
      if (file.size === 0) {
        setUploadError(`Rejected "${file.name}": file is empty.`);
        continue;
      }
      if (file.size > MAX_FILE_BYTES) {
        setUploadError(`Rejected "${file.name}": exceeds the 100 KB per-file size limit.`);
        continue;
      }

      const content = await file.text();
      if (content.includes('\0')) {
        setUploadError(`Rejected "${file.name}": binary content detected.`);
        continue;
      }

      accepted.push({
        id: `${cleanedName}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        filename: cleanedName,
        content,
        sizeBytes: file.size,
        lineCount: content.split('\n').length,
      });
    }

    if (accepted.length > 0) {
      onAddUploadedFiles(accepted);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files) {
      void processIncomingFiles(e.target.files);
      e.target.value = '';
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    if (e.dataTransfer.files) {
      void processIncomingFiles(e.dataTransfer.files);
    }
  };

  const handleCopyCommand = (cmd: string) => {
    void navigator.clipboard.writeText(cmd);
    setCopiedCmd(cmd);
    setTimeout(() => setCopiedCmd(null), 1800);
  };

  const totalQueuedTargets = uploadedFiles.length + (editorCode.trim().length > 0 ? 1 : 0);

  return (
    <div className="space-y-6">
      {/* Header strip */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Python Static Code Scanner
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Upload <code className="font-mono text-slate-300">.py</code> files or paste Python source code below. Files are inspected statically via AST without ever being executed.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onLoadSample}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700/80 bg-[#161F2E] px-4 py-2 text-sm font-medium text-slate-200 transition-colors hover:border-slate-600 hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileCode2 className="h-4 w-4 text-blue-400" />
            Load Sample Vulnerable App
          </button>
          <button
            type="button"
            onClick={onClearAll}
            disabled={totalQueuedTargets === 0 || isScanning}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-800 bg-transparent px-3.5 py-2 text-sm font-medium text-slate-400 transition-colors hover:border-slate-700 hover:text-slate-200 disabled:opacity-40 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Trash2 className="h-4 w-4" />
            Clear Workspace
          </button>
        </div>
      </div>

      {/* Validation / Scan Errors */}
      {(scanError || uploadError) && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-lg border border-rose-500/30 bg-rose-950/30 px-4 py-3 text-sm text-rose-200"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <div>{scanError || uploadError}</div>
        </div>
      )}

      {/* Main Split: Code Editor (left 8 cols) + Upload Queue & Guardrails (right 4 cols) */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12 items-stretch">
        {/* Code Editor */}
        <div className="xl:col-span-8 flex flex-col rounded-xl border border-slate-800/90 bg-[#111827] overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/90 px-4 py-3">
            <div className="flex items-center gap-3 min-w-0">
              <Code2 className="h-4 w-4 text-slate-400 shrink-0" />
              <label htmlFor="editor-filename" className="sr-only">
                Snippet Filename
              </label>
              <input
                id="editor-filename"
                type="text"
                value={editorFilename}
                onChange={(e) => onEditorFilenameChange(e.target.value)}
                spellCheck={false}
                className="w-52 rounded-md border border-slate-800 bg-[#0B0F17] px-2.5 py-1 font-mono text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
                placeholder="snippet.py"
              />
            </div>

            <div className="flex items-center gap-3 text-xs text-slate-400 font-mono tabular-nums">
              <span>{lineCount} lines</span>
              <span aria-hidden="true">·</span>
              <span>{(new Blob([editorCode]).size / 1024).toFixed(1)} KB</span>
              <span aria-hidden="true">·</span>
              <span>UTF-8 Python</span>
            </div>
          </div>

          <div className="relative flex flex-1 min-h-[380px] bg-[#0B0F17]">
            {/* Line number gutter */}
            <div
              aria-hidden="true"
              className="select-none border-r border-slate-800/70 bg-[#0D131F] px-3 py-4 text-right font-mono text-xs leading-6 text-slate-600 tabular-nums"
            >
              {Array.from({ length: Math.max(16, lineCount) }, (_, idx) => (
                <div key={idx}>{idx + 1}</div>
              ))}
            </div>

            <textarea
              aria-label="Python source code editor"
              value={editorCode}
              onChange={(e) => onEditorCodeChange(e.target.value)}
              spellCheck={false}
              placeholder="# Paste Python source code here or click 'Load Sample Vulnerable App' to test..."
              className="code-input flex-1 resize-none bg-transparent px-4 py-4 font-mono text-xs leading-6 text-slate-200 placeholder:text-slate-600 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/90 px-4 py-3 bg-[#111827]">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <ShieldCheck className="h-4 w-4 text-emerald-500 shrink-0" />
              <span>Non-executing AST inspection · Ephemeral temp storage purged after scan</span>
            </div>
            <button
              type="button"
              onClick={onRunScan}
              disabled={isScanning || totalQueuedTargets === 0}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-5 py-2 text-sm font-semibold text-white transition-colors hover:bg-blue-500 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="h-4 w-4 fill-current" />
              {isScanning ? 'Analyzing Source...' : `Run Security Scan (${totalQueuedTargets})`}
            </button>
          </div>
        </div>

        {/* Right Column: File Upload Zone + Queued Files */}
        <div className="xl:col-span-4 flex flex-col rounded-xl border border-slate-800/90 bg-[#111827]">
          <div className="border-b border-slate-800/90 px-5 py-3.5">
            <h2 className="text-sm font-semibold text-slate-100">Upload Python Files</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Accepts <span className="font-mono text-slate-300">.py</span> files up to 100 KB each (max 10 files)
            </p>
          </div>

          <div className="p-5 flex-1 flex flex-col gap-5">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={handleDrop}
              className={`flex flex-col items-center justify-center rounded-lg border border-dashed px-4 py-8 text-center transition-colors ${
                isDragging
                  ? 'border-blue-500 bg-blue-950/20'
                  : 'border-slate-700/90 bg-[#0B0F17]/70 hover:border-slate-600'
              }`}
            >
              <Upload className="h-6 w-6 text-slate-400" />
              <p className="mt-3 text-sm font-medium text-slate-200">
                Drop Python files here
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Validated strictly for UTF-8 text and .py extension
              </p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".py"
                multiple
                onChange={handleFileChange}
                className="hidden"
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="mt-4 rounded-lg border border-slate-700 bg-[#161F2E] px-4 py-2 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
              >
                Browse .py Files
              </button>
            </div>

            {/* Queued Uploaded Files */}
            <div className="flex-1 flex flex-col">
              <div className="flex items-center justify-between text-xs text-slate-400 pb-2 border-b border-slate-800/80">
                <span>Uploaded File Queue</span>
                <span className="font-mono tabular-nums">{uploadedFiles.length} / {MAX_FILES}</span>
              </div>

              {uploadedFiles.length === 0 ? (
                <p className="py-6 text-center text-xs text-slate-500">
                  No files uploaded yet. You can scan pasted editor code directly or attach multiple .py files.
                </p>
              ) : (
                <ul className="divide-y divide-slate-800/70">
                  {uploadedFiles.map((file) => (
                    <li key={file.id} className="flex items-center justify-between gap-2 py-2.5">
                      <div className="min-w-0">
                        <div className="truncate font-mono text-xs font-medium text-slate-200">
                          {file.filename}
                        </div>
                        <div className="text-xs text-slate-500 font-mono tabular-nums">
                          {file.lineCount} lines · {(file.sizeBytes / 1024).toFixed(1)} KB
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onRemoveUploadedFile(file.id)}
                        aria-label={`Remove ${file.filename}`}
                        className="rounded-md p-1.5 text-slate-500 transition-colors hover:bg-slate-800 hover:text-rose-400 cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Static Analysis Engine Status (Honest Bandit & Semgrep availability + install instructions) */}
      <section className="rounded-xl border border-slate-800/90 bg-[#111827]">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/90 px-5 py-3.5">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Static Analysis Engine Availability</h2>
            <p className="text-xs text-slate-400">
              Live host check of static analysis engines. Unavailable external tools are never simulated.
            </p>
          </div>
        </div>

        <div className="grid grid-cols-1 divide-y divide-slate-800/80 md:grid-cols-3 md:divide-y-0 md:divide-x">
          {toolsAvailability ? (
            ([toolsAvailability.ast_engine, toolsAvailability.bandit, toolsAvailability.semgrep] as const).map(
              (engine) => (
                <div key={engine.name} className="p-5 flex flex-col justify-between gap-3">
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="text-sm font-semibold text-slate-100">{engine.name}</h3>
                      <span
                        className={`text-xs font-medium ${
                          engine.installed ? 'text-emerald-400' : 'text-amber-400'
                        }`}
                      >
                        {engine.installed ? 'Available' : 'Not Installed'}
                      </span>
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                      {engine.message}
                    </p>
                  </div>

                  {!engine.installed && engine.install_command && (
                    <div className="flex items-center justify-between gap-2 rounded-md border border-slate-800 bg-[#0B0F17] px-3 py-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <Terminal className="h-3.5 w-3.5 text-slate-500 shrink-0" />
                        <code className="truncate font-mono text-xs text-slate-300">
                          {engine.install_command}
                        </code>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleCopyCommand(engine.install_command!)}
                        className="text-slate-400 hover:text-slate-200 transition-colors cursor-pointer shrink-0"
                        aria-label={`Copy ${engine.install_command}`}
                      >
                        {copiedCmd === engine.install_command ? (
                          <Check className="h-3.5 w-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </div>
                  )}
                </div>
              )
            )
          ) : (
            <div className="col-span-3 p-5 text-xs text-slate-500">
              Checking installed Python static analysis engines...
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
