import React, { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { downloadReport, generateReport, listReports } from '../../api/reports';
import { ReportResponse, ReportType } from '../../types/report';
import {
  AlertCircle,
  Check,
  Copy,
  Download,
  FileText,
  RefreshCw,
} from 'lucide-react';

interface ReportsTabProps {
  investigationId: string;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const ReportsTab: React.FC<ReportsTabProps> = ({ investigationId }) => {
  const queryClient = useQueryClient();
  const [title, setTitle] = useState('');
  const [reportType, setReportType] = useState<ReportType>('EXECUTIVE_SUMMARY');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  const { data: reports = [], isLoading, isError } = useQuery({
    queryKey: ['reports', investigationId],
    queryFn: () => listReports(investigationId),
  });

  const generateMutation = useMutation({
    mutationFn: () =>
      generateReport(investigationId, {
        reportType,
        title: title.trim() || undefined,
      }),
    onSuccess: () => {
      setTitle('');
      setErrorMsg(null);
      queryClient.invalidateQueries({ queryKey: ['reports', investigationId] });
    },
    onError: (err: Error) => {
      setErrorMsg(err.message || 'Failed to generate report.');
    },
  });

  const handleCopyHash = async (report: ReportResponse) => {
    try {
      await navigator.clipboard.writeText(report.sha256Hash);
      setCopiedId(report.id);
      window.setTimeout(() => setCopiedId((prev) => (prev === report.id ? null : prev)), 1800);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  const handleDownload = async (report: ReportResponse) => {
    setDownloadingId(report.id);
    setErrorMsg(null);
    try {
      const { blob, fileName } = await downloadReport(investigationId, report);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = fileName;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'PDF download failed.');
    } finally {
      setDownloadingId(null);
    }
  };

  return (
    <div className="space-y-5">
      {/* Generation Bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          generateMutation.mutate();
        }}
        className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 space-y-4"
      >
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-mono font-semibold text-slate-100 uppercase tracking-wider flex items-center space-x-2">
            <FileText className="w-4 h-4 text-gold-500" />
            <span>Forensic PDF Report Generator</span>
          </h2>
          <span className="text-[10px] font-mono text-slate-400">
            Flying Saucer / OpenPDF · SHA-256 Sealed
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Custom report title (optional)…"
            className="md:col-span-2 px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500"
          />

          <select
            value={reportType}
            onChange={(e) => setReportType(e.target.value as ReportType)}
            className="px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
          >
            <option value="EXECUTIVE_SUMMARY">Executive Summary</option>
            <option value="FULL_FORENSIC">Full Forensic Report</option>
          </select>

          <button
            type="submit"
            disabled={generateMutation.isPending}
            className="inline-flex items-center justify-center space-x-2 px-4 py-2 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs font-mono uppercase tracking-wider disabled:opacity-50 transition-colors"
          >
            {generateMutation.isPending ? (
              <>
                <RefreshCw className="w-4 h-4 animate-spin" />
                <span>Generating…</span>
              </>
            ) : (
              <>
                <FileText className="w-4 h-4" />
                <span>Generate Forensic PDF</span>
              </>
            )}
          </button>
        </div>

        {errorMsg && (
          <div className="p-3 rounded-lg border bg-rose-950/40 border-rose-800/80 flex items-center space-x-2 text-xs font-mono text-rose-300">
            <AlertCircle className="w-4 h-4 flex-shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}
      </form>

      {/* Reports Table */}
      <div className="bg-obsidian-900 border border-obsidian-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3 border-b border-obsidian-800 font-mono text-xs font-semibold text-slate-200 uppercase tracking-wider">
          Generated Reports ({reports.length})
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-obsidian-950/80 border-b border-obsidian-800 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">Title</th>
                <th className="py-3 px-4">Type</th>
                <th className="py-3 px-4 text-right">Size</th>
                <th className="py-3 px-4">SHA-256 Integrity</th>
                <th className="py-3 px-4">Generated</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-obsidian-800 text-xs">
              {isLoading ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center font-mono text-slate-400">
                    Loading reports…
                  </td>
                </tr>
              ) : isError ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center font-mono text-rose-400">
                    Failed to load forensic reports.
                  </td>
                </tr>
              ) : reports.length > 0 ? (
                reports.map((report) => (
                  <tr key={report.id} className="hover:bg-obsidian-850/60 transition-colors">
                    <td className="py-3 px-4 font-medium text-slate-100">{report.title}</td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/30 font-mono text-[10px] font-semibold text-cyan-400 uppercase">
                        {report.reportType.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-300 text-right whitespace-nowrap">
                      {formatBytes(report.fileSizeBytes)}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => handleCopyHash(report)}
                        title={report.sha256Hash}
                        className="inline-flex items-center space-x-1.5 px-2 py-0.5 rounded bg-obsidian-950 border border-obsidian-800 hover:border-cyan-500/40 font-mono text-[11px] text-slate-300"
                      >
                        <span>{report.sha256Hash.slice(0, 12)}…</span>
                        {copiedId === report.id ? (
                          <Check className="w-3 h-3 text-emerald-400" />
                        ) : (
                          <Copy className="w-3 h-3 text-slate-400" />
                        )}
                      </button>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">
                      {new Date(report.generatedAt).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => handleDownload(report)}
                        disabled={downloadingId === report.id}
                        className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded border border-gold-500/40 bg-gold-500/10 text-gold-400 hover:bg-gold-500/20 font-mono text-[11px] disabled:opacity-40"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>{downloadingId === report.id ? 'Downloading…' : 'Download PDF'}</span>
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="py-10 text-center font-mono text-slate-400">
                    No forensic PDF reports generated yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
