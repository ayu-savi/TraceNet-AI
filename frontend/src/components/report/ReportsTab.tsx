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
        className="tn-panel p-5 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="font-display text-base font-semibold text-ink-100 flex items-center gap-2">
            <FileText className="w-4 h-4 text-pulse-400" />
            <span>Forensic PDF Report Generator</span>
          </h2>
          <span className="px-2.5 py-0.5 rounded-full bg-carbon-925 border border-line-subtle text-[10px] font-mono text-ink-400">
            Flying Saucer / OpenPDF · SHA-256 Sealed
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <input
            type="text"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Custom report title (optional)…"
            className="tn-input md:col-span-2"
          />

          <select
            value={reportType}
            onChange={(e) => setReportType(e.target.value as ReportType)}
            className="tn-select w-full"
          >
            <option value="EXECUTIVE_SUMMARY">Executive Summary</option>
            <option value="FULL_FORENSIC">Full Forensic Report</option>
          </select>

          <button type="submit" disabled={generateMutation.isPending} className="tn-btn-primary">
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
          <div className="p-3.5 rounded-xl border bg-crimson-500/10 border-crimson-500/35 flex items-center gap-2 text-xs font-mono text-crimson-300">
            <AlertCircle className="w-4 h-4 flex-shrink-0" />
            <span>{errorMsg}</span>
          </div>
        )}
      </form>

      {/* Reports Table */}
      <div className="tn-panel overflow-hidden">
        <div className="px-5 py-3.5 border-b border-line-subtle font-display text-sm font-semibold text-ink-100">
          Generated Reports{' '}
          <span className="font-mono text-xs text-ink-500 font-normal">({reports.length})</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="tn-table-head">
                <th className="py-3 px-4">Title</th>
                <th className="py-3 px-4">Type</th>
                <th className="py-3 px-4 text-right">Size</th>
                <th className="py-3 px-4">SHA-256 Integrity</th>
                <th className="py-3 px-4">Generated</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle text-xs">
              {isLoading ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center font-mono text-ink-400">
                    Loading reports…
                  </td>
                </tr>
              ) : isError ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center font-mono text-crimson-300">
                    Failed to load forensic reports.
                  </td>
                </tr>
              ) : reports.length > 0 ? (
                reports.map((report) => (
                  <tr key={report.id} className="hover:bg-carbon-850/70 transition-colors">
                    <td className="py-3.5 px-4 font-medium text-ink-100">{report.title}</td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded-md bg-signal-400/10 border border-signal-400/30 font-mono text-[10px] font-semibold text-signal-300 uppercase">
                        {report.reportType.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 font-mono text-ink-300 text-right whitespace-nowrap">
                      {formatBytes(report.fileSizeBytes)}
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => handleCopyHash(report)}
                        title={report.sha256Hash}
                        className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-lg bg-carbon-925 border border-line-subtle hover:border-pulse-400/40 font-mono text-[11px] text-ink-300"
                      >
                        <span>{report.sha256Hash.slice(0, 12)}…</span>
                        {copiedId === report.id ? (
                          <Check className="w-3 h-3 text-mint-400" />
                        ) : (
                          <Copy className="w-3 h-3 text-ink-500" />
                        )}
                      </button>
                    </td>
                    <td className="py-3.5 px-4 font-mono text-ink-400 whitespace-nowrap">
                      {new Date(report.generatedAt).toLocaleString()}
                    </td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => handleDownload(report)}
                        disabled={downloadingId === report.id}
                        className="tn-btn-secondary py-1.5 border-pulse-400/35 text-pulse-300 hover:bg-pulse-400/10"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>{downloadingId === report.id ? 'Downloading…' : 'Download PDF'}</span>
                      </button>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={6} className="py-10 text-center font-mono text-ink-400">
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
