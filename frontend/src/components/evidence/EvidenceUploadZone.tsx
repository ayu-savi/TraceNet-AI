import React, { useRef, useState } from 'react';
import { isAxiosError } from 'axios';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { uploadEvidence } from '../../api/evidence';
import { EvidenceFileType } from '../../types/evidence';
import { ApiResponse } from '../../types/auth';
import { AlertCircle, CheckCircle2, FileUp, UploadCloud, X } from 'lucide-react';

interface EvidenceUploadZoneProps {
  investigationId: string;
  onUploaded?: () => void;
}

const FILE_TYPE_OPTIONS: Array<{ value: '' | EvidenceFileType; label: string }> = [
  { value: '', label: 'Auto-Detect Format' },
  { value: 'CSV', label: 'CSV Log' },
  { value: 'JSON', label: 'JSON / NDJSON' },
  { value: 'SYSLOG', label: 'Syslog (RFC 5424)' },
  { value: 'AUTH_LOG', label: 'Linux Auth Log' },
];

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const EvidenceUploadZone: React.FC<EvidenceUploadZoneProps> = ({
  investigationId,
  onUploaded,
}) => {
  const queryClient = useQueryClient();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileType, setFileType] = useState<'' | EvidenceFileType>('');
  const [sourceAttribution, setSourceAttribution] = useState('');
  const [description, setDescription] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [isDuplicateError, setIsDuplicateError] = useState(false);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [uploadPercent, setUploadPercent] = useState<number>(0);

  const MAX_BYTES = 500 * 1024 * 1024;

  const uploadMutation = useMutation({
    mutationFn: () =>
      uploadEvidence(
        investigationId,
        {
          file: selectedFile as File,
          fileType: fileType || undefined,
          sourceAttribution: sourceAttribution.trim() || undefined,
          description: description.trim() || undefined,
        },
        (percent) => setUploadPercent(percent)
      ),
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ['evidence', investigationId] });
      queryClient.invalidateQueries({ queryKey: ['events', investigationId] });
      setSuccessMsg(
        `Ingested ${created.fileName} (SHA-256: ${created.sha256Hash.slice(0, 12)}…) — queued for parsing.`
      );
      setSelectedFile(null);
      setFileType('');
      setSourceAttribution('');
      setDescription('');
      setErrorMsg(null);
      setIsDuplicateError(false);
      setUploadPercent(0);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
      onUploaded?.();
    },
    onError: (err: unknown) => {
      setSuccessMsg(null);
      setUploadPercent(0);
      if (isAxiosError<ApiResponse<null>>(err)) {
        const status = err.response?.status;
        const apiMessage = err.response?.data?.error?.message;
        if (status === 409) {
          setIsDuplicateError(true);
          setErrorMsg(
            apiMessage ||
              'Duplicate evidence rejected (409 Conflict): a file with the exact same SHA-256 hash already exists in this investigation.'
          );
          return;
        }
        setIsDuplicateError(false);
        setErrorMsg(apiMessage || err.message || 'Evidence upload failed.');
        return;
      }
      setIsDuplicateError(false);
      setErrorMsg(err instanceof Error ? err.message : 'Evidence upload failed.');
    },
  });

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) {
      setSelectedFile(dropped);
      setErrorMsg(null);
      setSuccessMsg(null);
      setIsDuplicateError(false);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      setSelectedFile(file);
      setErrorMsg(null);
      setSuccessMsg(null);
      setIsDuplicateError(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      setErrorMsg('Select or drop a forensic log file to upload.');
      return;
    }
    if (selectedFile.size === 0) {
      setErrorMsg('Selected file is empty (0 bytes). Choose a non-empty evidence file.');
      return;
    }
    if (selectedFile.size > MAX_BYTES) {
      setErrorMsg('Selected file exceeds the 500 MB per-artifact upload limit.');
      return;
    }
    setErrorMsg(null);
    setSuccessMsg(null);
    setIsDuplicateError(false);
    setUploadPercent(0);
    uploadMutation.mutate();
  };

  return (
    <form onSubmit={handleSubmit} className="tn-panel p-6 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-display text-sm font-semibold text-ink-100 flex items-center gap-2">
          <UploadCloud className="w-4 h-4 text-pulse-400" />
          <span>Ingest Forensic Evidence (Atomic CAS Vault)</span>
        </h2>
        <span className="px-2.5 py-0.5 rounded-full bg-carbon-925 border border-line-subtle text-[10px] font-mono text-ink-400">
          Max 500 MB · SHA-256 Deduplicated
        </span>
      </div>

      {/* Drop Zone */}
      <div
        onDragEnter={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragOver={(e) => {
          e.preventDefault();
          setDragActive(true);
        }}
        onDragLeave={() => setDragActive(false)}
        onDrop={handleDrop}
        onClick={() => fileInputRef.current?.click()}
        className={`relative overflow-hidden border border-dashed rounded-2xl p-7 text-center cursor-pointer transition-all duration-200 ${
          dragActive
            ? 'border-pulse-400 bg-pulse-400/10 shadow-glow-pulse'
            : 'border-line-strong hover:border-pulse-400/60 bg-carbon-925/80 hover:bg-carbon-925'
        }`}
      >
        <input
          ref={fileInputRef}
          type="file"
          onChange={handleFileChange}
          accept=".log,.txt,.csv,.json,.ndjson,.jsonl,.syslog"
          className="hidden"
        />
        {selectedFile ? (
          <div className="flex items-center justify-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-pulse-400/15 border border-pulse-400/35 flex items-center justify-center">
              <FileUp className="w-5 h-5 text-pulse-400" />
            </div>
            <div className="text-left">
              <div className="text-xs font-mono font-semibold text-ink-100">
                {selectedFile.name}
              </div>
              <div className="text-[11px] font-mono text-ink-400">
                {formatBytes(selectedFile.size)}
              </div>
            </div>
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                setSelectedFile(null);
                if (fileInputRef.current) fileInputRef.current.value = '';
              }}
              className="tn-btn-icon hover:text-crimson-300"
              title="Clear file"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        ) : (
          <div className="space-y-2">
            <div className="w-12 h-12 rounded-2xl bg-pulse-400/10 border border-pulse-400/25 flex items-center justify-center mx-auto">
              <UploadCloud className="w-6 h-6 text-pulse-400" />
            </div>
            <div className="text-xs font-medium text-ink-200">
              Drag &amp; drop evidence log here, or{' '}
              <span className="text-pulse-400 underline underline-offset-2">browse files</span>
            </div>
            <div className="text-[11px] font-mono text-ink-500">
              CSV · JSON / NDJSON · Syslog RFC 5424 · Linux auth.log
            </div>
          </div>
        )}
      </div>

      {/* Metadata fields */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <div>
          <label className="block text-[10px] font-mono uppercase tracking-wider text-ink-400 mb-1.5">
            Parser / File Type
          </label>
          <select
            value={fileType}
            onChange={(e) => setFileType(e.target.value as '' | EvidenceFileType)}
            className="tn-select w-full"
          >
            {FILE_TYPE_OPTIONS.map((opt) => (
              <option key={opt.value || 'auto'} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="block text-[10px] font-mono uppercase tracking-wider text-ink-400 mb-1.5">
            Source Attribution (Optional)
          </label>
          <input
            type="text"
            value={sourceAttribution}
            onChange={(e) => setSourceAttribution(e.target.value)}
            placeholder="e.g., Bastion-US-East-01"
            className="tn-input"
          />
        </div>

        <div>
          <label className="block text-[10px] font-mono uppercase tracking-wider text-ink-400 mb-1.5">
            Notes / Description (Optional)
          </label>
          <input
            type="text"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="e.g., SSH auth log from triage image"
            className="tn-input"
          />
        </div>
      </div>

      {errorMsg && (
        <div
          className={`p-3.5 rounded-xl border flex items-start gap-2.5 text-xs font-mono ${
            isDuplicateError
              ? 'bg-flare-400/10 border-flare-400/35 text-flare-300'
              : 'bg-crimson-500/10 border-crimson-500/35 text-crimson-300'
          }`}
        >
          <AlertCircle className="w-4 h-4 flex-shrink-0 mt-0.5" />
          <span>{errorMsg}</span>
        </div>
      )}

      {successMsg && (
        <div className="p-3.5 rounded-xl border bg-mint-500/10 border-mint-500/30 flex items-start gap-2.5 text-xs font-mono text-mint-300">
          <CheckCircle2 className="w-4 h-4 flex-shrink-0 mt-0.5" />
          <span>{successMsg}</span>
        </div>
      )}

      {uploadMutation.isPending && (
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px] font-mono text-pulse-300">
            <span>Streaming upload to CAS vault…</span>
            <span>{uploadPercent}%</span>
          </div>
          <div className="w-full h-1.5 bg-carbon-950 rounded-full overflow-hidden border border-line-subtle">
            <div
              className="h-full bg-gradient-to-r from-pulse-500 to-signal-400 transition-all duration-150"
              style={{ width: `${Math.max(4, uploadPercent)}%` }}
            />
          </div>
        </div>
      )}

      <div className="flex justify-end">
        <button
          type="submit"
          disabled={!selectedFile || uploadMutation.isPending}
          className="tn-btn-primary"
        >
          <UploadCloud className="w-4 h-4" />
          <span>{uploadMutation.isPending ? `Uploading ${uploadPercent}%…` : 'Upload to Vault'}</span>
        </button>
      </div>
    </form>
  );
};
