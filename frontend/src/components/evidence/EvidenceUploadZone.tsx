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
    <form
      onSubmit={handleSubmit}
      className="bg-obsidian-900 border border-obsidian-800 rounded-xl p-5 space-y-4"
    >
      <div className="flex items-center justify-between">
        <h2 className="text-xs font-mono font-semibold text-slate-200 uppercase tracking-wider flex items-center space-x-2">
          <UploadCloud className="w-4 h-4 text-gold-500" />
          <span>Ingest Forensic Evidence (Atomic CAS Vault)</span>
        </h2>
        <span className="text-[10px] font-mono text-slate-400">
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
        className={`border-2 border-dashed rounded-xl p-6 text-center cursor-pointer transition-colors ${
          dragActive
            ? 'border-gold-400 bg-gold-500/10'
            : 'border-obsidian-800 hover:border-gold-500/50 bg-obsidian-950/60'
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
          <div className="flex items-center justify-center space-x-3">
            <FileUp className="w-5 h-5 text-cyan-400" />
            <div className="text-left">
              <div className="text-xs font-mono font-semibold text-slate-100">
                {selectedFile.name}
              </div>
              <div className="text-[11px] font-mono text-slate-400">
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
              className="p-1 text-slate-400 hover:text-rose-400 transition-colors"
              title="Clear file"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        ) : (
          <div className="space-y-1.5">
            <UploadCloud className="w-7 h-7 text-gold-500/80 mx-auto" />
            <div className="text-xs font-mono text-slate-200">
              Drag &amp; drop evidence log here, or{' '}
              <span className="text-gold-400 underline">browse files</span>
            </div>
            <div className="text-[11px] font-mono text-slate-400">
              Supports CSV, JSON / NDJSON, Syslog RFC 5424, and Linux auth.log
            </div>
          </div>
        )}
      </div>

      {/* Metadata fields */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <div>
          <label className="block text-[11px] font-mono text-slate-400 mb-1">
            Parser / File Type
          </label>
          <select
            value={fileType}
            onChange={(e) => setFileType(e.target.value as '' | EvidenceFileType)}
            className="w-full px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 focus:outline-none focus:border-gold-500"
          >
            {FILE_TYPE_OPTIONS.map((opt) => (
              <option key={opt.value || 'auto'} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label className="block text-[11px] font-mono text-slate-400 mb-1">
            Source Attribution (Optional)
          </label>
          <input
            type="text"
            value={sourceAttribution}
            onChange={(e) => setSourceAttribution(e.target.value)}
            placeholder="e.g., Bastion-US-East-01"
            className="w-full px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500"
          />
        </div>

        <div>
          <label className="block text-[11px] font-mono text-slate-400 mb-1">
            Notes / Description (Optional)
          </label>
          <input
            type="text"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="e.g., SSH auth log from triage image"
            className="w-full px-3 py-2 bg-obsidian-950 border border-obsidian-800 rounded-lg text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-gold-500"
          />
        </div>
      </div>

      {errorMsg && (
        <div
          className={`p-3 rounded-lg border flex items-start space-x-2 text-xs font-mono ${
            isDuplicateError
              ? 'bg-gold-500/10 border-gold-500/40 text-gold-400'
              : 'bg-rose-950/40 border-rose-800/80 text-rose-300'
          }`}
        >
          <AlertCircle className="w-4 h-4 flex-shrink-0 mt-0.5" />
          <span>{errorMsg}</span>
        </div>
      )}

      {successMsg && (
        <div className="p-3 rounded-lg border bg-emerald-950/40 border-emerald-800/80 flex items-start space-x-2 text-xs font-mono text-emerald-300">
          <CheckCircle2 className="w-4 h-4 flex-shrink-0 mt-0.5" />
          <span>{successMsg}</span>
        </div>
      )}

      {uploadMutation.isPending && (
        <div className="space-y-1">
          <div className="flex items-center justify-between text-[11px] font-mono text-gold-400">
            <span>Streaming upload to CAS vault…</span>
            <span>{uploadPercent}%</span>
          </div>
          <div className="w-full h-1.5 bg-obsidian-950 rounded-full overflow-hidden border border-obsidian-800">
            <div
              className="h-full bg-gold-500 transition-all duration-150"
              style={{ width: `${Math.max(4, uploadPercent)}%` }}
            />
          </div>
        </div>
      )}

      <div className="flex justify-end">
        <button
          type="submit"
          disabled={!selectedFile || uploadMutation.isPending}
          className="inline-flex items-center space-x-2 px-4 py-2 rounded-lg bg-gold-500 hover:bg-gold-400 text-obsidian-950 font-bold text-xs font-mono uppercase tracking-wider disabled:opacity-40 transition-colors"
        >
          <UploadCloud className="w-4 h-4" />
          <span>{uploadMutation.isPending ? `Uploading ${uploadPercent}%…` : 'Upload to Vault'}</span>
        </button>
      </div>
    </form>
  );
};
