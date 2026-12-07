import { useRef, useState } from 'react';
import {
  CheckCircle2,
  Download,
  FileSpreadsheet,
  Upload,
  XCircle,
} from 'lucide-react';
import { AuthAlert } from '../auth';
import { Button, Modal, StatusBadge } from '../ui';
import {
  REQUIRED_CSV_COLUMNS,
  downloadSampleAssetsCsv,
  parseAndValidateAssetCsv,
} from '../../utils/assetCsv';

export default function CsvImportModal({
  isOpen,
  onClose,
  existingAssets = [],
  onImportValidRows,
}) {
  const fileInputRef = useRef(null);
  const [fileName, setFileName] = useState('');
  const [parseResult, setParseResult] = useState(null);
  const [importError, setImportError] = useState('');
  const [isImporting, setIsImporting] = useState(false);

  const resetState = () => {
    setFileName('');
    setParseResult(null);
    setImportError('');
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleClose = () => {
    resetState();
    onClose();
  };

  const handleFileChange = async (event) => {
    const file = event.target.files?.[0];
    if (!file) return;

    setImportError('');
    setFileName(file.name);

    try {
      const text = await file.text();
      const result = parseAndValidateAssetCsv(text, existingAssets);
      setParseResult(result);
    } catch {
      setImportError('Unable to read the selected CSV file.');
      setParseResult(null);
    }
  };

  const canImport =
    Boolean(parseResult) &&
    !parseResult.headerError &&
    parseResult.validRows.length > 0 &&
    parseResult.invalidRows.length === 0;

  const handleConfirmImport = async () => {
    if (!canImport) return;
    setImportError('');
    setIsImporting(true);
    try {
      await onImportValidRows(parseResult.validRows);
      resetState();
      onClose();
    } catch (err) {
      setImportError(err.message || 'Unable to import CSV assets.');
    } finally {
      setIsImporting(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={handleClose}
      title="Import Assets via CSV"
      subtitle="Upload client-provided authorized assets with required column and row validation."
      size="xl"
      footer={
        <>
          <Button variant="outline" onClick={handleClose} disabled={isImporting}>
            Cancel
          </Button>
          <Button
            variant="primary"
            leftIcon={Upload}
            isLoading={isImporting}
            disabled={!canImport}
            onClick={handleConfirmImport}
          >
            {parseResult?.validRows?.length
              ? `Import ${parseResult.validRows.length} Asset${
                  parseResult.validRows.length === 1 ? '' : 's'
                }`
              : 'Import Assets'}
          </Button>
        </>
      }
    >
      <div className="space-y-5">
        {/* Template Download & Format Rules */}
        <div className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-[#111827] p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1">
            <div className="text-xs font-semibold text-slate-100">
              Required CSV Columns
            </div>
            <p className="text-xs text-slate-400">
              <code className="text-[#06B6D4]">
                {REQUIRED_CSV_COLUMNS.join(', ')}
              </code>{' '}
              (optional: <code className="text-slate-300">description</code>)
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            leftIcon={Download}
            onClick={downloadSampleAssetsCsv}
          >
            Download Sample CSV
          </Button>
        </div>

        {/* File Upload Input */}
        <div className="rounded-xl border border-dashed border-slate-700 bg-[#111827]/60 p-5 text-center">
          <FileSpreadsheet
            className="mx-auto h-8 w-8 text-[#06B6D4]"
            aria-hidden="true"
          />
          <div className="mt-2 text-sm font-medium text-slate-200">
            {fileName ? `Selected: ${fileName}` : 'Choose a CSV file to preview'}
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Every row is validated before import. Invalid records are flagged
            and rejected.
          </p>
          <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-[#3B82F6] bg-[#3B82F6] px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-[#2563EB]">
              <Upload className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{fileName ? 'Choose Different File' : 'Upload CSV'}</span>
              <input
                ref={fileInputRef}
                type="file"
                accept=".csv,text/csv"
                onChange={handleFileChange}
                className="sr-only"
                aria-label="Upload CSV file"
              />
            </label>
            {fileName && (
              <Button variant="ghost" size="sm" onClick={resetState}>
                Clear
              </Button>
            )}
          </div>
        </div>

        {importError && <AuthAlert type="error" message={importError} />}

        {/* Parse & Validation Preview */}
        {parseResult && (
          <div className="space-y-4">
            {parseResult.headerError ? (
              <AuthAlert
                type="error"
                title="Invalid CSV Structure"
                message={parseResult.headerError}
              />
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge
                      variant="low"
                      size="sm"
                      icon={CheckCircle2}
                    >
                      {parseResult.validRows.length} Valid
                    </StatusBadge>
                    <StatusBadge
                      variant={
                        parseResult.invalidRows.length > 0
                          ? 'critical'
                          : 'neutral'
                      }
                      size="sm"
                      icon={XCircle}
                    >
                      {parseResult.invalidRows.length} Invalid
                    </StatusBadge>
                  </div>
                  <span className="text-xs text-slate-400">
                    {parseResult.rows.length} row(s) parsed
                  </span>
                </div>

                {parseResult.invalidRows.length > 0 && (
                  <AuthAlert
                    type="error"
                    title="Validation Errors Detected"
                    message="Invalid records cannot be imported. Fix the flagged rows in your CSV file and upload again."
                  />
                )}

                <div className="max-h-72 overflow-auto rounded-xl border border-slate-800 bg-[#111827]">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead className="sticky top-0 border-b border-slate-800 bg-[#172033]">
                      <tr className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                        <th className="px-3.5 py-2.5">Row</th>
                        <th className="px-3.5 py-2.5">Asset</th>
                        <th className="px-3.5 py-2.5">Type</th>
                        <th className="px-3.5 py-2.5">Importance</th>
                        <th className="px-3.5 py-2.5">Validation</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {parseResult.rows.map((row) => (
                        <tr
                          key={row.rowNumber}
                          className={
                            row.isValid ? 'bg-transparent' : 'bg-red-500/5'
                          }
                        >
                          <td className="px-3.5 py-2.5 text-slate-400 tabular-nums">
                            #{row.rowNumber}
                          </td>
                          <td className="px-3.5 py-2.5 font-medium text-slate-200">
                            {row.value || <span className="text-slate-500">—</span>}
                          </td>
                          <td className="px-3.5 py-2.5 text-slate-300">
                            {row.type || '—'}
                          </td>
                          <td className="px-3.5 py-2.5 text-slate-300">
                            {row.importance || '—'}
                          </td>
                          <td className="px-3.5 py-2.5">
                            {row.isValid ? (
                              <StatusBadge variant="low" size="sm">
                                Valid
                              </StatusBadge>
                            ) : (
                              <div className="space-y-1">
                                <StatusBadge variant="critical" size="sm">
                                  Invalid
                                </StatusBadge>
                                <ul className="list-disc pl-4 text-[11px] text-red-300">
                                  {row.errors.map((err, idx) => (
                                    <li key={idx}>{err}</li>
                                  ))}
                                </ul>
                              </div>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}
