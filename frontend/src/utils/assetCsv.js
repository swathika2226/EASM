import {
  ASSET_TYPES,
  IMPORTANCE_LEVELS,
  OWNERSHIP_STATUSES,
} from '../services/clientWorkspaceService';
import { validateAssetValue, validateRequired } from './validation';

export const REQUIRED_CSV_COLUMNS = [
  'name',
  'type',
  'business_purpose',
  'importance',
  'ownership_status',
];

export const OPTIONAL_CSV_COLUMNS = ['description'];

export const SAMPLE_ASSETS_CSV = [
  'name,type,business_purpose,importance,ownership_status,description',
  'example-business.com,Domain,Primary corporate domain,Critical,Owned & Authorized,Main brand domain registered for external scope',
  'portal.example-business.com,Subdomain,Customer login portal,High,Owned & Authorized,Web portal used by small business customers',
  'https://api.example-business.com/v1,API endpoint,Order status API,High,Owned & Authorized,REST API backing storefront checkout',
  '203.0.113.25,IP address,Public gateway IP,Medium,Authorized Third-Party,Managed static edge IP assigned by ISP',
].join('\n');

/**
 * Quote-aware CSV line parser supporting commas inside double quotes and escaped quotes.
 */
function parseCsvLine(line) {
  const cells = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      cells.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  cells.push(current.trim());
  return cells;
}

function matchCanonicalOption(rawValue, allowedOptions) {
  const normalized = (rawValue || '').trim().toLowerCase();
  return (
    allowedOptions.find((opt) => opt.toLowerCase() === normalized) || null
  );
}

/**
 * Parses raw CSV text, validates required columns, and validates every row
 * without silently accepting invalid records.
 */
export function parseAndValidateAssetCsv(csvText, existingAssets = []) {
  const cleanedText = (csvText || '').replace(/^\uFEFF/, '').trim();
  if (!cleanedText) {
    return {
      headerError: 'The uploaded CSV file is empty.',
      headers: [],
      rows: [],
      validRows: [],
      invalidRows: [],
    };
  }

  const lines = cleanedText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  if (lines.length < 2) {
    return {
      headerError:
        'CSV must include a header row and at least one asset data row.',
      headers: parseCsvLine(lines[0] || ''),
      rows: [],
      validRows: [],
      invalidRows: [],
    };
  }

  const rawHeaders = parseCsvLine(lines[0]).map((h) => h.toLowerCase());
  const missingColumns = REQUIRED_CSV_COLUMNS.filter(
    (col) => !rawHeaders.includes(col)
  );

  if (missingColumns.length > 0) {
    return {
      headerError: `Missing required column(s): ${missingColumns.join(', ')}.`,
      headers: rawHeaders,
      rows: [],
      validRows: [],
      invalidRows: [],
    };
  }

  const columnIndex = Object.fromEntries(
    rawHeaders.map((header, idx) => [header, idx])
  );

  const existingKeys = new Set(
    existingAssets.map(
      (asset) => `${asset.type.toLowerCase()}::${asset.value.toLowerCase()}`
    )
  );
  const seenInCsv = new Set();

  const rows = [];
  const validRows = [];
  const invalidRows = [];

  for (let i = 1; i < lines.length; i += 1) {
    const cells = parseCsvLine(lines[i]);
    const rowNumber = i + 1;

    const rawName = cells[columnIndex.name] || '';
    const rawType = cells[columnIndex.type] || '';
    const rawPurpose = cells[columnIndex.business_purpose] || '';
    const rawImportance = cells[columnIndex.importance] || '';
    const rawOwnership = cells[columnIndex.ownership_status] || '';
    const rawDescription =
      columnIndex.description !== undefined
        ? cells[columnIndex.description] || ''
        : '';

    const rowErrors = [];

    const canonicalType = matchCanonicalOption(rawType, ASSET_TYPES);
    if (!canonicalType) {
      rowErrors.push(
        `Invalid type "${rawType || 'empty'}". Expected one of: ${ASSET_TYPES.join(', ')}.`
      );
    }

    const nameError = canonicalType
      ? validateAssetValue(rawName, canonicalType)
      : validateRequired(rawName, 'name');
    if (nameError) rowErrors.push(nameError);

    const purposeError = validateRequired(rawPurpose, 'business_purpose');
    if (purposeError) rowErrors.push(purposeError);

    const canonicalImportance = matchCanonicalOption(
      rawImportance,
      IMPORTANCE_LEVELS
    );
    if (!canonicalImportance) {
      rowErrors.push(
        `Invalid importance "${rawImportance || 'empty'}". Expected: ${IMPORTANCE_LEVELS.join(', ')}.`
      );
    }

    const canonicalOwnership = matchCanonicalOption(
      rawOwnership,
      OWNERSHIP_STATUSES
    );
    if (!canonicalOwnership) {
      rowErrors.push(
        `Invalid ownership_status "${rawOwnership || 'empty'}". Expected: ${OWNERSHIP_STATUSES.join(', ')}.`
      );
    }

    if (canonicalType && rawName.trim()) {
      const dedupeKey = `${canonicalType.toLowerCase()}::${rawName
        .trim()
        .toLowerCase()}`;
      if (existingKeys.has(dedupeKey)) {
        rowErrors.push('Asset already exists in inventory.');
      } else if (seenInCsv.has(dedupeKey)) {
        rowErrors.push('Duplicate asset row in CSV.');
      } else {
        seenInCsv.add(dedupeKey);
      }
    }

    const parsedRow = {
      rowNumber,
      value: rawName.trim(),
      type: canonicalType || rawType,
      businessPurpose: rawPurpose.trim(),
      importance: canonicalImportance || rawImportance,
      ownershipStatus: canonicalOwnership || rawOwnership,
      description: rawDescription.trim(),
      isValid: rowErrors.length === 0,
      errors: rowErrors,
    };

    rows.push(parsedRow);
    if (parsedRow.isValid) {
      validRows.push(parsedRow);
    } else {
      invalidRows.push(parsedRow);
    }
  }

  return {
    headerError: '',
    headers: rawHeaders,
    rows,
    validRows,
    invalidRows,
  };
}

export function downloadSampleAssetsCsv() {
  const blob = new Blob([SAMPLE_ASSETS_CSV], {
    type: 'text/csv;charset=utf-8;',
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.setAttribute('download', 'sentinelscope-assets-template.csv');
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
