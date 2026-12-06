import EmptyState from './EmptyState';
import LoadingState from './LoadingState';

const ALIGN_CLASSES = {
  left: 'text-left',
  center: 'text-center',
  right: 'text-right',
};

/**
 * Reusable Table component with consistent dark navy headers, clean dividers,
 * loading state, and integrated empty state.
 */
export default function Table({
  columns = [],
  data = [],
  keyExtractor,
  isLoading = false,
  loadingRows = 4,
  emptyState,
  onRowClick,
  className = '',
}) {
  const getRowKey = (row, index) => {
    if (keyExtractor) return keyExtractor(row, index);
    return row?.id ?? index;
  };

  return (
    <div
      className={`overflow-hidden rounded-xl border border-slate-800 bg-[#172033] ${className}`}
    >
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-slate-800 bg-[#111827]/70">
              {columns.map((column) => (
                <th
                  key={column.key}
                  scope="col"
                  style={column.width ? { width: column.width } : undefined}
                  className={`px-5 py-3 text-xs font-semibold tracking-wider text-slate-400 uppercase whitespace-nowrap ${
                    ALIGN_CLASSES[column.align] || ALIGN_CLASSES.left
                  }`}
                >
                  {column.header}
                </th>
              ))}
            </tr>
          </thead>

          {!isLoading && data.length > 0 && (
            <tbody className="divide-y divide-slate-800/80">
              {data.map((row, rowIndex) => (
                <tr
                  key={getRowKey(row, rowIndex)}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  className={`transition-colors ${
                    onRowClick
                      ? 'cursor-pointer hover:bg-slate-800/40'
                      : 'hover:bg-slate-800/25'
                  }`}
                >
                  {columns.map((column) => (
                    <td
                      key={column.key}
                      className={`px-5 py-3.5 text-sm text-slate-200 ${
                        ALIGN_CLASSES[column.align] || ALIGN_CLASSES.left
                      }`}
                    >
                      {column.render
                        ? column.render(row[column.key], row, rowIndex)
                        : (row[column.key] ?? '—')}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          )}
        </table>
      </div>

      {isLoading && (
        <div className="p-4">
          <LoadingState
            variant="skeleton"
            rows={loadingRows}
            className="border-0 bg-transparent p-0"
          />
        </div>
      )}

      {!isLoading && data.length === 0 && (
        <EmptyState
          variant="inline"
          title={emptyState?.title || 'No records to display'}
          description={
            emptyState?.description ||
            'Records will appear here once this module is configured and populated.'
          }
          icon={emptyState?.icon}
          action={emptyState?.action}
          secondaryAction={emptyState?.secondaryAction}
        />
      )}
    </div>
  );
}
