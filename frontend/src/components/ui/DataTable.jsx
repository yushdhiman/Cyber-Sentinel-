import React, { useMemo, useState } from 'react';
import { Skeleton } from './Skeleton';
import { EmptyState } from './EmptyState';

/**
 * DataTable — Sortable, sticky-header table inside its own scroll container.
 *
 * columns: [{ key, label, sortable?, align?, mono?, render?: (row) => ReactNode, sortValue?: (row) => any }]
 */
export function DataTable({
  columns = [],
  data = [],
  rowKey = 'id',
  loading = false,
  skeletonRows = 5,
  maxHeight = 460,
  initialSort = null, // { key, direction: 'asc' | 'desc' }
  onRowClick = null,
  emptyTitle = 'No records found',
  emptyDescription = 'There is no data matching your current view.',
  emptyAction = null,
  className = '',
}) {
  const [sort, setSort] = useState(initialSort);

  const toggleSort = (col) => {
    if (!col.sortable) return;
    setSort((prev) => {
      if (!prev || prev.key !== col.key) {
        return { key: col.key, direction: 'asc' };
      }
      if (prev.direction === 'asc') {
        return { key: col.key, direction: 'desc' };
      }
      return null;
    });
  };

  const sortedData = useMemo(() => {
    if (!sort) return data;
    const col = columns.find((c) => c.key === sort.key);
    if (!col) return data;

    const getVal = col.sortValue || ((row) => row?.[col.key]);
    return [...data].sort((a, b) => {
      const va = getVal(a);
      const vb = getVal(b);
      if (va == null && vb == null) return 0;
      if (va == null) return 1;
      if (vb == null) return -1;

      let cmp = 0;
      if (typeof va === 'number' && typeof vb === 'number') {
        cmp = va - vb;
      } else {
        cmp = String(va).localeCompare(String(vb), undefined, { numeric: true });
      }
      return sort.direction === 'asc' ? cmp : -cmp;
    });
  }, [data, columns, sort]);

  if (!loading && sortedData.length === 0) {
    return (
      <EmptyState
        title={emptyTitle}
        description={emptyDescription}
        action={emptyAction}
      />
    );
  }

  return (
    <div className={`cs-table-wrap ${className}`.trim()} style={{ maxHeight }}>
      <table className="cs-table">
        <thead>
          <tr>
            {columns.map((col) => {
              const isSorted = sort?.key === col.key;
              return (
                <th key={col.key} style={{ textAlign: col.align || 'left' }}>
                  {col.sortable ? (
                    <button
                      type="button"
                      className="cs-table__sort-btn"
                      onClick={() => toggleSort(col)}
                      aria-sort={
                        isSorted
                          ? sort.direction === 'asc'
                            ? 'ascending'
                            : 'descending'
                          : 'none'
                      }
                    >
                      <span>{col.label}</span>
                      <span aria-hidden="true" style={{ opacity: isSorted ? 1 : 0.4 }}>
                        {isSorted ? (sort.direction === 'asc' ? '↑' : '↓') : '↕'}
                      </span>
                    </button>
                  ) : (
                    col.label
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {loading
            ? Array.from({ length: skeletonRows }).map((_, rIdx) => (
                <tr key={`skel-${rIdx}`}>
                  {columns.map((col) => (
                    <td key={col.key}>
                      <Skeleton height={14} width="80%" />
                    </td>
                  ))}
                </tr>
              ))
            : sortedData.map((row, idx) => {
                const key = typeof rowKey === 'function' ? rowKey(row, idx) : row?.[rowKey] ?? idx;
                return (
                  <tr
                    key={key}
                    className={onRowClick ? 'cs-table__row--clickable' : ''}
                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                  >
                    {columns.map((col) => (
                      <td
                        key={col.key}
                        className={col.mono ? 'cs-mono' : ''}
                        style={{ textAlign: col.align || 'left' }}
                      >
                        {col.render ? col.render(row) : row?.[col.key] ?? '—'}
                      </td>
                    ))}
                  </tr>
                );
              })}
        </tbody>
      </table>
    </div>
  );
}

export default DataTable;
