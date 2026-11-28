import React from 'react';

/**
 * Tabs — Accessible horizontal tab bar.
 * items: [{ id, label, count? }]
 */
export function Tabs({ items = [], activeId, onChange, className = '' }) {
  return (
    <div className={`cs-tabs ${className}`.trim()} role="tablist">
      {items.map((item) => {
        const active = item.id === activeId;
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={active}
            className={`cs-tab ${active ? 'cs-tab--active' : ''}`}
            onClick={() => onChange?.(item.id)}
          >
            <span>{item.label}</span>
            {item.count !== undefined && (
              <span className="cs-tab__count cs-mono">{item.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export default Tabs;
