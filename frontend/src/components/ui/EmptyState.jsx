import React from 'react';

export function EmptyState({
  icon = null,
  title = 'Nothing here yet',
  description = '',
  action = null,
  className = '',
}) {
  return (
    <div className={`cs-empty ${className}`.trim()}>
      <div className="cs-empty__icon" aria-hidden="true">
        {icon || (
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
            <circle cx="12" cy="12" r="9" />
            <line x1="9" y1="12" x2="15" y2="12" />
          </svg>
        )}
      </div>
      <div className="cs-empty__title">{title}</div>
      {description && <div className="cs-empty__desc">{description}</div>}
      {action && <div style={{ marginTop: 8 }}>{action}</div>}
    </div>
  );
}

export default EmptyState;
