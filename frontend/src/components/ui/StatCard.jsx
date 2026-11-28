import React from 'react';
import { Skeleton } from './Skeleton';

/**
 * StatCard — Calm KPI metric card with optional icon, delta/trend, and loading state.
 */
export function StatCard({
  label,
  value,
  suffix = '',
  delta = null,
  deltaDirection = 'neutral', // 'up' | 'down' | 'neutral'
  helper = null,
  icon = null,
  loading = false,
  onClick = null,
  className = '',
}) {
  const classes = ['cs-stat', onClick && 'cs-stat--clickable', className]
    .filter(Boolean)
    .join(' ');

  return (
    <div
      className={classes}
      onClick={onClick}
      role={onClick ? 'button' : undefined}
      tabIndex={onClick ? 0 : undefined}
      onKeyDown={
        onClick
          ? (e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                onClick(e);
              }
            }
          : undefined
      }
    >
      <div className="cs-stat__top">
        <span className="cs-stat__label">{label}</span>
        {icon && <span className="cs-stat__icon" aria-hidden="true">{icon}</span>}
      </div>

      {loading ? (
        <Skeleton width="60%" height={28} />
      ) : (
        <div className="cs-stat__value">
          {value}
          {suffix && <span style={{ fontSize: '0.875rem', fontWeight: 500, marginLeft: 4, color: 'var(--cs-text-secondary)' }}>{suffix}</span>}
        </div>
      )}

      {(delta || helper) && (
        <div className="cs-stat__footer">
          {delta && (
            <span
              className={
                deltaDirection === 'up'
                  ? 'cs-stat__delta--up'
                  : deltaDirection === 'down'
                  ? 'cs-stat__delta--down'
                  : ''
              }
            >
              {delta}
            </span>
          )}
          {helper && <span>{helper}</span>}
        </div>
      )}
    </div>
  );
}

export default StatCard;
