import React from 'react';

export function Skeleton({ width = '100%', height = 16, radius, className = '', style = {} }) {
  return (
    <span
      className={`cs-skeleton ${className}`.trim()}
      aria-hidden="true"
      style={{
        width,
        height,
        borderRadius: radius,
        ...style,
      }}
    />
  );
}

export function SkeletonText({ lines = 3, gap = 8 }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap }}>
      {Array.from({ length: lines }).map((_, idx) => (
        <Skeleton
          key={idx}
          height={12}
          width={idx === lines - 1 ? '68%' : '100%'}
        />
      ))}
    </div>
  );
}

export function SkeletonCard() {
  return (
    <div className="cs-card">
      <div className="cs-card__header">
        <Skeleton width="45%" height={18} />
      </div>
      <div className="cs-card__body">
        <SkeletonText lines={3} />
      </div>
    </div>
  );
}

export default Skeleton;
