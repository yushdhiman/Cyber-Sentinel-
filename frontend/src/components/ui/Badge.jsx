import React from 'react';

/**
 * Badge — Compact status/tag indicator.
 * Variants: neutral | accent | success | warning | danger | info
 */
export function Badge({
  children,
  variant = 'neutral',
  mono = false,
  dot = false,
  className = '',
  ...props
}) {
  const classes = [
    'cs-badge',
    `cs-badge--${variant}`,
    mono && 'cs-mono',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <span className={classes} {...props}>
      {dot && <span className="cs-sev-dot" aria-hidden="true" />}
      {children}
    </span>
  );
}

export default Badge;
