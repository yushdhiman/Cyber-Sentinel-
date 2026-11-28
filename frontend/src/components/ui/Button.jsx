import React from 'react';

/**
 * Button — Primary interactive trigger.
 * Variants: primary | secondary | ghost | danger
 * Sizes: sm | md | lg
 */
export function Button({
  children,
  variant = 'secondary',
  size = 'md',
  loading = false,
  disabled = false,
  iconLeft = null,
  iconRight = null,
  type = 'button',
  className = '',
  ...props
}) {
  const classes = [
    'cs-btn',
    `cs-btn--${variant}`,
    `cs-btn--${size}`,
    className,
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <button
      type={type}
      className={classes}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...props}
    >
      {loading ? <span className="cs-btn__spinner" aria-hidden="true" /> : iconLeft}
      {children}
      {!loading && iconRight}
    </button>
  );
}

export default Button;
