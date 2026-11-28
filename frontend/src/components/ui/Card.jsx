import React from 'react';

export function Card({
  children,
  elevated = false,
  interactive = false,
  className = '',
  ...props
}) {
  const classes = [
    'cs-card',
    elevated && 'cs-card--elevated',
    interactive && 'cs-card--interactive',
    className,
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div className={classes} {...props}>
      {children}
    </div>
  );
}

export function CardHeader({ title, description, actions, children, className = '' }) {
  return (
    <div className={`cs-card__header ${className}`.trim()}>
      <div>
        {title && <div className="cs-card__title">{title}</div>}
        {description && <div className="cs-card__description">{description}</div>}
        {children}
      </div>
      {actions && <div className="cs-page-header__actions">{actions}</div>}
    </div>
  );
}

export function CardBody({ children, compact = false, className = '', ...props }) {
  return (
    <div
      className={`cs-card__body ${compact ? 'cs-card__body--compact' : ''} ${className}`.trim()}
      {...props}
    >
      {children}
    </div>
  );
}

export function CardFooter({ children, className = '' }) {
  return <div className={`cs-card__footer ${className}`.trim()}>{children}</div>;
}

export default Card;
