import React from 'react';

export function PageHeader({
  breadcrumb = null,
  title,
  subtitle = null,
  status = null,
  actions = null,
  className = '',
}) {
  return (
    <header className={`cs-page-header ${className}`.trim()}>
      <div>
        {breadcrumb && <div className="cs-page-header__breadcrumb">{breadcrumb}</div>}
        <div className="cs-page-header__title-row">
          <h1 className="cs-page-header__title" style={{ margin: 0 }}>{title}</h1>
          {status}
        </div>
        {subtitle && <p className="cs-page-header__subtitle" style={{ margin: 0, marginTop: 4 }}>{subtitle}</p>}
      </div>
      {actions && <div className="cs-page-header__actions">{actions}</div>}
    </header>
  );
}

export default PageHeader;
