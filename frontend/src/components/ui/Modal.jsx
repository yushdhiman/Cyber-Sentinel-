import React, { useEffect } from 'react';
import { Button } from './Button';

function DialogBase({
  open,
  onClose,
  title,
  children,
  footer = null,
  size = 'md',
  variant = 'modal', // 'modal' | 'drawer'
}) {
  useEffect(() => {
    if (!open) return;
    const handleKey = (e) => {
      if (e.key === 'Escape') onClose?.();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [open, onClose]);

  if (!open) return null;

  const isDrawer = variant === 'drawer';

  return (
    <div
      className={`cs-overlay ${isDrawer ? 'cs-overlay--drawer' : ''}`}
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={typeof title === 'string' ? title : 'Dialog'}
    >
      <div
        className={isDrawer ? `cs-drawer cs-drawer--${size}` : `cs-modal cs-modal--${size}`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="cs-modal__header">
          <div className="cs-modal__title">{title}</div>
          <Button variant="ghost" size="sm" onClick={onClose} aria-label="Close">
            ✕
          </Button>
        </div>
        <div className="cs-modal__body">{children}</div>
        {footer && <div className="cs-modal__footer">{footer}</div>}
      </div>
    </div>
  );
}

export function Modal(props) {
  return <DialogBase {...props} variant="modal" />;
}

export function Drawer(props) {
  return <DialogBase {...props} variant="drawer" />;
}

export default Modal;
