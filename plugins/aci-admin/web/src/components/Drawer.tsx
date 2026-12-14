import { useEffect, useId, useRef, type ReactNode } from 'react';

type Props = {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  variant?: 'drawer' | 'dialog';
};

/**
 * Modal side drawer / centred dialog built on the native <dialog> element:
 * focus is trapped by the browser, Esc closes, and focus returns to the opener.
 */
export function Drawer({ open, title, onClose, children, footer, variant = 'drawer' }: Props) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const opener = useRef<Element | null>(null);

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      opener.current = document.activeElement;
      d.showModal();
    } else if (!open && d.open) {
      d.close();
    }
  }, [open]);

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    const handleClose = () => {
      onClose();
      if (opener.current instanceof HTMLElement) opener.current.focus();
    };
    const handleCancel = (e: Event) => {
      e.preventDefault();
      onClose();
    };
    d.addEventListener('close', handleClose);
    d.addEventListener('cancel', handleCancel);
    return () => {
      d.removeEventListener('close', handleClose);
      d.removeEventListener('cancel', handleCancel);
    };
  }, [onClose]);

  return (
    <dialog
      ref={ref}
      className={`drawer drawer--${variant}`}
      aria-labelledby={titleId}
      onClick={(e) => {
        if (e.target === ref.current) onClose(); // backdrop click
      }}
    >
      {open && (
        <div className="drawer__inner">
          <header className="drawer__head">
            <h2 id={titleId}>{title}</h2>
            <button type="button" className="btn btn--ghost btn--sm" onClick={onClose} aria-label="닫기">
              닫기 ✕
            </button>
          </header>
          <div className="drawer__body">{children}</div>
          {footer && <footer className="drawer__foot">{footer}</footer>}
        </div>
      )}
    </dialog>
  );
}
