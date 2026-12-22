import React, { ReactNode, useEffect, useRef } from 'react';
import { Drawer as GrafanaDrawer } from '@grafana/ui';

type Props = {
  title: ReactNode;
  subtitle?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  size?: 'sm' | 'md' | 'lg';
};

/**
 * Drawer wrapper: closes on Escape and restores focus to the element that
 * opened it. Content is rendered as text/DOM; no HTML injection is used.
 */
export function Drawer({ title, subtitle, onClose, children, size = 'md' }: Props) {
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);

  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  useEffect(() => {
    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onCloseRef.current();
      }
    };
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      previousFocusRef.current?.focus?.();
    };
  }, []);

  return (
    <GrafanaDrawer title={title} subtitle={subtitle} onClose={onClose} size={size}>
      {children}
    </GrafanaDrawer>
  );
}
