"use client";

import { motion } from "motion/react";
import type { ReactNode } from "react";

// On-brand empty state — a glowing glyph on a scanline panel, not plain text.
export default function EmptyState({
  glyph = "◈",
  title,
  hint,
  action,
}: {
  glyph?: string;
  title: string;
  hint?: string;
  action?: ReactNode;
}) {
  return (
    <motion.div
      className="empty-state"
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.5, ease: [0.22, 1, 0.36, 1] }}
    >
      <div className="empty-scan" aria-hidden />
      <div className="empty-glyph" aria-hidden>
        <span>{glyph}</span>
        <span className="empty-ping" />
      </div>
      <h3 className="empty-title">{title}</h3>
      {hint && <p className="empty-hint">{hint}</p>}
      {action && <div className="empty-action">{action}</div>}
    </motion.div>
  );
}
