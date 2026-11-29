"use client";

import type { ComplianceCycle } from "@/lib/api";

/**
 * Per-machine compliance trajectory: one stacked bar per scan cycle
 * (green = compliant, amber = partial, red = failing), oldest → newest,
 * with node dots chained along the compliant level to show the trend.
 */
export default function Timeline({ cycles }: { cycles: ComplianceCycle[] }) {
  if (!cycles || cycles.length === 0) return null;

  const H = 54;
  const PAD_TOP = 8;
  const PAD_BOTTOM = 14;
  const barW = 16;
  const gap = 8;
  const plotH = H - PAD_TOP - PAD_BOTTOM;
  const maxTotal = Math.max(...cycles.map((c) => c.total), 1);
  const W = cycles.length * (barW + gap) + gap;

  const GREEN = "var(--success, #3dd68c)";
  const AMBER = "#fbbf24";
  const RED = "var(--danger, #f87171)";

  const barX = (i: number) => gap + i * (barW + gap);
  const yTop = (n: number) => PAD_TOP + plotH * (1 - n / maxTotal);

  // node = compliant level of each bar, for the chained trend line
  const nodePts = cycles.map((c, i) => ({
    x: barX(i) + barW / 2,
    y: yTop(c.compliant),
    c,
  }));
  const linePath = nodePts.map((p, i) => `${i ? "L" : "M"}${p.x},${p.y}`).join(" ");

  const fmt = (t: string) =>
    new Date(t).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

  return (
    <div className="timeline-wrap">
      <svg width={W} height={H} role="img" aria-label="Compliance over time" style={{ display: "block" }}>
        {cycles.map((c, i) => {
          const failing = c.non_compliant + c.error;
          const x = barX(i);
          let y = PAD_TOP + plotH; // bottom
          const segs: { h: number; fill: string }[] = [
            { h: (c.compliant / maxTotal) * plotH, fill: GREEN },
            { h: (c.partial / maxTotal) * plotH, fill: AMBER },
            { h: (failing / maxTotal) * plotH, fill: RED },
          ];
          return (
            <g key={i}>
              {segs.map((s, k) => {
                y -= s.h;
                return s.h > 0 ? (
                  <rect key={k} x={x} y={y} width={barW} height={s.h} rx={2} fill={s.fill} opacity={0.9} />
                ) : null;
              })}
              <title>
                {fmt(c.t)} — {c.compliant} compliant
                {c.partial ? `, ${c.partial} partial` : ""}
                {failing ? `, ${failing} failing` : ""}
              </title>
            </g>
          );
        })}
        {/* chained trend line + node dots */}
        <path d={linePath} fill="none" stroke="var(--accent, #7cc0ff)" strokeWidth={1.5} opacity={0.55} />
        {nodePts.map((p, i) => (
          <circle key={i} cx={p.x} cy={p.y} r={2.6} fill="var(--accent, #7cc0ff)" />
        ))}
      </svg>
      <div className="timeline-axis">
        <span>{fmt(cycles[0].t)}</span>
        {cycles.length > 1 && <span>{fmt(cycles[cycles.length - 1].t)} · now</span>}
      </div>
    </div>
  );
}
