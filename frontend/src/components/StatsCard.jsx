import React from 'react';

// Semantic names -> (solid color, rgb tuple). Dashboard passes bare names
// like "cyan" / "red" / "green" / "purple"; previously these never matched
// the CSS-variable keys so every card silently fell back to cyan.
const COLOR_MAP = {
  cyan: { solid: 'var(--accent-cyan)', rgb: 'var(--accent-cyan-rgb)' },
  purple: { solid: 'var(--accent-purple)', rgb: 'var(--accent-purple-rgb)' },
  green: { solid: 'var(--color-success)', rgb: '16, 185, 129' },
  red: { solid: 'var(--color-error)', rgb: '239, 68, 68' },
  orange: { solid: 'var(--color-warning)', rgb: '245, 158, 11' },
  blue: { solid: 'var(--color-info)', rgb: '59, 130, 246' },
};

export default function StatsCard({ title, value, icon, color, subtitle }) {
  const resolved = COLOR_MAP[color] || COLOR_MAP.cyan;
  const accentColor = resolved.solid;
  const rgb = resolved.rgb;

  return (
    <div className="stats-card" style={{ '--card-accent': accentColor }}>
      <div
        className="stats-icon"
        style={{
          background: `rgba(${rgb}, 0.1)`,
          color: accentColor,
        }}
      >
        {icon}
      </div>
      <div className="stats-info">
        <div className="stats-label">{title}</div>
        <div className="stats-value">{value ?? '—'}</div>
        {subtitle && <div className="stats-subtitle">{subtitle}</div>}
      </div>
    </div>
  );
}
