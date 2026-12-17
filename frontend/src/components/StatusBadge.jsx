import React from 'react';

export default function StatusBadge({ status }) {
  const s = status || 'unknown';
  // Slugify so multi-word statuses (e.g. "In Progress") map to a single
  // CSS class `status-in-progress` instead of two broken classes.
  const slug = String(s)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return (
    <span className={`status-badge status-${slug}`}>
      <span className="status-dot" />
      {s}
    </span>
  );
}
