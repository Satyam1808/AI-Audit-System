import React from 'react';
import { useNavigate } from 'react-router-dom';
import { FiPlay, FiEdit2, FiTrash2, FiToggleLeft, FiToggleRight, FiActivity, FiClock } from 'react-icons/fi';
import StatusBadge from './StatusBadge';

const providerIcons = {
  openai: '🤖',
  anthropic: '🧠',
  google: '🔮',
  ollama: '🦙',
  vllm: '⚡',
  azure: '☁️',
  custom: '🔧',
};

export default function ProviderCard({ provider, onTest, onDelete, onToggle }) {
  const navigate = useNavigate();

  const icon = providerIcons[provider.provider] || '🔧';
  const lastTested = provider.lastTestedAt
    ? new Date(provider.lastTestedAt).toLocaleString()
    : 'Never';

  return (
    <div className={`provider-card${!provider.isActive ? ' toggle-inactive' : ''}`}>
      <div className="provider-card-header">
        <div className="provider-icon">{icon}</div>
        <div style={{ flex: 1, minWidth: 0 }}>
          <div className="provider-name">{provider.name}</div>
          <div className="provider-model">{provider.modelId}</div>
        </div>
        <StatusBadge status={provider.status} />
      </div>

      <div className="provider-url">{provider.baseUrl}</div>

      <div className="provider-meta">
        <span>
          <FiActivity style={{ fontSize: '0.7rem' }} />
          {provider.usageCount || 0} requests
        </span>
        <span>
          <FiClock style={{ fontSize: '0.7rem' }} />
          {lastTested}
        </span>
      </div>

      {provider.tags && provider.tags.length > 0 && (
        <div className="provider-tags">
          {provider.tags.map((tag, i) => (
            <span key={i} className="tag tag-cyan">
              {tag}
            </span>
          ))}
        </div>
      )}

      {provider.lastError && (
        <div
          style={{
            fontSize: '0.72rem',
            color: 'var(--color-error)',
            background: 'rgba(239,68,68,.06)',
            padding: '6px 10px',
            borderRadius: 'var(--radius-sm)',
            fontFamily: 'var(--font-mono)',
          }}
        >
          {provider.lastError}
        </div>
      )}

      <div className="provider-actions">
        <button
          className="btn btn-outline-cyan btn-xs"
          onClick={() => onTest(provider._id || provider.id)}
          title="Test Connection"
        >
          <FiPlay /> Test
        </button>
        <button
          className="btn btn-ghost btn-xs"
          onClick={() => navigate(`/providers/${provider._id || provider.id}`)}
          title="Edit"
        >
          <FiEdit2 /> Edit
        </button>
        <button
          className="btn btn-ghost btn-xs"
          onClick={() => onToggle(provider._id || provider.id)}
          title={provider.isActive ? 'Deactivate' : 'Activate'}
          style={{ marginLeft: 'auto' }}
        >
          {provider.isActive ? <FiToggleRight style={{ color: 'var(--color-success)' }} /> : <FiToggleLeft />}
        </button>
        <button
          className="btn btn-danger btn-xs"
          onClick={() => onDelete(provider)}
          title="Delete"
        >
          <FiTrash2 />
        </button>
      </div>
    </div>
  );
}
