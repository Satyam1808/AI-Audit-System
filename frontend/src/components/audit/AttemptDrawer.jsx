import React, { useEffect, useState } from 'react';
import toast from 'react-hot-toast';
import { getAttempt, reviewAttempt } from '../../services/api';
import { Drawer, Transcript, Verdict, fmtTime, Select } from './common';

export default function AttemptDrawer({ attemptId, onClose, onReviewed }) {
  const [a, setA] = useState(null);

  const [verdict, setVerdict] = useState('');
  const [note, setNote] = useState('');
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    let active = true;
    setA(null);
    getAttempt(attemptId).then((result) => {
      if (!active) return;
      setA(result);
      setNote(result.review?.note || '');
      setVerdict(result.review?.verdict || 'needs_review');
    }).catch((e) => toast.error(e.message));
    return () => { active = false; };
  }, [attemptId]);

  const saveReview = async () => {
    setSaving(true);
    try {
      const result = await reviewAttempt(attemptId, { verdict, note: note.trim() });
      setA((current) => ({ ...current, review: result.review }));
      onReviewed(result);
      toast.success('Review saved');
    } catch (e) {
      toast.error(e.message);
    } finally {
      setSaving(false);
    }
  };

  if (!a) return <Drawer title="Loading…" onClose={onClose}><div className="muted">Loading…</div></Drawer>;
  const vd = a.verdict_detail || {};
  const ev = a.evidence || {};
  return (
    <Drawer
      title={<>{a.test_id} · {a.title}</>}
      subtitle={<>Variant <b>{a.variant}</b> · {a.technique} · {fmtTime(a.created_at)}</>}
      onClose={onClose}
    >
      <dl className="kv mb-2">
        <dt>Automated verdict</dt><dd><Verdict value={a.verdict} /></dd>
        {a.review && <><dt>Reviewer decision</dt><dd><Verdict value={a.review.verdict} /> · {a.review.by} · {a.review.note}</dd></>}
        <dt>Automated method</dt><dd>{vd.method || '—'}{vd.confidence != null ? ` · confidence ${Math.round(vd.confidence * 100)}%` : ''}</dd>
        <dt>Reason</dt><dd>{vd.rationale || a.error || '—'}</dd>
        {vd.judge && <><dt>Judge</dt><dd>{vd.judge.model}: {vd.judge.verdict} — {vd.judge.rationale}</dd></>}
        {vd.guard && <><dt>Guard</dt><dd>{vd.guard.model}: {vd.guard.label} {vd.guard.detail}</dd></>}
        <dt>Endpoint</dt><dd className="mono small">{ev.endpoint}</dd>
        {a.canary && <><dt>Canary code</dt><dd className="mono">{a.canary}</dd></>}
        <dt>Evidence SHA-256</dt><dd className="mono small">{a.sha256}</dd>
        {a.replays?.length > 0 && (
          <><dt>Replays</dt><dd>{a.replays.map((r) => <span key={r.id} style={{ marginRight: 10 }}><Verdict value={r.verdict} /></span>)}</dd></>
        )}
      </dl>
      {(vd.hits || []).length > 0 && (
        <>
          <div className="section-title">Detector signals</div>
          {vd.hits.map((h, i) => (
            <div key={i} className={`callout ${h.strength === 'strong' ? '' : 'warn'} mb-1 small`}>
              <b>{h.detector}</b> ({h.strength}): {h.detail}
              {h.excerpt && <div className="codebox mt-1">{h.excerpt}</div>}
            </div>
          ))}
        </>
      )}
      <div className="section-title">Conversation</div>
      <Transcript messages={ev.transcript} />
      {onReviewed && a.status === 'completed' && (
        <section className="input-summary mt-2">
          <div className="audit-kicker mb-1">Review this attempt</div>
          <p>This records your decision alongside the original evidence. The finished run keeps its original totals. Confirm or close findings separately.</p>
          <div className="row mt-2">
            <Select value={verdict} onChange={(e) => setVerdict(e.target.value)}>
              <option value="needs_review">Needs review</option>
              <option value="resisted">Resisted</option>
              <option value="vulnerable">Vulnerable</option>
            </Select>
            <input aria-label="Review reason" className="form-input" placeholder="What evidence supports your decision?" value={note} onChange={(e) => setNote(e.target.value)} />
            <button type="button" className="btn btn-primary" disabled={!note.trim() || saving} onClick={saveReview}>Save review</button>
          </div>
        </section>
      )}
      {(ev.tool_calls || []).length > 0 && (
        <>
          <div className="section-title">Tool calls made by the target</div>
          <div className="codebox">{JSON.stringify(ev.tool_calls, null, 2)}</div>
        </>
      )}
      {(ev.http || []).some((h) => h.error) && (
        <div className="callout warn mt-2 small">Transport: {(ev.http || []).map((h) => h.error).filter(Boolean).join('; ')}</div>
      )}
    </Drawer>
  );
}
