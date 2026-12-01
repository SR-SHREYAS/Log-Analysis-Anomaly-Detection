import { useState } from 'react'
import { Copy, X } from 'lucide-react'
import { formatTimestamp } from './logFormat'

const Inline = ({ text }) => String(text).split(/(\*\*[^*]+\*\*)/g).map((part, index) => part.startsWith('**') && part.endsWith('**') ? <strong key={index}>{part.slice(2, -2)}</strong> : <span key={index}>{part}</span>)
function Assessment({ text }) {
  const lines = String(text || '').split('\n').filter(Boolean)
  return <div className="assessment-content">{lines.map((line, index) => { const clean = line.replace(/^#{1,6}\s*/, ''); const bullet = clean.match(/^[-*]\s+(.+)/); const numbered = clean.match(/^\d+[.)]\s+(.+)/); return bullet ? <ul key={index}><li><Inline text={bullet[1]} /></li></ul> : numbered ? <ol key={index}><li><Inline text={numbered[1]} /></li></ol> : <p key={index}><Inline text={clean} /></p> })}</div>
}
function Row({ label, value, wide, mono }) { return <div className={`detail-row ${wide ? 'detail-row-wide' : ''}`}><span className="detail-label">{label}</span><div className={`detail-value ${mono ? 'is-mono' : ''}`}>{value || '—'}</div></div> }

export default function DetailPanel({ log, onClose }) {
  const [copied, setCopied] = useState(false)
  if (!log) return <div className="detail-empty">Select a log to review the incident context and AI assessment.</div>
  const raw = JSON.stringify(log, null, 2)
  const copyRaw = async () => { try { await navigator.clipboard?.writeText(raw); setCopied(true); setTimeout(() => setCopied(false), 1500) } catch { setCopied(false) } }
  return <div className="detail-panel"><div className="detail-header"><div><h2>Incident detail</h2><p>Selected event from the current log window</p></div><button className="close-button" type="button" onClick={onClose} aria-label="Close incident details"><X size={17} /></button></div>
    {log.is_anomaly && <section className="assessment"><h3>AI assessment</h3><p className="assessment-note">Informational analysis only. Suggested remediation is not automatically executed.</p><Assessment text={log.ai_explanation || 'No AI assessment is available for this event.'} /></section>}
    <section className="metadata"><h3>Event details</h3><div className="metadata-grid"><Row label="Message" value={log.message} wide /><Row label="Service" value={log.service} /><Row label="Severity" value={log.level?.toUpperCase()} /><Row label="Timestamp" value={formatTimestamp(log.timestamp_log || log.timestamp)} wide mono /><Row label="Anomaly status" value={log.is_anomaly ? 'Flagged for review' : 'Not flagged'} /><Row label="Cluster ID" value={log.cluster_id === null ? 'Unclassified' : log.cluster_id} mono /><Row label="Trace ID" value={log.trace_id} wide mono /><Row label="Host" value={log.host} wide mono /></div></section>
    <details className="raw-json"><summary>Raw JSON payload</summary><div className="raw-json-actions"><button className="copy-button" type="button" onClick={copyRaw}><Copy size={14} />{copied ? 'Copied' : 'Copy JSON'}</button></div><pre>{raw}</pre></details>
  </div>
}
