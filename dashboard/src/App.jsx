import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import axios from 'axios'
import { RefreshCw, Search, WifiOff } from 'lucide-react'
import DetailPanel from './components/DetailPanel'
import LogTable from './components/LogTable'

const INITIAL_POLL_INTERVAL = 2000
const MAX_POLL_INTERVAL = 30000
const computeBackoffDelay = (retryCount) => retryCount <= 0 ? INITIAL_POLL_INTERVAL : Math.min(INITIAL_POLL_INTERVAL * 2 ** retryCount, MAX_POLL_INTERVAL)
const isCritical = (level) => ['fatal', 'critical', 'error'].some((value) => (level || '').toLowerCase().includes(value))

function Metric({ label, value, emphasis }) {
  return <div className={`metric ${emphasis ? `metric-${emphasis}` : ''}`}><span>{label}</span><strong>{value}</strong></div>
}

function App() {
  const [logs, setLogs] = useState([])
  const [selectedLog, setSelectedLog] = useState(null)
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState('all')
  const [anomalyOnly, setAnomalyOnly] = useState(false)
  const [isLoading, setIsLoading] = useState(true)
  const [isReconnecting, setIsReconnecting] = useState(false)
  const [retryCount, setRetryCount] = useState(0)
  const retryCountRef = useRef(0)
  const timerRef = useRef(null)
  const fetchLogsRef = useRef(null)

  const scheduleNextFetch = useCallback((delay) => {
    if (timerRef.current) clearTimeout(timerRef.current)
    timerRef.current = setTimeout(() => fetchLogsRef.current?.(), delay)
  }, [])

  const fetchLogs = useCallback(async () => {
    try {
      const response = await axios.get('/api/logs', { params: { size: 50 } })
      const hits = response.data
      setLogs(hits)
      setSelectedLog((current) => current ? hits.find((log) => log._id === current._id) || current : current)
      retryCountRef.current = 0
      setRetryCount(0)
      setIsReconnecting(false)
      setIsLoading(false)
      scheduleNextFetch(INITIAL_POLL_INTERVAL)
    } catch (error) {
      console.error('Connection Error:', error)
      const nextRetry = retryCountRef.current + 1
      retryCountRef.current = nextRetry
      setRetryCount(nextRetry)
      setIsReconnecting(true)
      setIsLoading(false)
      scheduleNextFetch(computeBackoffDelay(nextRetry))
    }
  }, [scheduleNextFetch])

  useEffect(() => { fetchLogsRef.current = fetchLogs }, [fetchLogs])
  useEffect(() => {
    // The first poll must start after the callback ref is installed.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    fetchLogs()
    return () => timerRef.current && clearTimeout(timerRef.current)
  }, [fetchLogs])

  const metrics = useMemo(() => ({ total: logs.length, anomalies: logs.filter((log) => log.is_anomaly).length, critical: logs.filter((log) => isCritical(log.level)).length }), [logs])
  const visibleLogs = useMemo(() => {
    const term = query.trim().toLowerCase()
    return logs.filter((log) => {
      const matchesQuery = !term || [log.message, log.service, log.level, log.trace_id, log.host].filter(Boolean).some((value) => String(value).toLowerCase().includes(term))
      return matchesQuery && (severity === 'all' || (log.level || '').toLowerCase().includes(severity)) && (!anomalyOnly || log.is_anomaly)
    })
  }, [anomalyOnly, logs, query, severity])

  return <div className="app-shell">
    <header className="topbar"><div><p className="eyebrow">Operations workspace</p><h1>Log Analysis</h1></div>{isReconnecting && <span data-testid="reconnecting-status" aria-live="polite">Reconnecting in {Math.round(computeBackoffDelay(retryCount) / 1000)}s</span>}</header>
    <main className="workspace"><section className="explorer" aria-label="Log explorer">
      <div className="summary-row"><div className="summary-copy"><h2>Log explorer</h2><p>Metrics reflect the current retrieved window of {metrics.total} logs.</p></div><div className="metrics" aria-label="Current log window summary"><Metric label="Retrieved" value={metrics.total} /><Metric label="Anomalies" value={metrics.anomalies} emphasis="warning" /><Metric label="Errors" value={metrics.critical} emphasis="danger" /></div></div>
      <div className="toolbar"><label className="search-field"><Search size={16} aria-hidden="true" /><span className="sr-only">Search retrieved logs</span><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search message, service, trace ID, or host" /></label><label className="select-field"><span>Severity</span><select value={severity} onChange={(event) => setSeverity(event.target.value)}><option value="all">All levels</option><option value="error">Error</option><option value="warn">Warning</option><option value="info">Info</option><option value="success">Success</option></select></label><label className="checkbox-field"><input type="checkbox" checked={anomalyOnly} onChange={(event) => setAnomalyOnly(event.target.checked)} />Anomalies only</label><button className="refresh-button" type="button" onClick={fetchLogs}><RefreshCw size={15} aria-hidden="true" />Refresh</button></div>
      {isReconnecting && logs.length === 0 ? <div className="state-message error-state"><WifiOff size={18} aria-hidden="true" /><div><strong>Connection unavailable</strong><p>The dashboard will continue retrying automatically.</p></div></div> : isLoading ? <div className="state-message">Loading current log window…</div> : visibleLogs.length === 0 ? <div className="state-message">{logs.length ? 'No logs match the active filters.' : 'No logs have been retrieved yet.'}</div> : <LogTable logs={visibleLogs} selectedId={selectedLog?._id} onSelect={setSelectedLog} />}
    </section><aside className="detail-pane" aria-label="Incident details"><DetailPanel log={selectedLog} onClose={() => setSelectedLog(null)} /></aside></main>
  </div>
}
export default App
