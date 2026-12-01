import express from 'express'
import { fileURLToPath } from 'url'
import { dirname, join } from 'path'
import {
  checkDatabaseReady,
  closeDatabase,
  getDatabasePool,
  initializeDatabase,
} from './database.js'

const __filename = fileURLToPath(import.meta.url)
const __dirname = dirname(__filename)
const PORT = process.env.PORT || 3001

const LOGS_SQL = `
  SELECT * FROM (
    SELECT
      RAWTOHEX(log_id) AS "_id",
      message AS "message",
      NVL(service, 'unknown') AS "service",
      NVL("level", 'unknown') AS "level",
      NVL(trace_id, '') AS "trace_id",
      NVL(host, '') AS "host",
      timestamp_log AS "timestamp_log",
      CASE is_anomaly WHEN 'Y' THEN 1 ELSE 0 END AS "is_anomaly",
      NVL(ai_explanation, 'Normal') AS "ai_explanation",
      cluster_id AS "cluster_id",
      timestamp_processed AS "timestamp_processed"
    FROM logs
    ORDER BY timestamp_log DESC NULLS LAST, log_id DESC
  ) WHERE ROWNUM <= :row_limit
`

function normalizeSize(value) {
  if (value === undefined) return 50
  const parsed = Number(value)
  if (!Number.isInteger(parsed)) return 50
  return Math.min(Math.max(parsed, 1), 200)
}

function mapLog(row) {
  return {
    ...row,
    message: row.message ?? '',
    service: row.service ?? 'unknown',
    level: row.level ?? 'unknown',
    trace_id: row.trace_id ?? '',
    host: row.host ?? '',
    is_anomaly: Boolean(row.is_anomaly),
    ai_explanation: row.ai_explanation ?? 'Normal',
    timestamp_log: row.timestamp_log === null ? null : Number(row.timestamp_log),
    timestamp_processed: Number(row.timestamp_processed),
  }
}

const app = express()
app.use(express.json())

app.get('/api/health', async (_req, res) => {
  try {
    await checkDatabaseReady()
    res.json({ status: 'ok' })
  } catch (err) {
    console.error('Oracle health check failed:', err.message)
    res.status(503).json({ status: 'unhealthy', error: 'Database unavailable' })
  }
})

app.get('/api/logs', async (req, res) => {
  let connection
  try {
    connection = await getDatabasePool().getConnection()
    const result = await connection.execute(LOGS_SQL, {
      row_limit: normalizeSize(req.query.size),
    })
    res.json((result.rows || []).map(mapLog))
  } catch (err) {
    console.error('Oracle query failed:', err.message)
    res.status(502).json({ error: 'Failed to fetch logs' })
  } finally {
    if (connection) await connection.close()
  }
})

const distPath = join(__dirname, 'dist')
app.use(express.static(distPath))

app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return next()
  res.sendFile(join(distPath, 'index.html'), (err) => {
    if (err) next()
  })
})

const isMain = process.argv[1] === __filename
if (isMain) {
  initializeDatabase()
    .then(() => {
      const server = app.listen(PORT, () => {
        console.log(
          `Log Analysis & Anomaly Detection dashboard running on http://localhost:${PORT}`,
        )
        console.log('Connected to Oracle Database in Thin mode')
      })
      const shutdown = () => {
        server.close(async () => {
          await closeDatabase()
          process.exit(0)
        })
      }
      process.once('SIGTERM', shutdown)
      process.once('SIGINT', shutdown)
    })
    .catch((err) => {
      console.error('Oracle initialization failed:', err.message)
      process.exit(1)
    })
}

export { app, LOGS_SQL, normalizeSize }
