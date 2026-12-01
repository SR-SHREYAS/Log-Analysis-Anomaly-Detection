// @vitest-environment node
import { describe, expect, it, vi } from 'vitest'
import request from 'supertest'
import { setDatabasePoolForTest } from './database.js'
import { app, normalizeSize } from './server.js'

function installPool({ rows = [], executeError } = {}) {
  const connection = {
    execute: vi.fn(async () => {
      if (executeError) throw executeError
      return { rows }
    }),
    close: vi.fn(async () => {}),
  }
  const pool = { getConnection: vi.fn(async () => connection) }
  setDatabasePoolForTest(pool)
  return { pool, connection }
}

describe('GET /api/health', () => {
  it('returns ok when the Oracle schema is queryable', async () => {
    installPool()
    const res = await request(app).get('/api/health')
    expect(res.status).toBe(200)
    expect(res.body).toEqual({ status: 'ok' })
  })

  it('reports unavailable when Oracle is unavailable', async () => {
    installPool({ executeError: new Error('connection refused') })
    const res = await request(app).get('/api/health')
    expect(res.status).toBe(503)
    expect(res.body.status).toBe('unhealthy')
  })
})

describe('GET /api/logs', () => {
  const rows = [
    {
      _id: '00112233445566778899AABBCCDDEEFF',
      message: 'Error', service: 'api', level: 'error', trace_id: '', host: '',
      timestamp_log: 1716912330, is_anomaly: 1, ai_explanation: 'Check database',
      cluster_id: 7, timestamp_processed: 1716912330.125,
    },
  ]

  it('returns the established bare-array log contract from Oracle', async () => {
    const { connection } = installPool({ rows })
    const res = await request(app).get('/api/logs')
    expect(res.status).toBe(200)
    expect(res.body).toEqual([{ ...rows[0], is_anomaly: true }])
    expect(connection.execute.mock.calls[0][1]).toEqual({ row_limit: 50 })
    expect(connection.close).toHaveBeenCalledOnce()
  })

  it('caps result size at 200 and normalizes invalid values', async () => {
    const { connection } = installPool()
    await request(app).get('/api/logs?size=999')
    expect(connection.execute.mock.calls[0][1]).toEqual({ row_limit: 200 })
    await request(app).get('/api/logs?size=-5')
    expect(connection.execute.mock.calls[1][1]).toEqual({ row_limit: 1 })
    await request(app).get('/api/logs?size=bad')
    expect(connection.execute.mock.calls[2][1]).toEqual({ row_limit: 50 })
  })

  it('returns 502 on an Oracle error', async () => {
    installPool({ executeError: new Error('database unavailable') })
    const res = await request(app).get('/api/logs')
    expect(res.status).toBe(502)
    expect(res.body.error).toContain('Failed to fetch logs')
  })

  it('normalizes null Oracle values to the existing dashboard defaults', async () => {
    installPool({
      rows: [{
        _id: '1', message: null, service: null, level: null, trace_id: null, host: null,
        timestamp_log: null, is_anomaly: 0, ai_explanation: null, cluster_id: null,
        timestamp_processed: 1.5,
      }],
    })
    const res = await request(app).get('/api/logs')
    expect(res.body[0]).toMatchObject({
      message: '', service: 'unknown', level: 'unknown', trace_id: '', host: '',
      timestamp_log: null, is_anomaly: false, ai_explanation: 'Normal',
    })
  })
})

describe('normalizeSize', () => {
  it('uses the dashboard defaults and safe bounds', () => {
    expect(normalizeSize()).toBe(50)
    expect(normalizeSize('50')).toBe(50)
    expect(normalizeSize('1.5')).toBe(50)
    expect(normalizeSize('0')).toBe(1)
  })
})
