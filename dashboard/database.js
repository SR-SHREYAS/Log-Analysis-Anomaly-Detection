import oracledb from 'oracledb'

oracledb.outFormat = oracledb.OUT_FORMAT_OBJECT
// Thin mode is intentional: do not call initOracleClient() in this project.
oracledb.fetchAsString = [oracledb.CLOB]

let pool

function positiveInteger(name, defaultValue) {
  const parsed = Number.parseInt(process.env[name] || String(defaultValue), 10)
  return Number.isInteger(parsed) && parsed > 0 ? parsed : defaultValue
}

export async function initializeDatabase() {
  if (pool) return pool
  const password = process.env.ORACLE_APP_PASSWORD
  if (!password) throw new Error('ORACLE_APP_PASSWORD must be configured')
  pool = await oracledb.createPool({
    user: process.env.ORACLE_USER || 'sentinel_app',
    password,
    connectString: process.env.ORACLE_CONNECT_STRING || 'localhost:1521/FREEPDB1',
    poolMin: positiveInteger('ORACLE_POOL_MIN', 1),
    poolMax: positiveInteger('ORACLE_POOL_MAX', 4),
    poolIncrement: 1,
    poolTimeout: 60,
    queueTimeout: 10000,
    pingInterval: 60,
    stmtCacheSize: 20,
  })
  try {
    await checkDatabaseReady()
    return pool
  } catch (error) {
    await pool.close(0)
    pool = undefined
    throw error
  }
}

export function getDatabasePool() {
  if (!pool) throw new Error('Oracle connection pool is not initialized')
  return pool
}

export async function checkDatabaseReady() {
  const connection = await getDatabasePool().getConnection()
  try {
    await connection.execute('SELECT 1 FROM logs WHERE 1 = 0')
  } finally {
    await connection.close()
  }
}

export async function closeDatabase() {
  if (!pool) return
  const currentPool = pool
  pool = undefined
  await currentPool.close(10)
}

// Explicit test seam: production code never injects a pool.
export function setDatabasePoolForTest(testPool) {
  pool = testPool
}
