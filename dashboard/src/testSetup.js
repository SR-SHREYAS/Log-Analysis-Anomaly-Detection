// Node 22 provides an experimental, unconfigured global localStorage that
// shadows jsdom's browser implementation in Vitest. Provide the browser API
// shape explicitly so frontend tests remain deterministic.
const values = new Map()

const localStorageMock = {
  getItem(key) {
    return values.has(String(key)) ? values.get(String(key)) : null
  },
  setItem(key, value) {
    values.set(String(key), String(value))
  },
  removeItem(key) {
    values.delete(String(key))
  },
  clear() {
    values.clear()
  },
}

Object.defineProperty(globalThis, 'localStorage', {
  configurable: true,
  value: localStorageMock,
})
