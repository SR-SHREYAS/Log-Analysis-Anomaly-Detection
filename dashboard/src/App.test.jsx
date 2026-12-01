import { render, screen, act, fireEvent } from '@testing-library/react'
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import axios from 'axios'
import App from './App'
vi.mock('axios')
describe('App polling and exploration', () => {
  beforeEach(() => { vi.useFakeTimers(); vi.clearAllMocks() })
  afterEach(() => vi.useRealTimers())
  it('polls, filters logs, and preserves the selected incident', async () => {
    const log = { _id: '1', message: 'Database connection refused', service: 'payments', level: 'error', is_anomaly: true, timestamp_log: 1700000000, ai_explanation: 'Investigate connection capacity.' }
    axios.get.mockResolvedValue({ data: [log] })
    await act(async () => render(<App />))
    fireEvent.click(screen.getByTestId('log-row'))
    expect(screen.getByText('Incident detail')).toBeDefined()
    fireEvent.change(screen.getByPlaceholderText('Search message, service, trace ID, or host'), { target: { value: 'payments' } })
    expect(screen.getAllByText('Database connection refused')).toHaveLength(2)
    await act(async () => vi.advanceTimersByTime(2000))
    expect(axios.get).toHaveBeenCalledTimes(2)
    expect(screen.getByText('Incident detail')).toBeDefined()
  })
  it('backs off after an API error', async () => {
    axios.get.mockRejectedValue(new Error('offline'))
    await act(async () => render(<App />))
    expect(screen.getByTestId('reconnecting-status')).toBeDefined()
    expect(screen.getByText('Connection unavailable')).toBeDefined()
  })
})
