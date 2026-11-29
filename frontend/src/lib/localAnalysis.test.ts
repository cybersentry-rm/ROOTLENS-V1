/** @vitest-environment jsdom */

import { describe, expect, it } from 'vitest'

import { analyzeTextInputs, createTextSource } from './localAnalysis'

function authEvent(timestamp: string | null, eventCode: string) {
  return {
    ...(timestamp ? { timestamp } : {}),
    eventCode,
    username: 'deploy',
    sourceIp: '203.0.113.17',
    hostname: 'edge-auth-01',
    message: eventCode === '4624' ? 'Successful logon' : 'Failed password',
  }
}

describe('timeline correlation', () => {
  it('only links a successful login when it follows the timestamped failure burst', async () => {
    const failures = Array.from({ length: 5 }, (_, index) =>
      authEvent(`2026-11-29T10:0${index}:00Z`, '4625'),
    )
    const result = await analyzeTextInputs([
      createTextSource('failures.json', JSON.stringify(failures)),
      createTextSource(
        'success.json',
        JSON.stringify([authEvent('2026-11-29T10:06:00Z', '4624')]),
      ),
    ])

    expect(result.chains).toHaveLength(1)
    expect(result.chains[0].title).toContain('followed by a successful login')
    expect(result.chains[0].steps.map((step) => step.eventIds.length)).toEqual([5, 1])
  })

  it('does not infer chronology from line numbers across files', async () => {
    const failures = Array.from({ length: 5 }, (_, index) =>
      authEvent(`2026-11-29T10:1${index}:00Z`, '4625'),
    )
    const result = await analyzeTextInputs([
      createTextSource('failures.json', JSON.stringify(failures)),
      createTextSource(
        'success.json',
        JSON.stringify([authEvent('2026-11-29T10:00:00Z', '4624')]),
      ),
    ])

    expect(result.chains).toHaveLength(1)
    expect(result.chains[0].title).toBe('Repeated authentication failures')
    expect(result.chains[0].steps).toHaveLength(1)
  })

  it('does not create a time-window alert when timestamps are missing', async () => {
    const events = Array.from({ length: 5 }, () => authEvent(null, '4625'))
    const result = await analyzeTextInputs([
      createTextSource('unknown-time.json', JSON.stringify(events)),
    ])

    expect(result.chains).toEqual([])
  })
})
