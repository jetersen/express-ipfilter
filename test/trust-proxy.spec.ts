import { describe, it } from 'vite-plus/test'
import { IpFilter } from '../src/index'
import { createReq, expectAllowed, expectDenied, type MockReq } from './helpers'

describe('trustProxy and forwarded headers', () => {
  it('should ignore x-forwarded-for when trustProxy is false (default)', () => {
    const ipfilter = IpFilter(['127.0.0.1'], { log: false })
    expectDenied(ipfilter, createReq('127.0.0.1', { headers: { 'x-forwarded-for': '127.0.0.2' } }))
  })

  it('should support reading custom headers via detectIp', () => {
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: false,
      detectIp: (r) => {
        const header = r.headers['cf-connecting-ip']
        return typeof header === 'string' ? header : (r.socket.remoteAddress ?? '')
      },
    })
    expectAllowed(
      ipfilter,
      createReq('127.0.0.1', { headers: { 'cf-connecting-ip': '127.0.0.2' } }),
    )
  })

  it('should support legacy req.connection fallback', () => {
    const ipfilter = IpFilter(['127.0.0.1'], { log: false, trustProxy: true })
    const legacyReq: MockReq = {
      headers: {},
      connection: { remoteAddress: '127.0.0.1' },
    }
    expectDenied(ipfilter, legacyReq)
  })

  it('should compile trustProxy function', () => {
    const ipfilter = IpFilter('10.0.0.1', {
      mode: 'deny',
      log: false,
      trustProxy: (addr) => addr === '127.0.0.1',
    })
    expectDenied(ipfilter, createReq('127.0.0.1', { headers: { 'x-forwarded-for': '10.0.0.1' } }))
    expectAllowed(ipfilter, createReq('127.0.0.1', { headers: { 'x-forwarded-for': '10.0.0.2' } }))
  })

  it('should compile trustProxy hop count', () => {
    const ipfilter = IpFilter('10.0.0.1', {
      mode: 'deny',
      log: false,
      trustProxy: 1,
    })
    expectDenied(ipfilter, createReq('127.0.0.1', { headers: { 'x-forwarded-for': '10.0.0.1' } }))
    expectAllowed(
      ipfilter,
      createReq('127.0.0.1', {
        headers: { 'x-forwarded-for': '10.0.0.1, 10.0.0.2' },
      }),
    )
  })

  it('should compile trustProxy comma-separated strings with optional spaces', () => {
    const ipfilter = IpFilter('10.0.0.1', {
      mode: 'deny',
      log: false,
      trustProxy: '127.0.0.1, 127.0.0.2',
    })
    expectDenied(ipfilter, createReq('127.0.0.2', { headers: { 'x-forwarded-for': '10.0.0.1' } }))
    expectAllowed(ipfilter, createReq('127.0.0.3', { headers: { 'x-forwarded-for': '10.0.0.1' } }))
  })
})
