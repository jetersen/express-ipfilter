import type { Request, RequestHandler } from 'express'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vite-plus/test'
import { IpDeniedError, IpFilter } from '../src/index'
import { createReq, expectAllowed, expectDenied, type MockReq } from './helpers'

afterEach(() => {
  vi.restoreAllMocks()
})

describe('enforcing IP address blacklist restrictions', () => {
  let ipfilter: RequestHandler
  let req: MockReq

  beforeEach(() => {
    ipfilter = IpFilter(['127.0.0.1'], { log: false, trustProxy: true })
    req = createReq()
  })

  it('should allow all non-blacklisted ips', () => {
    req.socket!.remoteAddress = '127.0.0.2'
    expectAllowed(ipfilter, req)
  })

  it('should allow all non-blacklisted IPv6 ips', () => {
    req.socket!.remoteAddress = '::1'
    expectAllowed(ipfilter, req)
  })

  it('should allow all non-blacklisted IPv4 ips through the IPv6 standard', () => {
    req.socket!.remoteAddress = '::ffff:127.0.0.2'
    expectAllowed(ipfilter, req)
  })

  it('should allow all non-blacklisted forwarded ips', () => {
    req.headers['x-forwarded-for'] = '127.0.0.2'
    expectAllowed(ipfilter, req)
  })

  it('should allow all multiple non-blacklisted forwarded ips', () => {
    req.headers['x-forwarded-for'] = '127.0.0.2, 127.0.0.3'
    expectAllowed(ipfilter, req)
  })

  it('should deny all blacklisted ips', () => {
    req.socket!.remoteAddress = '127.0.0.1'
    expectDenied(ipfilter, req)
  })

  it('should deny all blacklisted forwarded ips', () => {
    req.headers['x-forwarded-for'] = '127.0.0.1'
    expectDenied(ipfilter, req)
  })

  it('should deny all blacklisted ips when no options passed', () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})
    ipfilter = IpFilter(['127.0.0.1'])
    req.socket!.remoteAddress = '127.0.0.1'
    expectDenied(ipfilter, req)
    expect(logSpy).toHaveBeenCalledWith('Access denied to IP address: 127.0.0.1')
  })
})

describe('with no ips', () => {
  let req: MockReq

  beforeEach(() => {
    req = createReq('127.0.0.1')
  })

  describe('with a whitelist', () => {
    it('should deny when ip list is empty', () => {
      const ipfilter = IpFilter([], { mode: 'allow', log: false })
      expectDenied(ipfilter, req)
    })

    it('should deny when mode is uppercase ALLOW and list is empty', () => {
      const ipfilter = IpFilter([], { mode: 'ALLOW' as 'allow', log: false })
      expectDenied(ipfilter, req)
    })

    it('should deny when ips is undefined', () => {
      const ipfilter = IpFilter(undefined, { mode: 'allow', log: false })
      expectDenied(ipfilter, req)
    })
  })

  describe('with a blacklist', () => {
    it('should allow when ip list is empty', () => {
      const ipfilter = IpFilter([], { mode: 'deny', log: false })
      expectAllowed(ipfilter, req)
    })

    it('should allow when ips is undefined', () => {
      const ipfilter = IpFilter(undefined, { mode: 'deny', log: false })
      expectAllowed(ipfilter, req)
    })
  })
})

describe('enforcing IP address whitelist restrictions', () => {
  let ipfilter: RequestHandler
  let req: MockReq

  beforeEach(() => {
    ipfilter = IpFilter(['127.0.0.1'], {
      log: false,
      mode: 'allow',
      trustProxy: true,
    })
    req = createReq()
  })

  it('should allow whitelisted ips', () => {
    req.socket!.remoteAddress = '127.0.0.1'
    expectAllowed(ipfilter, req)
  })

  it('should allow whitelisted forwarded ips', () => {
    req.headers['x-forwarded-for'] = '127.0.0.1'
    expectAllowed(ipfilter, req)
  })

  it('should allow whitelisted port ips', () => {
    req.socket!.remoteAddress = '127.0.0.1:84849'
    expectAllowed(ipfilter, req)
  })

  it('should deny all non-whitelisted ips', () => {
    req.socket!.remoteAddress = '127.0.0.2'
    expectDenied(ipfilter, req)
  })

  it('should deny all non-whitelisted forwarded ips', () => {
    req.headers['x-forwarded-for'] = '127.0.0.2'
    expectDenied(ipfilter, req)
  })
})

describe('no ip address can be found', () => {
  it('should deny requests in allow mode', () => {
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: false,
      mode: 'allow',
      excluding: ['/foo.*'],
    })
    expectDenied(ipfilter, createReq('', { url: '/bar' }))
  })
})

describe('invalid ip constraints at runtime', () => {
  it('should treat non-string non-array entries as non-matching', () => {
    const allowFilter = IpFilter([null as unknown as string], {
      log: false,
      mode: 'allow',
    })
    const denyFilter = IpFilter([null as unknown as string], {
      log: false,
      mode: 'deny',
    })
    expectDenied(allowFilter, createReq('127.0.0.1'))
    expectAllowed(denyFilter, createReq('127.0.0.1'))
  })

  it('should handle empty ranges and non-string range bounds safely', () => {
    const emptyRange = IpFilter([[]], { log: false, mode: 'allow' })
    const invalidBounds = IpFilter([[123 as unknown as string, 456 as unknown as string]], {
      log: false,
      mode: 'allow',
    })
    expectDenied(emptyRange, createReq('127.0.0.1'))
    expectDenied(invalidBounds, createReq('127.0.0.1'))
  })

  it('should not match undetected client IP against empty or invalid explicit entries', () => {
    const emptyEntry = IpFilter([''], { log: false, mode: 'allow' })
    const invalidSingleRange = IpFilter([[123 as unknown as string]], {
      log: false,
      mode: 'allow',
    })
    expectDenied(emptyEntry, createReq(''))
    expectDenied(invalidSingleRange, createReq(''))
  })

  it('should handle bracketed IPv6 without port and reject malformed brackets or non-numeric suffixes', () => {
    const v4Filter = IpFilter(['127.0.0.1'], { log: false, mode: 'allow' })
    const v6Filter = IpFilter(['::1'], { log: false, mode: 'allow' })
    expectAllowed(v6Filter, createReq('[::1]'))
    expectDenied(v4Filter, createReq('127.0.0.1:notaport'))
    expectDenied(v6Filter, createReq('[::1'))
    expectDenied(v6Filter, createReq('[::1]:notaport'))
    expectDenied(v6Filter, createReq('[::1]garbage'))
  })

  it('should fall back to defaults when option fields are explicitly undefined', () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})
    const filter = IpFilter(['127.0.0.1'], {
      mode: undefined,
      log: undefined,
      logF: undefined,
      excluding: undefined,
      trustProxy: undefined,
      detectIp: undefined,
    })
    expectDenied(filter, createReq('127.0.0.1'))
    expectAllowed(filter, createReq('127.0.0.2'))
    expect(logSpy).toHaveBeenCalledTimes(2)
  })

  it('should accept readonly arrays in TypeScript', () => {
    const ips = ['127.0.0.1', ['10.0.0.1', '10.0.0.5']] as const
    const excluding = ['/health'] as const
    const trustProxy = ['127.0.0.1'] as const
    const filter = IpFilter(ips, {
      mode: 'allow',
      log: false,
      excluding,
      trustProxy,
    })
    expectAllowed(filter, createReq('127.0.0.1', { headers: { 'x-forwarded-for': '10.0.0.3' } }))
    expectAllowed(filter, createReq('192.0.2.1', { url: '/health' }))
    expectDenied(filter, createReq('192.0.2.1', { url: '/admin' }))
  })
})

describe('using a custom ip detection function', () => {
  it('should find the ip correctly', () => {
    const ipfilter = IpFilter(['127.0.0.1'], {
      detectIp: (req: Request) => (req.socket.remoteAddress ?? '').replace(/\//g, '.'),
      log: false,
    })
    expectDenied(ipfilter, createReq('127/0/0/1'))
  })
})

describe('using ips as a function', () => {
  it('should invoke the ips callback only once per request', () => {
    const getIps = vi.fn<() => string[]>(() => ['127.0.0.1'])
    const ipfilter = IpFilter(getIps, { mode: 'allow', log: false })
    expectAllowed(ipfilter, createReq('127.0.0.1'))
    expect(getIps).toHaveBeenCalledTimes(1)
  })

  describe('with a whitelist', () => {
    const ipfilter = IpFilter(() => ['127.0.0.1'], {
      mode: 'allow',
      log: false,
    })

    it('should allow', () => {
      expectAllowed(ipfilter, createReq('127.0.0.1'))
    })

    it('should deny', () => {
      expectDenied(ipfilter, createReq('127.0.0.2'))
    })
  })

  describe('with a blacklist', () => {
    const ipfilter = IpFilter(() => ['127.0.0.1'], {
      mode: 'deny',
      log: false,
    })

    it('should allow', () => {
      expectAllowed(ipfilter, createReq('127.0.0.2'))
    })

    it('should deny', () => {
      expectDenied(ipfilter, createReq('127.0.0.1'))
    })
  })
})

describe('IpDeniedError', () => {
  it('should have custom message and 403 status codes', () => {
    const err = new IpDeniedError('custom message', { ip: '127.0.0.1' })
    expect(err).toBeInstanceOf(IpDeniedError)
    expect(err).toBeInstanceOf(Error)
    expect(err.message).toBe('custom message')
    expect(err.status).toBe(403)
    expect(err.statusCode).toBe(403)
    expect(err.extra).toEqual({ ip: '127.0.0.1' })
  })

  it('should have default message when none provided', () => {
    const err = new IpDeniedError()
    expect(err).toBeInstanceOf(IpDeniedError)
    expect(err.message).toBe('The requesting IP was denied')
  })
})
