import type { RequestHandler } from 'express'
import { beforeEach, describe, it } from 'vite-plus/test'
import { IpFilter } from '../src/index'
import { createReq, expectAllowed, expectDenied, type MockReq } from './helpers'

describe('using ranges', () => {
  let ipfilter: RequestHandler
  let req: MockReq

  describe('enforcing whitelist restrictions', () => {
    beforeEach(() => {
      ipfilter = IpFilter([['127.0.0.1', '127.0.0.3']], {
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

    it('should allow whitelisted ips with port numbers', () => {
      req.socket!.remoteAddress = '127.0.0.1:93923'
      expectAllowed(ipfilter, req)
    })

    it('should allow whitelisted forwarded ips', () => {
      req.headers['x-forwarded-for'] = '127.0.0.1'
      expectAllowed(ipfilter, req)
    })

    it('should allow whitelisted forwarded ips with ports', () => {
      req.headers['x-forwarded-for'] = '127.0.0.1:23456'
      expectAllowed(ipfilter, req)
    })

    it('should deny all non-whitelisted ips', () => {
      req.socket!.remoteAddress = '127.0.0.17'
      expectDenied(ipfilter, req)
    })

    it('should deny all non-whitelisted ips with ports', () => {
      req.socket!.remoteAddress = '127.0.0.17:23456'
      expectDenied(ipfilter, req)
    })

    it('should deny all non-whitelisted forwarded ips', () => {
      req.headers['x-forwarded-for'] = '127.0.0.17'
      expectDenied(ipfilter, req)
    })

    it('should deny all non-whitelisted forwarded ips with ports', () => {
      req.headers['x-forwarded-for'] = '127.0.0.17:23456'
      expectDenied(ipfilter, req)
    })
  })

  describe('enforcing ip restrictions with only one ip in the range', () => {
    const filter = IpFilter([['127.0.0.1']], { log: false, mode: 'allow' })

    it('should allow whitelisted ips', () => {
      expectAllowed(filter, createReq('127.0.0.1'))
    })

    it('should deny all non-whitelisted ips', () => {
      expectDenied(filter, createReq('127.0.0.17'))
    })
  })

  describe('enforcing IP address blacklist restrictions', () => {
    beforeEach(() => {
      ipfilter = IpFilter([['127.0.0.1', '127.0.0.3']], {
        log: false,
        trustProxy: true,
      })
      req = createReq()
    })

    it('should allow all non-blacklisted ips', () => {
      req.socket!.remoteAddress = '127.0.0.17'
      expectAllowed(ipfilter, req)
    })

    it('should allow all non-blacklisted forwarded ips', () => {
      req.headers['x-forwarded-for'] = '127.0.0.17'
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
  })

  describe('enforcing IPv6 range restrictions with a whitelist', () => {
    const filter = IpFilter([['2001:4860:8006::1', '2001:4860:8006::ff']], {
      log: false,
      mode: 'allow',
    })

    it('should allow IPv6 ip at start of range', () => {
      expectAllowed(filter, createReq('2001:4860:8006::1'))
    })

    it('should allow IPv6 ip at end of range', () => {
      expectAllowed(filter, createReq('2001:4860:8006::ff'))
    })

    it('should allow IPv6 ip within range', () => {
      expectAllowed(filter, createReq('2001:4860:8006::62'))
    })

    it('should deny IPv6 ip below range', () => {
      expectDenied(filter, createReq('2001:4860:8005::ffff'))
    })

    it('should deny IPv6 ip above range', () => {
      expectDenied(filter, createReq('2001:4860:8006::100'))
    })

    it('should allow bracketed IPv6 with port', () => {
      expectAllowed(filter, createReq('[2001:4860:8006::62]:3000'))
    })

    it('should deny bracketed IPv6 with port outside range', () => {
      expectDenied(filter, createReq('[2001:4860:8006::100]:3000'))
    })

    it('should not confuse IPv6 address ending in digits with port', () => {
      expectAllowed(filter, createReq('2001:4860:8006::62'))
    })
  })

  describe('enforcing IPv6 range restrictions with a blacklist', () => {
    const filter = IpFilter([['2001:4860:8006::1', '2001:4860:8006::ff']], {
      log: false,
      mode: 'deny',
    })

    it('should deny IPv6 ip within range', () => {
      expectDenied(filter, createReq('2001:4860:8006::62'))
    })

    it('should allow IPv6 ip outside range', () => {
      expectAllowed(filter, createReq('2001:4860:8006::100'))
    })
  })

  describe('IPv4 range against IPv6 addresses', () => {
    const filter = IpFilter([['127.0.0.1', '127.0.0.255']], {
      log: false,
      mode: 'allow',
    })

    it('should deny native IPv6 address against IPv4 range', () => {
      expectDenied(filter, createReq('2001:4860:8006::62'))
    })

    it('should allow IPv4-mapped IPv6 address against IPv4 range', () => {
      expectAllowed(filter, createReq('::ffff:127.0.0.1'))
    })
  })

  describe('stripping ports from IPv4-mapped IPv6 addresses', () => {
    const filter = IpFilter([['::ffff:127.0.0.1', '::ffff:127.0.0.255']], {
      log: false,
      mode: 'allow',
    })

    it('should allow IPv4-mapped IPv6 address in range', () => {
      expectAllowed(filter, createReq('::ffff:127.0.0.1'))
    })

    it('should allow IPv4-mapped IPv6 address with port in range', () => {
      expectAllowed(filter, createReq('::ffff:127.0.0.1:3000'))
    })

    it('should deny IPv4-mapped IPv6 address with port outside range', () => {
      expectDenied(filter, createReq('::ffff:127.0.1.1:3000'))
    })
  })

  describe('range boundary checks', () => {
    const filter = IpFilter([['192.168.1.10', '192.168.1.20']], {
      log: false,
      mode: 'allow',
    })

    it('should allow ip at start of range', () => {
      expectAllowed(filter, createReq('192.168.1.10'))
    })

    it('should allow ip at end of range', () => {
      expectAllowed(filter, createReq('192.168.1.20'))
    })

    it('should allow ip in middle of range', () => {
      expectAllowed(filter, createReq('192.168.1.15'))
    })

    it('should deny ip one below range', () => {
      expectDenied(filter, createReq('192.168.1.9'))
    })

    it('should deny ip one above range', () => {
      expectDenied(filter, createReq('192.168.1.21'))
    })
  })
})

describe('mixing different types of filters', () => {
  const ips = [
    '127.0.0.1',
    '192.168.1.3/28',
    '2001:4860:8006::62',
    '2001:4860:8007::62/64',
    ['127.0.0.3', '127.0.0.35'],
  ]

  describe('with a whitelist', () => {
    const filter = IpFilter(ips, { mode: 'allow', log: false })

    it('should allow explicit IPv4 ips', () => {
      expectAllowed(filter, createReq('127.0.0.1'))
    })

    it('should allow IPv4 ips in a cidr block', () => {
      expectAllowed(filter, createReq('192.168.1.1'))
    })

    it('should allow IPv4 ips in a range', () => {
      expectAllowed(filter, createReq('127.0.0.20'))
    })

    it('should allow explicit IPv6 ips', () => {
      expectAllowed(filter, createReq('2001:4860:8006::62'))
    })

    it('should allow IPv6 ips in a cidr block', () => {
      expectAllowed(filter, createReq('2001:4860:8007:0::62'))
    })
  })

  describe('with a blacklist', () => {
    const filter = IpFilter(ips, { mode: 'deny', log: false })

    it('should deny explicit IPv4 ips', () => {
      expectDenied(filter, createReq('127.0.0.1'))
    })

    it('should deny IPv4 ips in a cidr block', () => {
      expectDenied(filter, createReq('192.168.1.15'))
    })

    it('should deny explicit IPv6 ips', () => {
      expectDenied(filter, createReq('2001:4860:8006::62'))
    })

    it('should deny IPv6 ips in a cidr block', () => {
      expectDenied(filter, createReq('2001:4860:8007:0::62'))
    })

    it('should deny IPv4 ips in a range', () => {
      expectDenied(filter, createReq('127.0.0.15'))
    })
  })
})
