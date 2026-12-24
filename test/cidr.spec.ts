import type { RequestHandler } from 'express'
import { beforeEach, describe, it } from 'vite-plus/test'
import { IpFilter } from '../src/index'
import { createReq, expectAllowed, expectDenied, type MockReq } from './helpers'

describe('using cidr block', () => {
  let ipfilter: RequestHandler
  let req: MockReq

  describe('enforcing whitelist restrictions', () => {
    beforeEach(() => {
      // Ip range: 127.0.0.0 - 127.0.0.15
      ipfilter = IpFilter(['127.0.0.1/28'], {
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

    it('should allow whitelisted forwarded ips with ports', () => {
      req.headers['x-forwarded-for'] = '127.0.0.1:23456'
      expectAllowed(ipfilter, req)
    })

    it('should deny all non-whitelisted ips', () => {
      req.socket!.remoteAddress = '127.0.0.17'
      expectDenied(ipfilter, req)
    })

    it('should deny all non-whitelisted forwarded ips', () => {
      req.headers['x-forwarded-for'] = '127.0.0.17'
      expectDenied(ipfilter, req)
    })
  })

  describe('enforcing IP address blacklist restrictions', () => {
    beforeEach(() => {
      ipfilter = IpFilter(['127.0.0.1/28'], {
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
})

describe('an array of cidr blocks', () => {
  it('should deny blacklisted ips across multiple cidr blocks', () => {
    const ipfilter = IpFilter(['72.30.0.0/26', '127.0.0.1/24'], {
      mode: 'deny',
      log: false,
    })
    expectDenied(ipfilter, createReq('127.0.0.1'))
  })

  it('should allow whitelisted ips across multiple cidr blocks', () => {
    const ipfilter = IpFilter(['72.30.0.0/26', '127.0.0.1/24'], {
      mode: 'allow',
      log: false,
    })
    expectAllowed(ipfilter, createReq('127.0.0.1'))
  })
})

describe('cidr boundary checks', () => {
  describe('IPv4 /28 boundaries', () => {
    let ipfilter: RequestHandler

    beforeEach(() => {
      // 192.168.1.0/28 covers 192.168.1.0 - 192.168.1.15
      ipfilter = IpFilter(['192.168.1.0/28'], { log: false, mode: 'allow' })
    })

    it('should allow ip at network address', () => {
      expectAllowed(ipfilter, createReq('192.168.1.0'))
    })

    it('should allow ip at broadcast address', () => {
      expectAllowed(ipfilter, createReq('192.168.1.15'))
    })

    it('should allow ip in middle of block', () => {
      expectAllowed(ipfilter, createReq('192.168.1.8'))
    })

    it('should deny ip one above block', () => {
      expectDenied(ipfilter, createReq('192.168.1.16'))
    })

    it('should deny ip in different subnet', () => {
      expectDenied(ipfilter, createReq('192.168.2.1'))
    })
  })

  describe('IPv6 /64 boundaries', () => {
    let ipfilter: RequestHandler

    beforeEach(() => {
      ipfilter = IpFilter(['2001:db8:1234:5678::/64'], {
        log: false,
        mode: 'allow',
      })
    })

    it('should allow ip within the /64 block', () => {
      expectAllowed(ipfilter, createReq('2001:db8:1234:5678::1'))
    })

    it('should allow ip at end of /64 block', () => {
      expectAllowed(ipfilter, createReq('2001:db8:1234:5678:ffff:ffff:ffff:ffff'))
    })

    it('should deny ip in different /64 block', () => {
      expectDenied(ipfilter, createReq('2001:db8:1234:5679::1'))
    })

    it('should deny IPv4 address against IPv6 cidr', () => {
      expectDenied(ipfilter, createReq('192.168.1.1'))
    })
  })

  describe('IPv6 /128 single address', () => {
    const ipfilter = IpFilter(['2001:db8::1/128'], { log: false, mode: 'allow' })

    it('should allow the exact address', () => {
      expectAllowed(ipfilter, createReq('2001:db8::1'))
    })

    it('should deny any other address', () => {
      expectDenied(ipfilter, createReq('2001:db8::2'))
    })
  })

  describe('IPv4 /32 single address', () => {
    const ipfilter = IpFilter(['10.0.0.1/32'], { log: false, mode: 'allow' })

    it('should allow the exact address', () => {
      expectAllowed(ipfilter, createReq('10.0.0.1'))
    })

    it('should deny any other address', () => {
      expectDenied(ipfilter, createReq('10.0.0.2'))
    })
  })

  it('should handle malformed CIDR prefixes and empty client IP gracefully', () => {
    const outOfRange = IpFilter(['127.0.0.0/99'], { mode: 'allow', log: false })
    const nonNumeric = IpFilter(['127.0.0.0/8abc'], { mode: 'allow', log: false })
    const extraSlash = IpFilter(['127.0.0.0/8/16'], { mode: 'allow', log: false })
    const validCidr = IpFilter(['127.0.0.0/8'], { mode: 'allow', log: false })

    expectDenied(outOfRange, createReq('127.0.0.1'))
    expectDenied(nonNumeric, createReq('127.0.0.1'))
    expectDenied(extraSlash, createReq('127.0.0.1'))
    expectDenied(validCidr, createReq(''))
  })
})
