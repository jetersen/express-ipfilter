import http from 'node:http'
import type { Request, Response } from 'express'
import { describe, expect, it } from 'vite-plus/test'
import { IpDeniedError, IpFilter } from '../src/index'
import { createReq, expectAllowed, expectDenied } from './helpers'

const runDualStackRequest = (
  ips: Parameters<typeof IpFilter>[0],
  opts?: Parameters<typeof IpFilter>[1],
) =>
  new Promise<{ statusCode: number | undefined; body: string }>((resolve, reject) => {
    const middleware = IpFilter(ips, { log: false, ...opts })
    const server = http.createServer((req, res) => {
      middleware(req as unknown as Request, res as unknown as Response, (err?: unknown) => {
        if (err) {
          res.statusCode = err instanceof IpDeniedError ? err.statusCode : 403
          res.end(err instanceof Error ? err.message : 'denied')
          return
        }
        res.statusCode = 200
        res.end('ok')
      })
    })
    server.listen(0, () => {
      const address = server.address()
      if (!address || typeof address === 'string') {
        server.close(() => reject(new Error('Expected TCP server address')))
        return
      }
      http
        .get(`http://127.0.0.1:${address.port}/admin`, (res) => {
          let body = ''
          res.on('data', (chunk) => {
            body += String(chunk)
          })
          res.on('end', () => {
            server.close(() => resolve({ statusCode: res.statusCode, body }))
          })
        })
        .on('error', (err) => {
          server.close(() => reject(err))
        })
    })
  })

describe('IPv4-mapped IPv6 address normalization', () => {
  describe('explicit IP matching', () => {
    it('should deny IPv4-mapped IPv6 addresses against IPv4 deny entry', () => {
      const filter = IpFilter(['127.0.0.1'], { mode: 'deny', log: false })
      expectDenied(filter, createReq('::ffff:127.0.0.1'))
      expectDenied(filter, createReq('::FFFF:127.0.0.1'))
      expectDenied(filter, createReq('::ffff:7f00:1'))
      expectDenied(filter, createReq('0:0:0:0:0:ffff:127.0.0.1'))
      expectDenied(filter, createReq('::ffff:127.0.0.1:3000'))
      expectDenied(filter, createReq('[::ffff:127.0.0.1]:3000'))
    })

    it('should allow non-matching IPv4-mapped IPv6 and native IPv6 addresses in deny mode', () => {
      const filter = IpFilter(['127.0.0.1'], { mode: 'deny', log: false })
      expectAllowed(filter, createReq('::ffff:10.0.0.1'))
      expectAllowed(filter, createReq('::1'))
    })

    it('should allow IPv4-mapped IPv6 address against IPv4 allow entry', () => {
      const filter = IpFilter(['127.0.0.1'], { mode: 'allow', log: false })
      expectAllowed(filter, createReq('::ffff:127.0.0.1'))
      expectAllowed(filter, createReq('::ffff:7f00:1'))
      expectDenied(filter, createReq('::ffff:10.0.0.1'))
    })

    it('should match IPv4 client against configured IPv4-mapped IPv6 entry', () => {
      const filter = IpFilter(['::ffff:127.0.0.1'], {
        mode: 'deny',
        log: false,
      })
      expectDenied(filter, createReq('127.0.0.1'))
      expectDenied(filter, createReq('::ffff:7f00:1'))
      expectAllowed(filter, createReq('127.0.0.2'))
    })

    it('should match equivalent compressed and expanded IPv6 addresses', () => {
      const filter = IpFilter(['2001:4860:8006::62'], {
        mode: 'allow',
        log: false,
      })
      expectAllowed(filter, createReq('2001:4860:8006:0:0:0:0:62'))
    })

    it('should strip IPv6 zone IDs without throwing and reject non-IPv6 percent suffixes', () => {
      const v4Deny = IpFilter(['127.0.0.1'], { mode: 'deny', log: false })
      const v4Allow = IpFilter(['127.0.0.1'], { mode: 'allow', log: false })
      const v6Allow = IpFilter(['fe80::1'], { mode: 'allow', log: false })
      const cidrDeny = IpFilter(['::ffff:127.0.0.0%eth0/104'], { mode: 'deny', log: false })

      expectDenied(v4Deny, createReq('::ffff:127.0.0.1%eth0'))
      expectDenied(v4Deny, createReq('[::ffff:127.0.0.1%eth0]:3000'))
      expectAllowed(v6Allow, createReq('fe80::1%eth0'))
      expectDenied(v4Allow, createReq('127.0.0.1%garbage'))
      expectDenied(cidrDeny, createReq('127.0.0.1'))
    })
  })

  describe('CIDR block matching', () => {
    it('should deny IPv4-mapped IPv6 addresses against IPv4 CIDR deny entry', () => {
      const filter = IpFilter(['127.0.0.0/8'], { mode: 'deny', log: false })
      expectDenied(filter, createReq('::ffff:127.0.0.1'))
      expectDenied(filter, createReq('::ffff:7f00:1'))
      expectDenied(filter, createReq('::ffff:127.0.0.1:3000'))
      expectAllowed(filter, createReq('::ffff:10.0.0.1'))
      expectAllowed(filter, createReq('::1'))
    })

    it('should allow IPv4-mapped IPv6 addresses against IPv4 CIDR allow entry', () => {
      const filter = IpFilter(['127.0.0.0/8'], { mode: 'allow', log: false })
      expectAllowed(filter, createReq('::ffff:127.0.0.1'))
      expectDenied(filter, createReq('::ffff:10.0.0.1'))
    })

    it('should match IPv4 and IPv4-mapped IPv6 against mapped IPv6 CIDR entries', () => {
      const filter = IpFilter(['::ffff:127.0.0.0/104'], {
        mode: 'deny',
        log: false,
      })
      expectDenied(filter, createReq('127.0.0.1'))
      expectDenied(filter, createReq('::ffff:127.0.0.1'))
      expectAllowed(filter, createReq('10.0.0.1'))
    })
  })

  describe('range matching', () => {
    it('should deny IPv4-mapped IPv6 addresses against IPv4 range deny entry', () => {
      const filter = IpFilter([['127.0.0.0', '127.0.0.255']], {
        mode: 'deny',
        log: false,
      })
      expectDenied(filter, createReq('::ffff:127.0.0.1'))
      expectDenied(filter, createReq('::ffff:7f00:1'))
      expectDenied(filter, createReq('[::ffff:127.0.0.1]:3000'))
      expectAllowed(filter, createReq('::ffff:127.0.1.1'))
      expectAllowed(filter, createReq('::1'))
    })

    it('should match single-element range with IPv4-mapped IPv6 address', () => {
      const filter = IpFilter([['127.0.0.1']], { mode: 'deny', log: false })
      expectDenied(filter, createReq('::ffff:127.0.0.1'))
      expectAllowed(filter, createReq('::ffff:127.0.0.2'))
    })

    it('should match IPv4 client against configured IPv4-mapped IPv6 range', () => {
      const filter = IpFilter([['::ffff:127.0.0.1', '::ffff:127.0.0.255']], {
        mode: 'allow',
        log: false,
      })
      expectAllowed(filter, createReq('127.0.0.5'))
      expectDenied(filter, createReq('127.0.1.1'))
    })

    it('should handle mixed IPv4-mapped explicit IPs and ranges without throwing', () => {
      const filter = IpFilter(['::ffff:10.0.0.1', ['127.0.0.1', '127.0.0.10']], {
        mode: 'deny',
        log: false,
      })
      expectDenied(filter, createReq('10.0.0.1'))
      expectDenied(filter, createReq('::ffff:127.0.0.5'))
      expectAllowed(filter, createReq('192.168.1.1'))
    })

    it('should handle empty client IP against range gracefully', () => {
      const filter = IpFilter([['127.0.0.1', '127.0.0.10']], {
        mode: 'allow',
        log: false,
      })
      expectDenied(filter, createReq(''))
    })
  })

  describe('dual-stack HTTP server integration', () => {
    it('should deny IPv4 client on dual-stack socket for explicit, CIDR, and range deny rules', async () => {
      const explicitRes = await runDualStackRequest(['127.0.0.1'], {
        mode: 'deny',
      })
      expect(explicitRes.statusCode).toBe(403)

      const cidrRes = await runDualStackRequest(['127.0.0.0/8'], {
        mode: 'deny',
      })
      expect(cidrRes.statusCode).toBe(403)

      const rangeRes = await runDualStackRequest([['127.0.0.0', '127.0.0.255']], {
        mode: 'deny',
      })
      expect(rangeRes.statusCode).toBe(403)

      const allowedRes = await runDualStackRequest(['10.0.0.1'], {
        mode: 'deny',
      })
      expect(allowedRes.statusCode).toBe(200)
    })
  })
})
