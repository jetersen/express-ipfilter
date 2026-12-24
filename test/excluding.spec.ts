import type { RequestHandler } from 'express'
import { beforeEach, describe, it } from 'vite-plus/test'
import { IpFilter } from '../src/index'
import { createReq, expectAllowed, expectDenied } from './helpers'

const makeReq = (url: string | undefined, remoteAddress = '190.0.0.1') =>
  createReq(remoteAddress, { url })

describe('excluding routes from filtering', () => {
  describe('with wildcard pattern /foo.*', () => {
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: false,
      mode: 'allow',
      excluding: ['/foo.*'],
    })

    it('should allow requests to excluded paths with query strings', () => {
      expectAllowed(ipfilter, makeReq('/foo?bar=123'))
    })

    it('should deny requests to other paths', () => {
      expectDenied(ipfilter, makeReq('/bar'))
    })
  })

  describe('with path exclusion /health in allow mode', () => {
    let ipfilter: RequestHandler

    beforeEach(() => {
      ipfilter = IpFilter(['10.0.0.1'], {
        log: false,
        mode: 'allow',
        excluding: ['/health'],
      })
    })

    it('should allow exact excluded path', () => {
      expectAllowed(ipfilter, makeReq('/health'))
    })

    it('should allow excluded path with query string', () => {
      expectAllowed(ipfilter, makeReq('/health?check=1'))
    })

    it('should allow excluded path with trailing slash', () => {
      expectAllowed(ipfilter, makeReq('/health/'))
    })

    it('should allow subpath under excluded path', () => {
      expectAllowed(ipfilter, makeReq('/health/live'))
    })

    it('should deny protected route with excluded path in query string', () => {
      expectDenied(ipfilter, makeReq('/admin?x=/health'))
    })

    it('should deny protected route with excluded path in hash fragment', () => {
      expectDenied(ipfilter, makeReq('/admin#/health'))
    })

    it('should deny protected route containing excluded path as suffix segment', () => {
      expectDenied(ipfilter, makeReq('/admin/health'))
    })

    it('should deny path sharing prefix without segment boundary', () => {
      expectDenied(ipfilter, makeReq('/healthcheck'))
    })

    it('should deny path traversal attempting to bypass via dot segments', () => {
      expectDenied(ipfilter, makeReq('/health/../admin'))
      expectDenied(ipfilter, makeReq('/admin/../health'))
      expectDenied(ipfilter, makeReq('/admin/./../health'))
      expectDenied(ipfilter, makeReq('/health/.'))
      expectDenied(ipfilter, makeReq('/health/..'))
      expectDenied(ipfilter, makeReq('/health/%2e%2e/admin'))
      expectDenied(ipfilter, makeReq('/health/..%2fadmin'))
      expectDenied(ipfilter, makeReq('/health/..\\admin'))
      expectDenied(ipfilter, makeReq('//health'))
    })

    it('should deny absolute-form proxy URL containing excluded path in query string', () => {
      expectDenied(ipfilter, makeReq('http://example.com/admin?x=/health'))
    })

    it('should never exclude dot-segment or empty URLs even with catch-all patterns', () => {
      const catchAll = IpFilter(['10.0.0.1'], {
        log: false,
        mode: 'allow',
        excluding: ['^$', '.*'],
      })
      expectDenied(catchAll, makeReq('/admin/../health'))
      expectDenied(catchAll, makeReq(undefined))
      expectDenied(catchAll, makeReq(''))
    })

    it('should deny when req.url is undefined or empty', () => {
      expectDenied(ipfilter, makeReq(undefined))
      expectDenied(ipfilter, makeReq(''))
      expectDenied(ipfilter, makeReq('?x=/health'))
    })
  })

  describe('with path exclusion /health in deny mode', () => {
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: false,
      mode: 'deny',
      excluding: ['/health'],
    })

    it('should allow blocked IP on excluded path', () => {
      expectAllowed(ipfilter, makeReq('/health', '127.0.0.1'))
    })

    it('should deny blocked IP on protected route with excluded path in query string', () => {
      expectDenied(ipfilter, makeReq('/admin?x=/health', '127.0.0.1'))
    })
  })

  describe('with custom regex and trailing-slash exclusions', () => {
    it('should support trailing-slash prefix exclusions', () => {
      const filter = IpFilter(['10.0.0.1'], {
        log: false,
        mode: 'allow',
        excluding: ['/public/'],
      })
      expectAllowed(filter, makeReq('/public/logo.png'))
      expectDenied(filter, makeReq('/public'))
      expectDenied(filter, makeReq('/admin/public/logo.png'))
    })

    it('should support explicitly anchored regex strings', () => {
      const filter = IpFilter(['10.0.0.1'], {
        log: false,
        mode: 'allow',
        excluding: ['^/health$'],
      })
      expectAllowed(filter, makeReq('/health?ok=1'))
      expectDenied(filter, makeReq('/health/sub'))
      expectDenied(filter, makeReq('/admin?x=/health'))
    })

    it('should support non-slash-prefixed regex patterns against pathname only', () => {
      const filter = IpFilter(['10.0.0.1'], {
        log: false,
        mode: 'allow',
        excluding: ['\\.css$'],
      })
      expectAllowed(filter, makeReq('/assets/app.css?v=1'))
      expectDenied(filter, makeReq('/admin?x=app.css'))
    })

    it('should support RegExp instances including global flag without statefulness', () => {
      const filter = IpFilter(['10.0.0.1'], {
        log: false,
        mode: 'allow',
        excluding: [/^\/health$/g],
      })
      expectAllowed(filter, makeReq('/health?a=1'))
      expectAllowed(filter, makeReq('/health?b=2'))
      expectDenied(filter, makeReq('/admin?x=/health'))
    })
  })
})
