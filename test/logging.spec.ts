import { describe, expect, it } from 'vite-plus/test'
import { IpFilter } from '../src/index'
import { createReq, expectAllowed, expectDenied } from './helpers'

describe('logging and logLevel', () => {
  it('should log to a passed logger exactly one message', () => {
    const messages: string[] = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => {
        messages.push(message)
      },
    })

    expectDenied(ipfilter, createReq('127.0.0.1'))
    expect(messages).toEqual(['Access denied to IP address: 127.0.0.1'])
  })

  it('should log deny if log level is set to default', () => {
    const messages: string[] = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => {
        messages.push(message)
      },
    })

    expectDenied(ipfilter, createReq('127.0.0.1'))
    expect(messages).toEqual(['Access denied to IP address: 127.0.0.1'])
  })

  it('should log allow if log level is set to default', () => {
    const messages: string[] = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => {
        messages.push(message)
      },
    })

    expectAllowed(ipfilter, createReq('127.0.0.2'))
    expect(messages).toEqual(['Access granted to IP address: 127.0.0.2'])
  })

  it('should log deny and allow if log level is set to all', () => {
    const messages: string[] = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => {
        messages.push(message)
      },
      logLevel: 'all',
    })

    expectDenied(ipfilter, createReq('127.0.0.1'))
    expectAllowed(ipfilter, createReq('127.0.0.2'))
    expect(messages).toEqual([
      'Access denied to IP address: 127.0.0.1',
      'Access granted to IP address: 127.0.0.2',
    ])
  })

  it('should only log allow when log level is set to allow', () => {
    const messages: string[] = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => {
        messages.push(message)
      },
      logLevel: 'allow',
    })

    expectDenied(ipfilter, createReq('127.0.0.1'))
    expect(messages).toHaveLength(0)

    expectAllowed(ipfilter, createReq('127.0.0.2'))
    expect(messages).toEqual(['Access granted to IP address: 127.0.0.2'])
  })

  it('should only log deny when log level is set to deny', () => {
    const messages: string[] = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => {
        messages.push(message)
      },
      logLevel: 'deny',
    })

    expectAllowed(ipfilter, createReq('127.0.0.2'))
    expect(messages).toHaveLength(0)

    expectDenied(ipfilter, createReq('127.0.0.1'))
    expect(messages).toEqual(['Access denied to IP address: 127.0.0.1'])
  })

  it('should not log excluded path when log level is set to deny', () => {
    const messages: string[] = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => {
        messages.push(message)
      },
      logLevel: 'deny',
      excluding: ['/health'],
    })

    expectAllowed(ipfilter, createReq('127.0.0.1', { url: '/health/foo/bar' }))
    expect(messages).toHaveLength(0)
  })

  it('should log excluded path when log level is not deny', () => {
    const messages: string[] = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => {
        messages.push(message)
      },
      mode: 'allow',
      excluding: ['/foo.*'],
    })

    expectAllowed(ipfilter, createReq('190.0.0.0', { url: '/foo?bar=123' }))
    expect(messages).toEqual(['Access granted for excluded path: /foo.*'])
  })
})
