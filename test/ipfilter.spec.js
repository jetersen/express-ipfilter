'use strict'

const http = require('http')
const { IpFilter, IpDeniedError } = require('../index')

const createReq = (remoteAddress = '', overrides = {}) => ({
  headers: {},
  socket: {
    remoteAddress,
  },
  ...overrides,
})

const checkAllowed = (middleware, req, done) => {
  middleware(req, {}, (err) => {
    expect(err).toBeUndefined()
    done()
  })
}

const checkError = (middleware, req, done) => {
  middleware(req, {}, (err) => {
    expect(err).toBeInstanceOf(IpDeniedError)
    done()
  })
}

describe('enforcing IP address blacklist restrictions', () => {
  let ipfilter
  let req

  beforeEach(() => {
    ipfilter = IpFilter(['127.0.0.1'], { log: false, trustProxy: true })
    req = createReq()
  })

  it('should allow all non-blacklisted ips', (done) => {
    req.socket.remoteAddress = '127.0.0.2'
    checkAllowed(ipfilter, req, done)
  })

  it('should allow all non-blacklisted IPv6 ips', (done) => {
    req.socket.remoteAddress = '::1'
    checkAllowed(ipfilter, req, done)
  })

  it('should allow all non-blacklisted IPv4 ips through the IPv6 standard', (done) => {
    req.socket.remoteAddress = '::ffff:127.0.0.2'
    checkAllowed(ipfilter, req, done)
  })

  it('should allow all non-blacklisted forwarded ips', (done) => {
    req.headers['x-forwarded-for'] = '127.0.0.2'
    checkAllowed(ipfilter, req, done)
  })

  it('should allow all multiple non-blacklisted forwarded ips', (done) => {
    req.headers['x-forwarded-for'] = '127.0.0.2, 127.0.0.3'
    checkAllowed(ipfilter, req, done)
  })

  it('should deny all blacklisted ips', (done) => {
    req.socket.remoteAddress = '127.0.0.1'
    checkError(ipfilter, req, done)
  })

  it('should deny all blacklisted forwarded ips', (done) => {
    req.headers['x-forwarded-for'] = '127.0.0.1'
    checkError(ipfilter, req, done)
  })

  it('should support legacy req.connection fallback', (done) => {
    const legacyReq = {
      headers: {},
      connection: { remoteAddress: '127.0.0.1' },
    }
    checkError(ipfilter, legacyReq, done)
  })

  it('should deny all blacklisted ips when no options passed', (done) => {
    const logSpy = jest.spyOn(console, 'log').mockImplementation(() => {})
    ipfilter = IpFilter(['127.0.0.1'])
    req.socket.remoteAddress = '127.0.0.1'
    checkError(ipfilter, req, () => {
      expect(logSpy).toHaveBeenCalledWith(
        'Access denied to IP address: 127.0.0.1',
      )
      logSpy.mockRestore()
      done()
    })
  })
})

describe('with no ips', () => {
  let req

  beforeEach(() => {
    req = createReq('127.0.0.1')
  })

  describe('with a whitelist', () => {
    it('should deny when ip list is empty', (done) => {
      const ipfilter = IpFilter([], { mode: 'allow', log: false })
      checkError(ipfilter, req, done)
    })

    it('should deny when mode is uppercase ALLOW and list is empty', (done) => {
      const ipfilter = IpFilter([], { mode: 'ALLOW', log: false })
      checkError(ipfilter, req, done)
    })

    it('should deny when ips is undefined', (done) => {
      const ipfilter = IpFilter(undefined, { mode: 'allow', log: false })
      checkError(ipfilter, req, done)
    })
  })

  describe('with a blacklist', () => {
    it('should allow when ip list is empty', (done) => {
      const ipfilter = IpFilter([], { mode: 'deny', log: false })
      checkAllowed(ipfilter, req, done)
    })

    it('should allow when ips is undefined', (done) => {
      const ipfilter = IpFilter(undefined, { mode: 'deny', log: false })
      checkAllowed(ipfilter, req, done)
    })
  })
})

describe('enforcing IP address whitelist restrictions', () => {
  let ipfilter
  let req

  beforeEach(() => {
    ipfilter = IpFilter(['127.0.0.1'], {
      log: false,
      mode: 'allow',
      trustProxy: true,
    })
    req = createReq()
  })

  it('should allow whitelisted ips', (done) => {
    req.socket.remoteAddress = '127.0.0.1'
    checkAllowed(ipfilter, req, done)
  })

  it('should allow whitelisted forwarded ips', (done) => {
    req.headers['x-forwarded-for'] = '127.0.0.1'
    checkAllowed(ipfilter, req, done)
  })

  it('should allow whitelisted port ips', (done) => {
    req.socket.remoteAddress = '127.0.0.1:84849'
    checkAllowed(ipfilter, req, done)
  })

  it('should deny all non-whitelisted ips', (done) => {
    req.socket.remoteAddress = '127.0.0.2'
    checkError(ipfilter, req, done)
  })

  it('should deny all non-whitelisted forwarded ips', (done) => {
    req.headers['x-forwarded-for'] = '127.0.0.2'
    checkError(ipfilter, req, done)
  })
})

describe('using cidr block', () => {
  let ipfilter
  let req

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

    it('should allow whitelisted ips', (done) => {
      req.socket.remoteAddress = '127.0.0.1'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow whitelisted forwarded ips', (done) => {
      req.headers['x-forwarded-for'] = '127.0.0.1'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow whitelisted forwarded ips with ports', (done) => {
      req.headers['x-forwarded-for'] = '127.0.0.1:23456'
      checkAllowed(ipfilter, req, done)
    })

    it('should deny all non-whitelisted ips', (done) => {
      req.socket.remoteAddress = '127.0.0.17'
      checkError(ipfilter, req, done)
    })

    it('should deny all non-whitelisted forwarded ips', (done) => {
      req.headers['x-forwarded-for'] = '127.0.0.17'
      checkError(ipfilter, req, done)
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

    it('should allow all non-blacklisted ips', (done) => {
      req.socket.remoteAddress = '127.0.0.17'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow all non-blacklisted forwarded ips', (done) => {
      req.headers['x-forwarded-for'] = '127.0.0.17'
      checkAllowed(ipfilter, req, done)
    })

    it('should deny all blacklisted ips', (done) => {
      req.socket.remoteAddress = '127.0.0.1'
      checkError(ipfilter, req, done)
    })

    it('should deny all blacklisted forwarded ips', (done) => {
      req.headers['x-forwarded-for'] = '127.0.0.1'
      checkError(ipfilter, req, done)
    })
  })
})

describe('using ranges', () => {
  let ipfilter
  let req

  describe('enforcing whitelist restrictions', () => {
    beforeEach(() => {
      ipfilter = IpFilter([['127.0.0.1', '127.0.0.3']], {
        log: false,
        mode: 'allow',
        trustProxy: true,
      })
      req = createReq()
    })

    it('should allow whitelisted ips', (done) => {
      req.socket.remoteAddress = '127.0.0.1'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow whitelisted ips with port numbers', (done) => {
      req.socket.remoteAddress = '127.0.0.1:93923'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow whitelisted forwarded ips', (done) => {
      req.headers['x-forwarded-for'] = '127.0.0.1'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow whitelisted forwarded ips with ports', (done) => {
      req.headers['x-forwarded-for'] = '127.0.0.1:23456'
      checkAllowed(ipfilter, req, done)
    })

    it('should deny all non-whitelisted ips', (done) => {
      req.socket.remoteAddress = '127.0.0.17'
      checkError(ipfilter, req, done)
    })

    it('should deny all non-whitelisted ips with ports', (done) => {
      req.socket.remoteAddress = '127.0.0.17:23456'
      checkError(ipfilter, req, done)
    })

    it('should deny all non-whitelisted forwarded ips', (done) => {
      req.headers['x-forwarded-for'] = '127.0.0.17'
      checkError(ipfilter, req, done)
    })

    it('should deny all non-whitelisted forwarded ips with ports', (done) => {
      req.headers['x-forwarded-for'] = '127.0.0.17:23456'
      checkError(ipfilter, req, done)
    })
  })

  describe('enforcing ip restrictions with only one ip in the range', () => {
    beforeEach(() => {
      ipfilter = IpFilter([['127.0.0.1']], { log: false, mode: 'allow' })
      req = createReq()
    })

    it('should allow whitelisted ips', (done) => {
      req.socket.remoteAddress = '127.0.0.1'
      checkAllowed(ipfilter, req, done)
    })

    it('should deny all non-whitelisted ips', (done) => {
      req.socket.remoteAddress = '127.0.0.17'
      checkError(ipfilter, req, done)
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

    it('should allow all non-blacklisted ips', (done) => {
      req.socket.remoteAddress = '127.0.0.17'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow all non-blacklisted forwarded ips', (done) => {
      req.headers['x-forwarded-for'] = '127.0.0.17'
      checkAllowed(ipfilter, req, done)
    })

    it('should deny all blacklisted ips', (done) => {
      req.socket.remoteAddress = '127.0.0.1'
      checkError(ipfilter, req, done)
    })

    it('should deny all blacklisted forwarded ips', (done) => {
      req.headers['x-forwarded-for'] = '127.0.0.1'
      checkError(ipfilter, req, done)
    })
  })

  describe('enforcing IPv6 range restrictions with a whitelist', () => {
    beforeEach(() => {
      ipfilter = IpFilter([['2001:4860:8006::1', '2001:4860:8006::ff']], {
        log: false,
        mode: 'allow',
      })
      req = createReq()
    })

    it('should allow IPv6 ip at start of range', (done) => {
      req.socket.remoteAddress = '2001:4860:8006::1'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow IPv6 ip at end of range', (done) => {
      req.socket.remoteAddress = '2001:4860:8006::ff'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow IPv6 ip within range', (done) => {
      req.socket.remoteAddress = '2001:4860:8006::62'
      checkAllowed(ipfilter, req, done)
    })

    it('should deny IPv6 ip below range', (done) => {
      req.socket.remoteAddress = '2001:4860:8005::ffff'
      checkError(ipfilter, req, done)
    })

    it('should deny IPv6 ip above range', (done) => {
      req.socket.remoteAddress = '2001:4860:8006::100'
      checkError(ipfilter, req, done)
    })

    it('should allow bracketed IPv6 with port', (done) => {
      req.socket.remoteAddress = '[2001:4860:8006::62]:3000'
      checkAllowed(ipfilter, req, done)
    })

    it('should deny bracketed IPv6 with port outside range', (done) => {
      req.socket.remoteAddress = '[2001:4860:8006::100]:3000'
      checkError(ipfilter, req, done)
    })

    it('should not confuse IPv6 address ending in digits with port', (done) => {
      req.socket.remoteAddress = '2001:4860:8006::62'
      checkAllowed(ipfilter, req, done)
    })
  })

  describe('enforcing IPv6 range restrictions with a blacklist', () => {
    beforeEach(() => {
      ipfilter = IpFilter([['2001:4860:8006::1', '2001:4860:8006::ff']], {
        log: false,
        mode: 'deny',
      })
      req = createReq()
    })

    it('should deny IPv6 ip within range', (done) => {
      req.socket.remoteAddress = '2001:4860:8006::62'
      checkError(ipfilter, req, done)
    })

    it('should allow IPv6 ip outside range', (done) => {
      req.socket.remoteAddress = '2001:4860:8006::100'
      checkAllowed(ipfilter, req, done)
    })
  })

  describe('IPv4 range against IPv6 addresses', () => {
    beforeEach(() => {
      ipfilter = IpFilter([['127.0.0.1', '127.0.0.255']], {
        log: false,
        mode: 'allow',
      })
      req = createReq()
    })

    it('should deny native IPv6 address against IPv4 range', (done) => {
      req.socket.remoteAddress = '2001:4860:8006::62'
      checkError(ipfilter, req, done)
    })

    it('should allow IPv4-mapped IPv6 address against IPv4 range', (done) => {
      req.socket.remoteAddress = '::ffff:127.0.0.1'
      checkAllowed(ipfilter, req, done)
    })
  })

  describe('stripping ports from IPv4-mapped IPv6 addresses', () => {
    beforeEach(() => {
      ipfilter = IpFilter([['::ffff:127.0.0.1', '::ffff:127.0.0.255']], {
        log: false,
        mode: 'allow',
      })
      req = createReq()
    })

    it('should allow IPv4-mapped IPv6 address in range', (done) => {
      req.socket.remoteAddress = '::ffff:127.0.0.1'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow IPv4-mapped IPv6 address with port in range', (done) => {
      req.socket.remoteAddress = '::ffff:127.0.0.1:3000'
      checkAllowed(ipfilter, req, done)
    })

    it('should deny IPv4-mapped IPv6 address with port outside range', (done) => {
      req.socket.remoteAddress = '::ffff:127.0.1.1:3000'
      checkError(ipfilter, req, done)
    })
  })

  describe('range boundary checks', () => {
    beforeEach(() => {
      ipfilter = IpFilter([['192.168.1.10', '192.168.1.20']], {
        log: false,
        mode: 'allow',
      })
      req = createReq()
    })

    it('should allow ip at start of range', (done) => {
      req.socket.remoteAddress = '192.168.1.10'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow ip at end of range', (done) => {
      req.socket.remoteAddress = '192.168.1.20'
      checkAllowed(ipfilter, req, done)
    })

    it('should allow ip in middle of range', (done) => {
      req.socket.remoteAddress = '192.168.1.15'
      checkAllowed(ipfilter, req, done)
    })

    it('should deny ip one below range', (done) => {
      req.socket.remoteAddress = '192.168.1.9'
      checkError(ipfilter, req, done)
    })

    it('should deny ip one above range', (done) => {
      req.socket.remoteAddress = '192.168.1.21'
      checkError(ipfilter, req, done)
    })
  })
})

describe('forwarded headers with default trustProxy', () => {
  it('should ignore x-forwarded-for when trustProxy is false', (done) => {
    const ipfilter = IpFilter(['127.0.0.1'], { log: false })
    const req = createReq('127.0.0.1', {
      headers: { 'x-forwarded-for': '127.0.0.2' },
    })
    checkError(ipfilter, req, done)
  })

  it('should support reading custom headers via detectIp', (done) => {
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: false,
      detectIp: (r) => r.headers['cf-connecting-ip'] || r.socket.remoteAddress,
    })
    const req = createReq('127.0.0.1', {
      headers: { 'cf-connecting-ip': '127.0.0.2' },
    })
    checkAllowed(ipfilter, req, done)
  })
})

describe('excluding certain routes from filtering', () => {
  let ipfilter
  let req

  beforeEach(() => {
    ipfilter = IpFilter(['127.0.0.1'], {
      log: false,
      mode: 'allow',
      excluding: ['/foo.*'],
    })
    req = createReq('190.0.0.0', { url: '/foo?bar=123' })
  })

  it('should allow requests to excluded paths', (done) => {
    checkAllowed(ipfilter, req, done)
  })

  it('should deny requests to other paths', (done) => {
    req.url = '/bar'
    checkError(ipfilter, req, done)
  })
})

describe('no ip address can be found', () => {
  it('should deny requests in allow mode', (done) => {
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: false,
      mode: 'allow',
      excluding: ['/foo.*'],
    })
    const req = createReq('', { url: '/bar' })
    checkError(ipfilter, req, done)
  })
})

describe('defensive handling of invalid inputs and options', () => {
  it('should treat non-string non-array entries as non-matching', (done) => {
    const allowFilter = IpFilter([null], { log: false, mode: 'allow' })
    const denyFilter = IpFilter([null], { log: false, mode: 'deny' })
    checkError(allowFilter, createReq('127.0.0.1'), () => {
      checkAllowed(denyFilter, createReq('127.0.0.1'), done)
    })
  })

  it('should handle empty ranges and non-string range bounds safely', (done) => {
    const emptyRange = IpFilter([[]], { log: false, mode: 'allow' })
    const invalidBounds = IpFilter([[123, 456]], { log: false, mode: 'allow' })
    checkError(emptyRange, createReq('127.0.0.1'), () => {
      checkError(invalidBounds, createReq('127.0.0.1'), done)
    })
  })

  it('should not match undetected client IP against empty or invalid explicit entries', (done) => {
    const emptyEntry = IpFilter([''], { log: false, mode: 'allow' })
    const invalidSingleRange = IpFilter([[123]], { log: false, mode: 'allow' })
    checkError(emptyEntry, createReq(''), () => {
      checkError(invalidSingleRange, createReq(''), done)
    })
  })

  it('should not strip non-numeric suffixes after a colon or bracketed IPv6', (done) => {
    const v4Filter = IpFilter(['127.0.0.1'], { log: false, mode: 'allow' })
    const v6Filter = IpFilter(['::1'], { log: false, mode: 'allow' })
    checkError(v4Filter, createReq('127.0.0.1:notaport'), () => {
      checkError(v6Filter, createReq('[::1]:notaport'), () => {
        checkError(v6Filter, createReq('[::1]garbage'), done)
      })
    })
  })

  it('should fall back to defaults when option fields are explicitly undefined', (done) => {
    const logSpy = jest.spyOn(console, 'log').mockImplementation(() => {})
    const filter = IpFilter(['127.0.0.1'], {
      mode: undefined,
      log: undefined,
      logF: undefined,
      excluding: undefined,
      trustProxy: undefined,
      detectIp: undefined,
    })
    checkError(filter, createReq('127.0.0.1'), () => {
      checkAllowed(filter, createReq('127.0.0.2'), () => {
        expect(logSpy).toHaveBeenCalledTimes(2)
        logSpy.mockRestore()
        done()
      })
    })
  })
})

describe('external logger function', () => {
  it('should log to a passed logger exactly one message', (done) => {
    const messages = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => messages.push(message),
    })
    const req = createReq('127.0.0.1')

    checkError(ipfilter, req, () => {
      expect(messages.length).toBe(1)
      expect(messages[0]).toBe('Access denied to IP address: 127.0.0.1')
      done()
    })
  })
})

describe('LogLevel function', () => {
  it('should log deny if log level is set to default', (done) => {
    const messages = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => messages.push(message),
    })

    checkError(ipfilter, createReq('127.0.0.1'), () => {
      expect(messages).toEqual(['Access denied to IP address: 127.0.0.1'])
      done()
    })
  })

  it('should log allow if log level is set to default', (done) => {
    const messages = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => messages.push(message),
    })

    checkAllowed(ipfilter, createReq('127.0.0.2'), () => {
      expect(messages).toEqual(['Access granted to IP address: 127.0.0.2'])
      done()
    })
  })

  it('should log deny if log level is set to all', (done) => {
    const messages = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => messages.push(message),
      logLevel: 'all',
    })

    checkError(ipfilter, createReq('127.0.0.1'), () => {
      expect(messages).toEqual(['Access denied to IP address: 127.0.0.1'])
      done()
    })
  })

  it('should log allow if log level is set to all', (done) => {
    const messages = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => messages.push(message),
      logLevel: 'all',
    })

    checkAllowed(ipfilter, createReq('127.0.0.2'), () => {
      expect(messages).toEqual(['Access granted to IP address: 127.0.0.2'])
      done()
    })
  })

  it('should log allow if log level is set to allow', (done) => {
    const messages = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => messages.push(message),
      logLevel: 'allow',
    })

    checkAllowed(ipfilter, createReq('127.0.0.2'), () => {
      expect(messages).toEqual(['Access granted to IP address: 127.0.0.2'])
      done()
    })
  })

  it('should not log deny if log level is set to allow', (done) => {
    const messages = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => messages.push(message),
      logLevel: 'allow',
    })

    checkError(ipfilter, createReq('127.0.0.1'), () => {
      expect(messages.length).toBe(0)
      done()
    })
  })

  it('should not log allow if log level is set to deny', (done) => {
    const messages = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => messages.push(message),
      logLevel: 'deny',
    })

    checkAllowed(ipfilter, createReq('127.0.0.2'), () => {
      expect(messages.length).toBe(0)
      done()
    })
  })

  it('should not log allow if log level is set to deny and an exclude path is set', (done) => {
    const messages = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => messages.push(message),
      logLevel: 'deny',
      excluding: ['/health'],
    })

    checkAllowed(
      ipfilter,
      createReq('127.0.0.1', { url: '/health/foo/bar' }),
      () => {
        expect(messages.length).toBe(0)
        done()
      },
    )
  })

  it('should log deny if log level is set to deny', (done) => {
    const messages = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => messages.push(message),
      logLevel: 'deny',
    })

    checkError(ipfilter, createReq('127.0.0.1'), () => {
      expect(messages).toEqual(['Access denied to IP address: 127.0.0.1'])
      done()
    })
  })

  it('should log allow if log level is set to allow and excluded path is set', (done) => {
    const messages = []
    const ipfilter = IpFilter(['127.0.0.1'], {
      log: true,
      logF: (message) => messages.push(message),
      mode: 'allow',
      excluding: ['/foo.*'],
    })

    checkAllowed(
      ipfilter,
      createReq('190.0.0.0', { url: '/foo?bar=123' }),
      () => {
        expect(messages).toEqual(['Access granted for excluded path: /foo.*'])
        done()
      },
    )
  })
})

describe('an array of cidr blocks', () => {
  describe('blacklist', () => {
    it('should deny all blacklisted ips', (done) => {
      const ipfilter = IpFilter(['72.30.0.0/26', '127.0.0.1/24'], {
        mode: 'deny',
        log: false,
      })
      checkError(ipfilter, createReq('127.0.0.1'), done)
    })
  })

  describe('whitelist', () => {
    it('should allow all whitelisted ips', (done) => {
      const ipfilter = IpFilter(['72.30.0.0/26', '127.0.0.1/24'], {
        mode: 'allow',
        log: false,
      })
      checkAllowed(ipfilter, createReq('127.0.0.1'), done)
    })
  })
})

describe('cidr boundary checks', () => {
  describe('IPv4 /28 boundaries', () => {
    let ipfilter

    beforeEach(() => {
      // 192.168.1.0/28 covers 192.168.1.0 - 192.168.1.15
      ipfilter = IpFilter(['192.168.1.0/28'], {
        log: false,
        mode: 'allow',
      })
    })

    it('should allow ip at network address', (done) => {
      checkAllowed(ipfilter, createReq('192.168.1.0'), done)
    })

    it('should allow ip at broadcast address', (done) => {
      checkAllowed(ipfilter, createReq('192.168.1.15'), done)
    })

    it('should allow ip in middle of block', (done) => {
      checkAllowed(ipfilter, createReq('192.168.1.8'), done)
    })

    it('should deny ip one above block', (done) => {
      checkError(ipfilter, createReq('192.168.1.16'), done)
    })

    it('should deny ip in different subnet', (done) => {
      checkError(ipfilter, createReq('192.168.2.1'), done)
    })
  })

  describe('IPv6 /64 boundaries', () => {
    let ipfilter

    beforeEach(() => {
      ipfilter = IpFilter(['2001:db8:1234:5678::/64'], {
        log: false,
        mode: 'allow',
      })
    })

    it('should allow ip within the /64 block', (done) => {
      checkAllowed(ipfilter, createReq('2001:db8:1234:5678::1'), done)
    })

    it('should allow ip at end of /64 block', (done) => {
      checkAllowed(
        ipfilter,
        createReq('2001:db8:1234:5678:ffff:ffff:ffff:ffff'),
        done,
      )
    })

    it('should deny ip in different /64 block', (done) => {
      checkError(ipfilter, createReq('2001:db8:1234:5679::1'), done)
    })

    it('should deny IPv4 address against IPv6 cidr', (done) => {
      checkError(ipfilter, createReq('192.168.1.1'), done)
    })
  })

  describe('IPv6 /128 single address', () => {
    let ipfilter

    beforeEach(() => {
      ipfilter = IpFilter(['2001:db8::1/128'], {
        log: false,
        mode: 'allow',
      })
    })

    it('should allow the exact address', (done) => {
      checkAllowed(ipfilter, createReq('2001:db8::1'), done)
    })

    it('should deny any other address', (done) => {
      checkError(ipfilter, createReq('2001:db8::2'), done)
    })
  })

  describe('IPv4 /32 single address', () => {
    let ipfilter

    beforeEach(() => {
      ipfilter = IpFilter(['10.0.0.1/32'], {
        log: false,
        mode: 'allow',
      })
    })

    it('should allow the exact address', (done) => {
      checkAllowed(ipfilter, createReq('10.0.0.1'), done)
    })

    it('should deny any other address', (done) => {
      checkError(ipfilter, createReq('10.0.0.2'), done)
    })
  })
})

describe('mixing different types of filters', () => {
  const ips = ['127.0.0.1', '192.168.1.3/28', ['127.0.0.3', '127.0.0.35']]

  describe('with a whitelist', () => {
    let ipfilter

    beforeEach(() => {
      ipfilter = IpFilter(ips, { mode: 'allow', log: false })
    })

    it('should allow explicit ips', (done) => {
      checkAllowed(ipfilter, createReq('127.0.0.1'), done)
    })

    it('should allow ips in a cidr block', (done) => {
      checkAllowed(ipfilter, createReq('192.168.1.1'), done)
    })

    it('should allow ips in a range', (done) => {
      checkAllowed(ipfilter, createReq('127.0.0.20'), done)
    })
  })

  describe('with a blacklist', () => {
    let ipfilter

    beforeEach(() => {
      ipfilter = IpFilter(ips, { mode: 'deny', log: false })
    })

    it('should deny explicit ips', (done) => {
      checkError(ipfilter, createReq('127.0.0.1'), done)
    })

    it('should deny ips in a cidr block', (done) => {
      checkError(ipfilter, createReq('192.168.1.15'), done)
    })

    it('should deny ips in a range', (done) => {
      checkError(ipfilter, createReq('127.0.0.15'), done)
    })
  })
})

describe('mixing different types of filters with IPv4 and IPv6', () => {
  const ips = [
    '127.0.0.1',
    '192.168.1.3/28',
    '2001:4860:8006::62',
    '2001:4860:8007::62/64',
    ['127.0.0.3', '127.0.0.35'],
  ]

  describe('with a whitelist', () => {
    let ipfilter

    beforeEach(() => {
      ipfilter = IpFilter(ips, { mode: 'allow', log: false })
    })

    it('should allow explicit IPv4 ips', (done) => {
      checkAllowed(ipfilter, createReq('127.0.0.1'), done)
    })

    it('should allow IPv4 ips in a cidr block', (done) => {
      checkAllowed(ipfilter, createReq('192.168.1.1'), done)
    })

    it('should allow IPv4 ips in a range', (done) => {
      checkAllowed(ipfilter, createReq('127.0.0.20'), done)
    })

    it('should allow explicit IPv6 ips', (done) => {
      checkAllowed(ipfilter, createReq('2001:4860:8006::62'), done)
    })

    it('should allow IPv6 ips in a cidr block', (done) => {
      checkAllowed(ipfilter, createReq('2001:4860:8007:0::62'), done)
    })
  })

  describe('with a blacklist', () => {
    let ipfilter

    beforeEach(() => {
      ipfilter = IpFilter(ips, { mode: 'deny', log: false })
    })

    it('should deny explicit ips', (done) => {
      checkError(ipfilter, createReq('127.0.0.1'), done)
    })

    it('should deny ips in a cidr block', (done) => {
      checkError(ipfilter, createReq('192.168.1.15'), done)
    })

    it('should deny explicit IPv6 ips', (done) => {
      checkError(ipfilter, createReq('2001:4860:8006::62'), done)
    })

    it('should deny IPv6 ips in a cidr block', (done) => {
      checkError(ipfilter, createReq('2001:4860:8007:0::62'), done)
    })

    it('should deny ips in a range', (done) => {
      checkError(ipfilter, createReq('127.0.0.15'), done)
    })
  })
})

describe('using a custom ip detection function', () => {
  it('should find the ip correctly', (done) => {
    const detectIp = (req) => req.socket.remoteAddress.replace(/\//g, '.')
    const ipfilter = IpFilter(['127.0.0.1'], {
      detectIp,
      log: false,
    })
    checkError(ipfilter, createReq('127/0/0/1'), done)
  })
})

describe('using ips as a function', () => {
  it('should invoke the ips callback only once per request', (done) => {
    const getIps = jest.fn(() => ['127.0.0.1'])
    const ipfilter = IpFilter(getIps, { mode: 'allow', log: false })
    checkAllowed(ipfilter, createReq('127.0.0.1'), () => {
      expect(getIps).toHaveBeenCalledTimes(1)
      done()
    })
  })

  describe('with a whitelist', () => {
    const ipfilter = IpFilter(() => ['127.0.0.1'], {
      mode: 'allow',
      log: false,
    })

    it('should allow', (done) => {
      checkAllowed(ipfilter, createReq('127.0.0.1'), done)
    })

    it('should deny', (done) => {
      checkError(ipfilter, createReq('127.0.0.2'), done)
    })
  })

  describe('with a blacklist', () => {
    const ipfilter = IpFilter(() => ['127.0.0.1'], {
      mode: 'deny',
      log: false,
    })

    it('should allow', (done) => {
      checkAllowed(ipfilter, createReq('127.0.0.2'), done)
    })

    it('should deny', (done) => {
      checkError(ipfilter, createReq('127.0.0.1'), done)
    })
  })
})

describe('compiled trust', () => {
  it('trust proxy function', (done) => {
    const ipfilter = IpFilter('10.0.0.1', {
      mode: 'deny',
      log: false,
      trustProxy: (addr) => addr === '127.0.0.1',
    })
    const req = createReq('127.0.0.1', {
      headers: { 'x-forwarded-for': '10.0.0.1' },
    })
    checkError(ipfilter, req, () => {
      const allowedReq = createReq('127.0.0.1', {
        headers: { 'x-forwarded-for': '10.0.0.2' },
      })
      checkAllowed(ipfilter, allowedReq, done)
    })
  })

  it('trust proxy with hop count', (done) => {
    const ipfilter = IpFilter('10.0.0.1', {
      mode: 'deny',
      log: false,
      trustProxy: 1,
    })
    const req = createReq('127.0.0.1', {
      headers: { 'x-forwarded-for': '10.0.0.1' },
    })
    checkError(ipfilter, req, () => {
      const twoHopsReq = createReq('127.0.0.1', {
        headers: { 'x-forwarded-for': '10.0.0.1, 10.0.0.2' },
      })
      checkAllowed(ipfilter, twoHopsReq, done)
    })
  })

  it('trust proxy comma-separated strings with optional spaces', (done) => {
    const ipfilter = IpFilter('10.0.0.1', {
      mode: 'deny',
      log: false,
      trustProxy: '127.0.0.1, 127.0.0.2',
    })
    const req = createReq('127.0.0.2', {
      headers: { 'x-forwarded-for': '10.0.0.1' },
    })
    checkError(ipfilter, req, () => {
      const untrustedReq = createReq('127.0.0.3', {
        headers: { 'x-forwarded-for': '10.0.0.1' },
      })
      checkAllowed(ipfilter, untrustedReq, done)
    })
  })
})

describe('deniedError', () => {
  it('should have custom message', () => {
    const err = new IpDeniedError('custom message')
    expect(err).toBeInstanceOf(IpDeniedError)
    expect(err.message).toBe('custom message')
    expect(err.status).toBe(403)
    expect(err.statusCode).toBe(403)
  })

  it('should have no custom message', () => {
    const err = new IpDeniedError()
    expect(err).toBeInstanceOf(IpDeniedError)
    expect(err.message).toBe('The requesting IP was denied')
  })
})

describe('excluding route pathname matching', () => {
  const makeReq = (url, remoteAddress = '190.0.0.1') =>
    createReq(remoteAddress, { url })

  describe('with path exclusion /health in allow mode', () => {
    let ipfilter

    beforeEach(() => {
      ipfilter = IpFilter(['10.0.0.1'], {
        log: false,
        mode: 'allow',
        excluding: ['/health'],
      })
    })

    it('should allow exact excluded path', (done) => {
      checkAllowed(ipfilter, makeReq('/health'), done)
    })

    it('should allow excluded path with query string', (done) => {
      checkAllowed(ipfilter, makeReq('/health?check=1'), done)
    })

    it('should allow excluded path with trailing slash', (done) => {
      checkAllowed(ipfilter, makeReq('/health/'), done)
    })

    it('should allow subpath under excluded path', (done) => {
      checkAllowed(ipfilter, makeReq('/health/live'), done)
    })

    it('should deny protected route with excluded path in query string', (done) => {
      checkError(ipfilter, makeReq('/admin?x=/health'), done)
    })

    it('should deny protected route with excluded path in hash fragment', (done) => {
      checkError(ipfilter, makeReq('/admin#/health'), done)
    })

    it('should deny protected route containing excluded path as suffix segment', (done) => {
      checkError(ipfilter, makeReq('/admin/health'), done)
    })

    it('should deny path sharing prefix without segment boundary', (done) => {
      checkError(ipfilter, makeReq('/healthcheck'), done)
    })

    it('should deny path traversal attempting to bypass via dot segments', (done) => {
      checkError(ipfilter, makeReq('/health/../admin'), () => {
        checkError(ipfilter, makeReq('/admin/../health'), () => {
          checkError(ipfilter, makeReq('/admin/./../health'), () => {
            checkError(ipfilter, makeReq('/health/.'), () => {
              checkError(ipfilter, makeReq('/health/..'), () => {
                checkError(ipfilter, makeReq('/health/%2e%2e/admin'), () => {
                  checkError(ipfilter, makeReq('/health/..%2fadmin'), () => {
                    checkError(ipfilter, makeReq('/health/..\\admin'), () => {
                      checkError(ipfilter, makeReq('//health'), done)
                    })
                  })
                })
              })
            })
          })
        })
      })
    })

    it('should deny when req.url is undefined or empty', (done) => {
      checkError(ipfilter, makeReq(undefined), () => {
        checkError(ipfilter, makeReq(''), () => {
          checkError(ipfilter, makeReq('?x=/health'), done)
        })
      })
    })
  })

  describe('with path exclusion /health in deny mode', () => {
    let ipfilter

    beforeEach(() => {
      ipfilter = IpFilter(['127.0.0.1'], {
        log: false,
        mode: 'deny',
        excluding: ['/health'],
      })
    })

    it('should allow blocked IP on excluded path', (done) => {
      checkAllowed(ipfilter, makeReq('/health', '127.0.0.1'), done)
    })

    it('should deny blocked IP on protected route with excluded path in query string', (done) => {
      checkError(ipfilter, makeReq('/admin?x=/health', '127.0.0.1'), done)
    })
  })

  describe('with custom regex and trailing-slash exclusions', () => {
    it('should support trailing-slash prefix exclusions', (done) => {
      const filter = IpFilter(['10.0.0.1'], {
        log: false,
        mode: 'allow',
        excluding: ['/public/'],
      })
      checkAllowed(filter, makeReq('/public/logo.png'), () => {
        checkError(filter, makeReq('/public'), () => {
          checkError(filter, makeReq('/admin/public/logo.png'), done)
        })
      })
    })

    it('should support explicitly anchored regex strings', (done) => {
      const filter = IpFilter(['10.0.0.1'], {
        log: false,
        mode: 'allow',
        excluding: ['^/health$'],
      })
      checkAllowed(filter, makeReq('/health?ok=1'), () => {
        checkError(filter, makeReq('/health/sub'), () => {
          checkError(filter, makeReq('/admin?x=/health'), done)
        })
      })
    })

    it('should support non-slash-prefixed regex patterns against pathname only', (done) => {
      const filter = IpFilter(['10.0.0.1'], {
        log: false,
        mode: 'allow',
        excluding: ['\\.css$'],
      })
      checkAllowed(filter, makeReq('/assets/app.css?v=1'), () => {
        checkError(filter, makeReq('/admin?x=app.css'), done)
      })
    })

    it('should support RegExp instances including global flag without statefulness', (done) => {
      const filter = IpFilter(['10.0.0.1'], {
        log: false,
        mode: 'allow',
        excluding: [/^\/health$/g],
      })
      checkAllowed(filter, makeReq('/health?a=1'), () => {
        checkAllowed(filter, makeReq('/health?b=2'), () => {
          checkError(filter, makeReq('/admin?x=/health'), done)
        })
      })
    })
  })
})

describe('IPv4-mapped IPv6 address normalization', () => {
  describe('explicit IP matching', () => {
    it('should deny IPv4-mapped IPv6 addresses against IPv4 deny entry', (done) => {
      const filter = IpFilter(['127.0.0.1'], { mode: 'deny', log: false })
      checkError(filter, createReq('::ffff:127.0.0.1'), () => {
        checkError(filter, createReq('::FFFF:127.0.0.1'), () => {
          checkError(filter, createReq('::ffff:7f00:1'), () => {
            checkError(filter, createReq('0:0:0:0:0:ffff:127.0.0.1'), () => {
              checkError(filter, createReq('::ffff:127.0.0.1:3000'), () => {
                checkError(filter, createReq('[::ffff:127.0.0.1]:3000'), done)
              })
            })
          })
        })
      })
    })

    it('should allow non-matching IPv4-mapped IPv6 and native IPv6 addresses in deny mode', (done) => {
      const filter = IpFilter(['127.0.0.1'], { mode: 'deny', log: false })
      checkAllowed(filter, createReq('::ffff:10.0.0.1'), () => {
        checkAllowed(filter, createReq('::1'), done)
      })
    })

    it('should allow IPv4-mapped IPv6 address against IPv4 allow entry', (done) => {
      const filter = IpFilter(['127.0.0.1'], { mode: 'allow', log: false })
      checkAllowed(filter, createReq('::ffff:127.0.0.1'), () => {
        checkAllowed(filter, createReq('::ffff:7f00:1'), () => {
          checkError(filter, createReq('::ffff:10.0.0.1'), done)
        })
      })
    })

    it('should match IPv4 client against configured IPv4-mapped IPv6 entry', (done) => {
      const filter = IpFilter(['::ffff:127.0.0.1'], {
        mode: 'deny',
        log: false,
      })
      checkError(filter, createReq('127.0.0.1'), () => {
        checkError(filter, createReq('::ffff:7f00:1'), () => {
          checkAllowed(filter, createReq('127.0.0.2'), done)
        })
      })
    })

    it('should match equivalent compressed and expanded IPv6 addresses', (done) => {
      const filter = IpFilter(['2001:4860:8006::62'], {
        mode: 'allow',
        log: false,
      })
      checkAllowed(filter, createReq('2001:4860:8006:0:0:0:0:62'), done)
    })
  })

  describe('CIDR block matching', () => {
    it('should deny IPv4-mapped IPv6 addresses against IPv4 CIDR deny entry', (done) => {
      const filter = IpFilter(['127.0.0.0/8'], { mode: 'deny', log: false })
      checkError(filter, createReq('::ffff:127.0.0.1'), () => {
        checkError(filter, createReq('::ffff:7f00:1'), () => {
          checkError(filter, createReq('::ffff:127.0.0.1:3000'), () => {
            checkAllowed(filter, createReq('::ffff:10.0.0.1'), () => {
              checkAllowed(filter, createReq('::1'), done)
            })
          })
        })
      })
    })

    it('should allow IPv4-mapped IPv6 addresses against IPv4 CIDR allow entry', (done) => {
      const filter = IpFilter(['127.0.0.0/8'], { mode: 'allow', log: false })
      checkAllowed(filter, createReq('::ffff:127.0.0.1'), () => {
        checkError(filter, createReq('::ffff:10.0.0.1'), done)
      })
    })

    it('should match IPv4 and IPv4-mapped IPv6 against mapped IPv6 CIDR entries', (done) => {
      const filter = IpFilter(['::ffff:127.0.0.0/104'], {
        mode: 'deny',
        log: false,
      })
      checkError(filter, createReq('127.0.0.1'), () => {
        checkError(filter, createReq('::ffff:127.0.0.1'), () => {
          checkAllowed(filter, createReq('10.0.0.1'), done)
        })
      })
    })

    it('should handle malformed CIDR prefixes and empty client IP gracefully', (done) => {
      const outOfRange = IpFilter(['127.0.0.0/99'], {
        mode: 'allow',
        log: false,
      })
      const nonNumeric = IpFilter(['127.0.0.0/8abc'], {
        mode: 'allow',
        log: false,
      })
      const extraSlash = IpFilter(['127.0.0.0/8/16'], {
        mode: 'allow',
        log: false,
      })
      const validCidr = IpFilter(['127.0.0.0/8'], {
        mode: 'allow',
        log: false,
      })
      checkError(outOfRange, createReq('127.0.0.1'), () => {
        checkError(nonNumeric, createReq('127.0.0.1'), () => {
          checkError(extraSlash, createReq('127.0.0.1'), () => {
            checkError(validCidr, createReq(''), done)
          })
        })
      })
    })
  })

  describe('range matching', () => {
    it('should deny IPv4-mapped IPv6 addresses against IPv4 range deny entry', (done) => {
      const filter = IpFilter([['127.0.0.0', '127.0.0.255']], {
        mode: 'deny',
        log: false,
      })
      checkError(filter, createReq('::ffff:127.0.0.1'), () => {
        checkError(filter, createReq('::ffff:7f00:1'), () => {
          checkError(filter, createReq('[::ffff:127.0.0.1]:3000'), () => {
            checkAllowed(filter, createReq('::ffff:127.0.1.1'), () => {
              checkAllowed(filter, createReq('::1'), done)
            })
          })
        })
      })
    })

    it('should match single-element range with IPv4-mapped IPv6 address', (done) => {
      const filter = IpFilter([['127.0.0.1']], { mode: 'deny', log: false })
      checkError(filter, createReq('::ffff:127.0.0.1'), () => {
        checkAllowed(filter, createReq('::ffff:127.0.0.2'), done)
      })
    })

    it('should match IPv4 client against configured IPv4-mapped IPv6 range', (done) => {
      const filter = IpFilter([['::ffff:127.0.0.1', '::ffff:127.0.0.255']], {
        mode: 'allow',
        log: false,
      })
      checkAllowed(filter, createReq('127.0.0.5'), () => {
        checkError(filter, createReq('127.0.1.1'), done)
      })
    })

    it('should handle mixed IPv4-mapped explicit IPs and ranges without throwing', (done) => {
      const filter = IpFilter(
        ['::ffff:10.0.0.1', ['127.0.0.1', '127.0.0.10']],
        { mode: 'deny', log: false },
      )
      checkError(filter, createReq('10.0.0.1'), () => {
        checkError(filter, createReq('::ffff:127.0.0.5'), () => {
          checkAllowed(filter, createReq('192.168.1.1'), done)
        })
      })
    })

    it('should handle empty client IP against range gracefully', (done) => {
      const filter = IpFilter([['127.0.0.1', '127.0.0.10']], {
        mode: 'allow',
        log: false,
      })
      checkError(filter, createReq(''), done)
    })
  })

  describe('dual-stack HTTP server integration', () => {
    const runDualStackRequest = (ips, opts) =>
      new Promise((resolve, reject) => {
        const middleware = IpFilter(ips, { log: false, ...opts })
        const server = http.createServer((req, res) => {
          middleware(req, res, (err) => {
            if (err) {
              res.statusCode = err.statusCode || 403
              res.end(err.message)
              return
            }
            res.statusCode = 200
            res.end('ok')
          })
        })
        server.listen(0, () => {
          const { port } = server.address()
          http
            .get(`http://127.0.0.1:${port}/admin`, (res) => {
              let body = ''
              res.on('data', (chunk) => {
                body += chunk
              })
              res.on('end', () => {
                server.close(() =>
                  resolve({ statusCode: res.statusCode, body }),
                )
              })
            })
            .on('error', (err) => {
              server.close(() => reject(err))
            })
        })
      })

    it('should deny IPv4 client on dual-stack socket for explicit, CIDR, and range deny rules', async () => {
      const explicitRes = await runDualStackRequest(['127.0.0.1'], {
        mode: 'deny',
      })
      expect(explicitRes.statusCode).toBe(403)

      const cidrRes = await runDualStackRequest(['127.0.0.0/8'], {
        mode: 'deny',
      })
      expect(cidrRes.statusCode).toBe(403)

      const rangeRes = await runDualStackRequest(
        [['127.0.0.0', '127.0.0.255']],
        { mode: 'deny' },
      )
      expect(rangeRes.statusCode).toBe(403)

      const allowedRes = await runDualStackRequest(['10.0.0.1'], {
        mode: 'deny',
      })
      expect(allowedRes.statusCode).toBe(200)
    })
  })
})
