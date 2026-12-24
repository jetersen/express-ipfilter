/*!
 * Express - IP Filter
 * Copyright(c) 2014 Bradley and Montgomery Inc.
 * MIT Licensed
 */

'use strict'

/**
 * Module dependencies.
 */
const iputil = require('neoip')
const IpDeniedError = require('./deniedError')
const proxyaddr = require('proxy-addr')

/**
 * express-ipfilter:
 *
 * IP Filtering middleware;
 *
 * Examples:
 *
 *      const ipfilter = require('ipfilter'),
 *          ips = ['127.0.0.1'];
 *          getIps = function() { return ['127.0.0.1']; };
 *
 *      app.use(ipfilter(ips));
 *      app.use(ipfilter(getIps));
 *
 * Options:
 *
 *  - `mode` whether to deny or grant access to the IPs provided. Defaults to 'deny'.
 *  - `logF` Function to use for logging.
 *  - `log` console log actions. Defaults to true.
 *  - 'excluding' routes that should be excluded from ip filtering
 *  - 'trustProxy' trust proxy settings just like in express. The trust proxy setting is implemented using the proxy-addr package. (http://expressjs.com/en/guide/behind-proxies.html)
 *
 * @param [ips] {Array} IP addresses or {Function} that returns the array of IP addresses
 * @param [opts] {Object} options
 * @api public
 */
module.exports = function ipfilter(ips, opts) {
  const getIps =
    typeof ips === 'function'
      ? ips
      : () => (ips ? (Array.isArray(ips) ? ips : [ips]) : [])
  const logger = (message) => console.log(message)

  /**
   * Compile "proxy trust" value to function. (from express)
   *
   * @param  {Boolean|String|Number|Array|Function} val
   * @return {Function}
   * @api private
   */
  const compileTrust = (val) => {
    if (typeof val === 'function') return val

    if (val === true) {
      // Support plain true/falses
      return () => true
    }

    if (typeof val === 'number') {
      // Support trusting hop count
      return (a, i) => i < val
    }

    if (typeof val === 'string') {
      // Support comma-separated values
      val = val.split(/ *, */)
    }

    return proxyaddr.compile(val || [])
  }

  const getOpt = (key, fallback) =>
    opts && opts[key] !== undefined ? opts[key] : fallback

  const settings = {
    mode: getOpt('mode', 'deny'),
    log: getOpt('log', true),
    logLevel: getOpt('logLevel', undefined),
    logF: getOpt('logF', logger),
    excluding: getOpt('excluding', []),
    trustProxy: getOpt('trustProxy', false), // This is the default used by express.
    detectIp: getOpt('detectIp', undefined),
  }

  const mode = settings.mode.toLowerCase()

  if (typeof settings.detectIp !== 'function') {
    const trust = compileTrust(settings.trustProxy)
    settings.detectIp = (req) => proxyaddr(req, trust)
  }

  const stripPort = (ip) => {
    if (ip.startsWith('[')) {
      // Bracketed IPv6 with optional numeric port: [::1]:3000 -> ::1
      const bracket = ip.indexOf(']')
      if (bracket > -1) {
        const rest = ip.substring(bracket + 1)
        if (rest === '' || /^:\d+$/.test(rest)) {
          return ip.substring(1, bracket)
        }
      }
      return ip
    }
    if (iputil.isV4Format(ip) || iputil.isV6Format(ip)) {
      return ip
    }
    // Unrecognized format, strip numeric port suffix if present
    const lastColon = ip.lastIndexOf(':')
    if (lastColon > -1 && /^\d+$/.test(ip.substring(lastColon + 1))) {
      return ip.substring(0, lastColon)
    }
    return ip
  }

  const isValidIp = (ip) =>
    typeof ip === 'string' && (iputil.isV4Format(ip) || iputil.isV6Format(ip))

  const isIpv4Mapped = (bytes) => {
    if (bytes.length !== 16) return false
    for (let i = 0; i < 10; i++) {
      if (bytes[i] !== 0) return false
    }
    return bytes[10] === 0xff && bytes[11] === 0xff
  }

  const normalizeIp = (ip) => {
    if (typeof ip !== 'string' || !ip) return ''
    const clean = stripPort(ip)
    if (iputil.isV6Format(clean)) {
      const bytes = iputil.toUInt8Array(clean)
      if (isIpv4Mapped(bytes)) {
        return `${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`
      }
    }
    return clean
  }

  const compareIps = (a, b) => {
    const ba = iputil.toUInt8Array(a)
    const bb = iputil.toUInt8Array(b)
    if (ba.length !== bb.length) return null
    for (let i = 0; i < ba.length; i++) {
      if (ba[i] !== bb[i]) return ba[i] - bb[i]
    }
    return 0
  }

  const matchesExplicitIp = (normIp, constraint) => {
    const normConstraint = normalizeIp(constraint)
    if (!normIp || !normConstraint) return false
    return isValidIp(normIp) && isValidIp(normConstraint)
      ? compareIps(normIp, normConstraint) === 0
      : normIp === normConstraint
  }

  const inCidr = (normAddr, cidr) => {
    const parts = cidr.split('/')
    if (parts.length !== 2 || !/^\d+$/.test(parts[1])) return false
    const [network, prefixStr] = parts
    let prefix = parseInt(prefixStr, 10)
    if (!isValidIp(normAddr) || !isValidIp(network)) return false
    let netBytes = iputil.toUInt8Array(network)
    if (isIpv4Mapped(netBytes) && prefix >= 96) {
      netBytes = netBytes.slice(12)
      prefix -= 96
    }
    if (prefix > netBytes.length * 8) {
      return false
    }
    const addrBytes = iputil.toUInt8Array(normAddr)
    if (addrBytes.length !== netBytes.length) return false
    const fullBytes = Math.floor(prefix / 8)
    for (let i = 0; i < fullBytes; i++) {
      if (addrBytes[i] !== netBytes[i]) return false
    }
    const remainBits = prefix % 8
    if (remainBits > 0) {
      const mask = 0xff << (8 - remainBits)
      if ((addrBytes[fullBytes] & mask) !== (netBytes[fullBytes] & mask))
        return false
    }
    return true
  }

  const matchesRange = (normIp, constraint) => {
    if (constraint.length > 1) {
      const start = normalizeIp(constraint[0])
      const end = normalizeIp(constraint[1])
      if (!isValidIp(normIp) || !isValidIp(start) || !isValidIp(end)) {
        return false
      }
      const cmpStart = compareIps(normIp, start)
      const cmpEnd = compareIps(normIp, end)
      return (
        cmpStart !== null && cmpEnd !== null && cmpStart >= 0 && cmpEnd <= 0
      )
    }
    if (constraint.length === 1) {
      return matchesExplicitIp(normIp, constraint[0])
    }
    return false
  }

  const matchesConstraint = (constraint, normIp) => {
    if (typeof constraint === 'string') {
      return constraint.includes('/')
        ? inCidr(normIp, constraint)
        : matchesExplicitIp(normIp, constraint)
    }

    if (Array.isArray(constraint)) {
      return matchesRange(normIp, constraint)
    }

    return false
  }

  const DOT_SEGMENT_RE =
    /(?:^|[/\\]|%2f|%5c)(?:\.|%2e){1,2}(?:[/\\]|%2f|%5c|$)/i

  const getPathname = (url) => {
    if (typeof url !== 'string' || url.length === 0) return ''
    const pathname = url.split(/[?#]/, 1)[0]
    if (pathname.length === 0 || DOT_SEGMENT_RE.test(pathname)) return ''
    return pathname
  }

  const compileExclude = (exclude) => {
    if (exclude instanceof RegExp) {
      return new RegExp(exclude.source, exclude.flags.replace(/[gy]/g, ''))
    }
    if (typeof exclude === 'string' && exclude.startsWith('/')) {
      const suffix = exclude.endsWith('/') ? '' : '(?:/|$)'
      return new RegExp(`^(?:${exclude})${suffix}`)
    }
    return new RegExp(exclude)
  }

  const compiledExcluding = settings.excluding.map((exclude) => ({
    pattern: exclude,
    regex: compileExclude(exclude),
  }))

  const matchClientIp = (ip, ipList) => {
    const normIp = normalizeIp(ip)
    const matched = ipList.some((constraint) =>
      matchesConstraint(constraint, normIp),
    )
    return mode === 'allow' ? matched : !matched
  }

  const error = (ip, next) => {
    const err = new IpDeniedError('Access denied to IP address: ' + ip, { ip })
    return next(err)
  }

  return (req, res, next) => {
    if (compiledExcluding.length > 0) {
      const pathname = getPathname(req.url)
      const match = compiledExcluding.find(({ regex }) => regex.test(pathname))

      if (match) {
        if (settings.log && settings.logLevel !== 'deny') {
          settings.logF('Access granted for excluded path: ' + match.pattern)
        }
        return next()
      }
    }

    const _ips = getIps()
    if (!_ips || !_ips.length) {
      if (mode === 'allow') {
        // ip list is empty, thus no one allowed
        return error('0.0.0.0/0', next)
      } else {
        // there are no blocked ips, skip
        return next()
      }
    }

    const ip = settings.detectIp(req)

    if (matchClientIp(ip, _ips)) {
      // Grant access
      if (settings.log && settings.logLevel !== 'deny') {
        settings.logF('Access granted to IP address: ' + ip)
      }

      return next()
    }

    // Deny access
    if (settings.log && settings.logLevel !== 'allow') {
      settings.logF('Access denied to IP address: ' + ip)
    }

    return error(ip, next)
  }
}
