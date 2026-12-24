/*!
 * Express - IP Filter
 * Copyright(c) 2014 Bradley and Montgomery Inc.
 * MIT Licensed
 */

import type { Request, RequestHandler } from 'express'
import * as iputil from 'neoip'
import proxyaddr from 'proxy-addr'
import { IpDeniedError } from './deniedError'

export type Ip = string
export type CidrRange = string
export type Route = string
export type StartEndIpRange = Ip[]
export type IpRange = CidrRange | StartEndIpRange
export type IpList = Array<Ip | IpRange>
export type ReadonlyIpList = ReadonlyArray<Ip | readonly Ip[]>
export type IpFilterMode = 'deny' | 'allow'
export type LogLevel = 'all' | 'deny' | 'allow'

export interface IpCallback {
  (): ReadonlyIpList
}

export type TrustProxy =
  | boolean
  | number
  | string
  | readonly string[]
  | ((addr: string, hopIndex: number) => boolean)

export interface IpFilterOptions {
  detectIp?: (request: Request) => Ip
  excluding?: readonly (Route | RegExp)[]
  log?: boolean
  logLevel?: LogLevel
  logF?: (message: string) => void
  mode?: IpFilterMode
  trustProxy?: TrustProxy
}

type IpConstraint = Ip | readonly Ip[]

const logger = (message: string): void => {
  console.log(message)
}

/**
 * Compile "proxy trust" value to function. (from express)
 */
const compileTrust = (val: TrustProxy): ((addr: string, i: number) => boolean) => {
  if (typeof val === 'function') return val

  if (val === true) {
    // Support plain true/false
    return () => true
  }

  if (typeof val === 'number') {
    // Support trusting hop count
    return (_a, i) => i < val
  }

  if (typeof val === 'string') {
    // Support comma-separated values
    return proxyaddr.compile(val.split(/ *, */))
  }

  return proxyaddr.compile(val ? [...val] : [])
}

const resolveDetectIp = (
  customDetectIp: IpFilterOptions['detectIp'],
  trustProxy: TrustProxy,
): ((req: Request) => Ip) => {
  if (typeof customDetectIp === 'function') {
    return customDetectIp
  }
  const trust = compileTrust(trustProxy)
  return (req: Request) => proxyaddr(req, trust)
}

const stripPort = (ip: string): string => {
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

const stripV6Zone = (ip: string): string => {
  const zone = ip.indexOf('%')
  return zone > -1 ? ip.substring(0, zone) : ip
}

const isValidIp = (ip: unknown): ip is string =>
  typeof ip === 'string' && (iputil.isV4Format(ip) || iputil.isV6Format(ip))

const isIpv4Mapped = (bytes: Uint8Array): boolean => {
  if (bytes.length !== 16) return false
  for (let i = 0; i < 10; i++) {
    if (bytes[i] !== 0) return false
  }
  return bytes[10] === 0xff && bytes[11] === 0xff
}

const normalizeIp = (ip: unknown): string => {
  if (typeof ip !== 'string' || !ip) return ''
  let clean = stripPort(ip)
  if (iputil.isV6Format(clean)) {
    clean = stripV6Zone(clean)
    const bytes = iputil.toUInt8Array(clean)
    if (isIpv4Mapped(bytes)) {
      return `${bytes[12]}.${bytes[13]}.${bytes[14]}.${bytes[15]}`
    }
  }
  return clean
}

const compareIps = (a: string, b: string): number | null => {
  const ba = iputil.toUInt8Array(a)
  const bb = iputil.toUInt8Array(b)
  if (ba.length !== bb.length) return null
  for (let i = 0; i < ba.length; i++) {
    if (ba[i] !== bb[i]) return ba[i] - bb[i]
  }
  return 0
}

const inCidr = (normAddr: string, cidr: string): boolean => {
  const parts = cidr.split('/')
  if (parts.length !== 2 || !/^\d+$/.test(parts[1])) return false
  let network = parts[0]
  let prefix = parseInt(parts[1], 10)
  if (!isValidIp(normAddr) || !isValidIp(network)) return false
  if (iputil.isV6Format(network)) {
    network = stripV6Zone(network)
  }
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
    if ((addrBytes[fullBytes] & mask) !== (netBytes[fullBytes] & mask)) {
      return false
    }
  }
  return true
}

const DOT_SEGMENT_RE = /(?:^|[/\\]|%2f|%5c)(?:\.|%2e){1,2}(?:[/\\]|%2f|%5c|$)/i

const getPathname = (url: string | undefined): string | null => {
  if (typeof url !== 'string' || url.length === 0) return null
  const pathname = url.split(/[?#]/, 1)[0]
  if (pathname.length === 0 || DOT_SEGMENT_RE.test(pathname)) return null
  return pathname
}

const compileExclude = (exclude: Route | RegExp): RegExp => {
  if (exclude instanceof RegExp) {
    return new RegExp(exclude.source, exclude.flags.replace(/[gy]/g, ''))
  }
  if (typeof exclude === 'string' && exclude.startsWith('/')) {
    const suffix = exclude.endsWith('/') ? '' : '(?:/|$)'
    return new RegExp(`^(?:${exclude})${suffix}`)
  }
  return new RegExp(exclude)
}

const matchesExplicitIp = (normIp: string, constraint: string): boolean => {
  const normConstraint = normalizeIp(constraint)
  if (!normIp || !normConstraint) return false
  return isValidIp(normIp) && isValidIp(normConstraint)
    ? compareIps(normIp, normConstraint) === 0
    : normIp === normConstraint
}

const matchesRange = (normIp: string, constraint: readonly Ip[]): boolean => {
  if (constraint.length > 1) {
    const start = normalizeIp(constraint[0])
    const end = normalizeIp(constraint[1])
    if (!isValidIp(normIp) || !isValidIp(start) || !isValidIp(end)) {
      return false
    }
    const cmpStart = compareIps(normIp, start)
    const cmpEnd = compareIps(normIp, end)
    return cmpStart !== null && cmpEnd !== null && cmpStart >= 0 && cmpEnd <= 0
  }
  if (constraint.length === 1) {
    return matchesExplicitIp(normIp, constraint[0])
  }
  return false
}

const matchesConstraint = (constraint: IpConstraint, normIp: string): boolean => {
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

/**
 * express-ipfilter:
 *
 * IP Filtering middleware for Express.
 */
export function IpFilter(
  ips?: Ip | ReadonlyIpList | IpCallback,
  opts?: IpFilterOptions,
): RequestHandler {
  const getIps: IpCallback =
    typeof ips === 'function' ? ips : () => (ips ? (Array.isArray(ips) ? ips : [ips]) : [])

  const mode = (opts?.mode ?? 'deny').toLowerCase()
  const log = opts?.log ?? true
  const logLevel = opts?.logLevel
  const logF = opts?.logF ?? logger
  const excluding = opts?.excluding ?? []
  const trustProxy = opts?.trustProxy ?? false

  const detectIp = resolveDetectIp(opts?.detectIp, trustProxy)

  const compiledExcluding = excluding.map((exclude) => ({
    pattern: exclude,
    regex: compileExclude(exclude),
  }))

  const matchClientIp = (ip: string, ipList: ReadonlyIpList): boolean => {
    const normIp = normalizeIp(ip)
    const matched = ipList.some((constraint) => matchesConstraint(constraint, normIp))
    return mode === 'allow' ? matched : !matched
  }

  return (req, _res, next) => {
    if (compiledExcluding.length > 0) {
      const pathname = getPathname(req.url)
      if (pathname !== null) {
        const match = compiledExcluding.find(({ regex }) => regex.test(pathname))

        if (match) {
          if (log && logLevel !== 'deny') {
            logF(`Access granted for excluded path: ${String(match.pattern)}`)
          }
          return next()
        }
      }
    }

    const ipList = getIps()
    if (!ipList || !ipList.length) {
      if (mode === 'allow') {
        // ip list is empty, thus no one allowed
        return next(
          new IpDeniedError('Access denied to IP address: 0.0.0.0/0', { ip: '0.0.0.0/0' }),
        )
      }
      // there are no blocked ips, skip
      return next()
    }

    const ip = detectIp(req)

    if (matchClientIp(ip, ipList)) {
      if (log && logLevel !== 'deny') {
        logF(`Access granted to IP address: ${ip}`)
      }
      return next()
    }

    if (log && logLevel !== 'allow') {
      logF(`Access denied to IP address: ${ip}`)
    }

    return next(new IpDeniedError(`Access denied to IP address: ${ip}`, { ip }))
  }
}
