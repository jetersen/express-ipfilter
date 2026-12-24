import type { Request, RequestHandler, Response } from 'express'
import { expect, vi } from 'vite-plus/test'
import { IpDeniedError } from '../src/index'

export interface MockReq {
  headers: Record<string, string | undefined>
  socket?: { remoteAddress: string }
  connection?: { remoteAddress: string }
  url?: string
}

export const createReq = (remoteAddress = '', overrides: Partial<MockReq> = {}): MockReq => ({
  headers: {},
  socket: {
    remoteAddress,
  },
  ...overrides,
})

export const runMiddleware = (middleware: RequestHandler, req: MockReq) => {
  const next = vi.fn<(err?: unknown) => void>()
  middleware(req as unknown as Request, {} as unknown as Response, next)
  return next
}

export const expectAllowed = (middleware: RequestHandler, req: MockReq) => {
  const next = runMiddleware(middleware, req)
  expect(next).toHaveBeenCalledTimes(1)
  expect(next).toHaveBeenCalledWith()
}

export const expectDenied = (middleware: RequestHandler, req: MockReq) => {
  const next = runMiddleware(middleware, req)
  expect(next).toHaveBeenCalledTimes(1)
  expect(next.mock.calls[0]?.[0]).toBeInstanceOf(IpDeniedError)
}
