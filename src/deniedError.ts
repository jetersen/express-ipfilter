export interface IpDeniedErrorExtra {
  ip?: string
  [key: string]: unknown
}

export class IpDeniedError extends Error {
  status: number
  statusCode: number
  extra?: IpDeniedErrorExtra

  constructor(message?: string, extra?: IpDeniedErrorExtra) {
    super(message || 'The requesting IP was denied')
    this.name = this.constructor.name
    this.extra = extra
    this.status = this.statusCode = 403
  }
}
