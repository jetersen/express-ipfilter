import path from 'node:path'
import cookieParser from 'cookie-parser'
import express from 'express'
import { IpDeniedError, IpFilter } from 'express-ipfilter'
import logger from 'morgan'
import favicon from 'serve-favicon'
import indexRouter from './routes/index.js'
import usersRouter from './routes/users.js'

const app = express()

// view engine setup
app.set('views', path.join(import.meta.dirname, 'views'))
app.set('view engine', 'pug')

app.use(favicon(path.join(import.meta.dirname, 'public', 'favicon.ico')))
app.use(logger('dev'))
app.use(express.json())
app.use(express.urlencoded({ extended: false }))
app.use(cookieParser())
app.use(express.static(path.join(import.meta.dirname, 'public')))

const ips = ['127.0.0.1']
app.use(IpFilter(ips, { mode: 'allow' }))

app.use('/', indexRouter)
app.use('/users', usersRouter)

// catch 404 and forward to error handler
app.use((_req, _res, next) => {
  const err = new Error('Not Found')
  err.status = 404
  next(err)
})

// error handlers

// development error handler (will print stacktrace)
if (app.get('env') === 'development') {
  app.use((err, _req, res, _next) => {
    console.log('Error handler', err)
    if (err instanceof IpDeniedError) {
      res.status(401)
    } else {
      res.status(err.status || 500)
    }

    res.render('error', {
      message: 'You shall not pass',
      error: err,
    })
  })
}

// production error handler (no stacktraces leaked to user)
app.use((err, _req, res, _next) => {
  console.log('Error handler', err)
  res.status(err.status || 500)
  res.render('error', {
    message: err.message,
    error: {},
  })
})

export default app
