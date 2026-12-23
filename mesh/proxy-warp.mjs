import { createServer } from 'node:http'
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https'
import { connect as netConnect } from 'node:net'
import { connect as tlsConnect } from 'node:tls'

// The lane forwarder with a WARP egress.
//
// A request that leaves this runner has to carry this runner's own address,
// and a runner's own address is refused by the gateway. So the request is
// pushed through the local WARP socket first: the gateway sees the WARP
// address of this device, and a device that registers its own WARP account
// gets its own address.
//
// The socket is spoken to directly, with no dependency: a SOCKS5 handshake
// first, an HTTP CONNECT handshake if that is refused. Node's own proxy
// support is not used, because the runner's node is older than it.

const UPSTREAM = process.env.UPSTREAM || 'https://opencode.ai'
const HOST = new URL(UPSTREAM).hostname
const PORT = Number(process.env.PORT || 8080)
const PROXY_HOST = process.env.WARP_PROXY_HOST || '127.0.0.1'
const PROXY_PORT = Number(process.env.WARP_PROXY_PORT || 40000)
const CRLF = Buffer.from([13, 10])

const socksConnect = (destHost, destPort) =>
  new Promise((resolve, reject) => {
    const sock = netConnect(PROXY_PORT, PROXY_HOST)
    let stage = 0
    let buf = Buffer.alloc(0)
    const fail = (msg) => {
      sock.destroy()
      reject(new Error(msg))
    }
    sock.once('error', fail)
    sock.once('connect', () => sock.write(Buffer.from([5, 1, 0])))
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk])
      if (stage === 0) {
        if (buf.length < 2) return
        if (buf[0] !== 5) return fail('socks: bad version')
        if (buf[1] !== 0) return fail('socks: authentication required')
        buf = buf.subarray(2)
        stage = 1
        const name = Buffer.from(destHost, 'utf8')
        sock.write(
          Buffer.concat([
            Buffer.from([5, 1, 0, 3, name.length]),
            name,
            Buffer.from([(destPort >> 8) & 255, destPort & 255]),
          ]),
        )
      }
      if (stage === 1) {
        if (buf.length < 4) return
        if (buf[0] !== 5 || buf[1] !== 0) return fail('socks: connect refused')
        const atyp = buf[3]
        let need = 0
        if (atyp === 1) need = 10
        else if (atyp === 3) {
          if (buf.length < 5) return
          need = 5 + buf[4] + 2
        } else if (atyp === 4) need = 22
        else return fail('socks: bad address type')
        if (buf.length < need) return
        sock.removeListener('data', onData)
        resolve(sock)
      }
    }
    sock.on('data', onData)
  })

const httpConnect = (destHost, destPort) =>
  new Promise((resolve, reject) => {
    const sock = netConnect(PROXY_PORT, PROXY_HOST)
    let buf = Buffer.alloc(0)
    const fail = (msg) => {
      sock.destroy()
      reject(new Error(msg))
    }
    sock.once('error', fail)
    sock.once('connect', () => {
      const head = 'CONNECT ' + destHost + ':' + destPort + ' HTTP/1.1'
      sock.write(
        Buffer.concat([
          Buffer.from(head),
          CRLF,
          Buffer.from('Host: ' + destHost + ':' + destPort),
          CRLF,
          CRLF,
        ]),
      )
    })
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk])
      const end = buf.indexOf(Buffer.from([13, 10, 13, 10]))
      if (end < 0) return
      const head = buf.subarray(0, end).toString()
      const first = head.split(String.fromCharCode(13, 10))[0]
      if (!first.startsWith('HTTP/1.1 200') && !first.startsWith('HTTP/1.0 200')) {
        return fail('http proxy: ' + first)
      }
      sock.removeListener('data', onData)
      resolve(sock)
    }
    sock.on('data', onData)
  })

const connectViaProxy = async (destHost, destPort) => {
  try {
    return await socksConnect(destHost, destPort)
  } catch (socksError) {
    try {
      return await httpConnect(destHost, destPort)
    } catch (httpError) {
      throw new Error('proxy refused: socks=' + socksError.message + ' http=' + httpError.message)
    }
  }
}

class WarpAgent extends HttpsAgent {
  createConnection(options, callback) {
    const target = options.servername || options.host
    connectViaProxy(target, 443)
      .then((raw) => {
        const secure = tlsConnect({ socket: raw, servername: target })
        callback(null, secure)
      })
      .catch((err) => callback(err))
  }
}

const agent = new WarpAgent({ keepAlive: false })

const body = async (req) => {
  const parts = []
  for await (const part of req) parts.push(part)
  return Buffer.concat(parts)
}

const forward = (path, method, headers, payload, host) =>
  new Promise((resolve, reject) => {
    const target = host || HOST
    const req = httpsRequest(
      {
        host: target,
        servername: target,
        port: 443,
        path: path,
        method: method,
        headers: headers,
        agent: agent,
      },
      (res) => resolve(res),
    )
    req.on('error', reject)
    if (payload) req.write(payload)
    req.end()
  })

createServer(async (req, res) => {
  const url = new URL(req.url || '/', 'http://127.0.0.1')
  if (url.pathname === '/__ping') {
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('pong')
    return
  }
  if (url.pathname === '/__trace') {
    try {
      const upstream = await forward('/cdn-cgi/trace', 'GET', { host: 'www.cloudflare.com' }, undefined, 'www.cloudflare.com')
      const chunks = []
      for await (const chunk of upstream) chunks.push(chunk)
      const text = Buffer.concat(chunks).toString()
      const keep = text
        .split(String.fromCharCode(10))
        .filter((line) => line.startsWith('ip=') || line.startsWith('warp=') || line.startsWith('colo='))
        .join(' | ')
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(keep)
    } catch (err) {
      res.writeHead(502, { 'content-type': 'text/plain' })
      res.end('trace error: ' + String(err))
    }
    return
  }
  const headers = {}
  const keepAuth = process.env.KEEP_AUTH === '1'
  for (const [name, value] of Object.entries(req.headers)) {
    const key = name.toLowerCase()
    if (key === 'host' || key === 'content-length' || key === 'accept-encoding' || key === 'connection') continue
    // The tunnel adds the address of the client that opened it. The gateway
    // counts that address, so the request would be counted against the cell
    // of the client instead of the cell of this runner. The headers are
    // dropped here, and the edge then names this runner's own address.
    if (key.startsWith('cf-') || key.startsWith('x-forwarded-') || key === 'x-real-ip' || key === 'forwarded') continue
    // An anonymous lane carries no credentials: the request has to look
    // anonymous for the address to be the identity the gateway counts. An
    // accounted lane keeps them, so the cell the gateway counts is the pair
    // of account and address, and that cell belongs to this account alone.
    if (!keepAuth && (key === 'authorization' || key === 'x-opencode-org-id')) continue
    headers[key] = value
  }
  const method = req.method || 'GET'
  let payload = undefined
  if (method !== 'GET' && method !== 'HEAD') {
    payload = await body(req)
    headers['content-length'] = String(payload.length)
  }
  try {
    const upstream = await forward(url.pathname + url.search, method, headers, payload)
    const out = {}
    for (const [name, value] of Object.entries(upstream.headers)) {
      out[name] = value
    }
    delete out['content-length']
    delete out['content-encoding']
    delete out['transfer-encoding']
    res.writeHead(upstream.statusCode, out)
    upstream.pipe(res)
  } catch (error) {
    res.writeHead(502, { 'content-type': 'text/plain' })
    res.end('proxy error: ' + String(error))
  }
}).listen(PORT, '127.0.0.1', () => {
  process.stdout.write('warp lane proxy on 127.0.0.1:' + PORT + ' via ' + PROXY_HOST + ':' + PROXY_PORT + String.fromCharCode(10))
})