import { createServer } from 'node:http'
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https'
import { connect as netConnect } from 'node:net'
import { connect as tlsConnect } from 'node:tls'
import { constants, createDecipheriv, privateDecrypt } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'

// The lane forwarder of the mesh.
//
// A request that leaves this runner has to carry this runner's own address.
// With WARP up the request is pushed through the local WARP socket first, so
// the gateway sees the WARP address of this device; without WARP it leaves
// with the address of the runner itself.
//
// The runner also needs an account. The free allowance belongs to the pair of
// account and address, so a runner with only an address has a cell that every
// other user of that address shares - and the gateway has usually already
// spent it. The account cannot be sent through the tunnel in the clear: the
// tunnel provider terminates TLS and would see it.
//
// So the account is sealed for this runner instead. The runner generates a key
// pair of its own, publishes the public half in the lane file, and keeps the
// private half on the runner. The client seals the account with the public
// key, the tunnel carries only the ciphertext, and this runner opens it and
// applies the account to the request it makes to the gateway.
//
// The credentials never touch the disk of the runner and never appear in the
// tunnel: what leaves the client is a blob only this runner can open.

const UPSTREAM = process.env.UPSTREAM || 'https://opencode.ai'
const HOST = new URL(UPSTREAM).hostname
const PORT = Number(process.env.PORT || 8080)
const USE_WARP = process.env.EGRESS_MODE === 'warp'
const PROXY_HOST = process.env.WARP_PROXY_HOST || '127.0.0.1'
const PROXY_PORT = Number(process.env.WARP_PROXY_PORT || 40000)
const KEY_FILE = process.env.MESH_KEY_FILE || 'mesh-private.pem'
const CRLF = Buffer.from([13, 10])
const RSA_BYTES = 256

// ---------------------------------------------------------------------------
// The key of this runner
// ---------------------------------------------------------------------------

let privateKey = null
try {
  if (existsSync(KEY_FILE)) privateKey = readFileSync(KEY_FILE, 'utf8')
} catch {
  privateKey = null
}

// Open a sealed account. The blob is the sealed key followed by the
// encrypted payload: the nonce, the tag and the ciphertext.
const openCredential = (sealed) => {
  if (!privateKey) return undefined
  try {
    const raw = Buffer.from(String(sealed), 'base64')
    if (raw.length <= RSA_BYTES) return undefined
    const sealedKey = raw.subarray(0, RSA_BYTES)
    const blob = raw.subarray(RSA_BYTES)
    const key = privateDecrypt(
      { key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      sealedKey,
    )
    const decipher = createDecipheriv('aes-256-gcm', key, blob.subarray(0, 12))
    decipher.setAuthTag(blob.subarray(12, 28))
    const plain = Buffer.concat([decipher.update(blob.subarray(28)), decipher.final()]).toString('utf8')
    const parsed = JSON.parse(plain)
    if (!parsed || !parsed.access) return undefined
    return parsed
  } catch {
    return undefined
  }
}

// ---------------------------------------------------------------------------
// The egress of this runner
// ---------------------------------------------------------------------------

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

const agent = USE_WARP ? new WarpAgent({ keepAlive: false }) : undefined

const body = async (req) => {
  const parts = []
  for await (const part of req) parts.push(part)
  return Buffer.concat(parts)
}

const forward = (path, method, headers, payload, host) =>
  new Promise((resolve, reject) => {
    const target = host || HOST
    const options = {
      host: target,
      servername: target,
      port: 443,
      path: path,
      method: method,
      headers: headers,
    }
    if (agent) options.agent = agent
    const req = httpsRequest(options, (res) => resolve(res))
    req.on('error', reject)
    if (payload) req.write(payload)
    req.end()
  })

// ---------------------------------------------------------------------------
// The server
// ---------------------------------------------------------------------------

createServer(async (req, res) => {
  const url = new URL(req.url || '/', 'http://127.0.0.1')
  if (url.pathname === '/__ping') {
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('pong')
    return
  }
  if (url.pathname === '/__key') {
    // The public half of this runner's key. The client seals the account
    // with it, so only this runner can open it.
    try {
      const pem = readFileSync(process.env.MESH_PUBLIC_KEY_FILE || 'mesh-public.pem', 'utf8')
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(Buffer.from(pem, 'utf8').toString('base64'))
    } catch (error) {
      res.writeHead(500, { 'content-type': 'text/plain' })
      res.end('key error: ' + String(error))
    }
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
  let sealed = ''
  for (const [name, value] of Object.entries(req.headers)) {
    const key = name.toLowerCase()
    if (key === 'host' || key === 'content-length' || key === 'accept-encoding' || key === 'connection') continue
    // The tunnel adds the address of the client that opened it. The gateway
    // counts that address, so the request would be counted against the cell
    // of the client instead of the cell of this runner. The headers are
    // dropped here, and the edge then names this runner's own address.
    if (key.startsWith('cf-') || key.startsWith('x-forwarded-') || key === 'x-real-ip' || key === 'forwarded') continue
    // The client never sends its own credentials through the tunnel. The
    // account of the request is the one this runner opens and applies.
    if (key === 'authorization' || key === 'x-opencode-org-id') continue
    // The sealed account is consumed here, not forwarded.
    if (key === 'x-mesh-cred') {
      sealed = String(value)
      continue
    }
    headers[key] = value
  }

  let account = undefined
  if (sealed) {
    account = openCredential(sealed)
    if (account) {
      headers['authorization'] = 'Bearer ' + account.access
      if (account.orgID) headers['x-opencode-org-id'] = account.orgID
    }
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
    // The client needs to know which account was used, so it credits the
    // right one and does not cap a good account for a refusal of another.
    if (account && account.id) out['x-mesh-account'] = String(account.id)
    res.writeHead(upstream.statusCode, out)
    upstream.pipe(res)
  } catch (error) {
    res.writeHead(502, { 'content-type': 'text/plain' })
    res.end('proxy error: ' + String(error))
  }
}).listen(PORT, '127.0.0.1', () => {
  process.stdout.write(
    'mesh lane proxy on 127.0.0.1:' +
      PORT +
      ' egress=' +
      (USE_WARP ? 'warp' : 'direct') +
      ' key=' +
      (privateKey ? 'yes' : 'no') +
      String.fromCharCode(10),
  )
})
