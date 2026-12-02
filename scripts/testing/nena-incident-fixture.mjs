import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

const LOOPBACK = '127.0.0.1'
const incidentBase = '/IncidentData/v1'
const mediaType = 'application/emergency.eido+json'
const upstreamSample = 'https://raw.githubusercontent.com/NENA911/EIDO-JSON/1ea5750ba2ef4ea3ec5726222e8bf571d68b1d32/Samples/Sample%20call%20transfer%20EIDO.json'
const demoIncidentId = 'soschain-local-eido-rehearsal'

/** One local retrieval fixture. Set authorization and routing independently of the payload. */
export function createIncidentFixtureHandler({ incidentId, token, eido }) {
  if (!incidentId || !token || !eido || typeof eido.eidoVersion !== 'string' || !/^\d+\.\d+$/u.test(eido.eidoVersion)) {
    throw new TypeError('An incident fixture, explicit test token and major.minor EIDO version are required.')
  }
  const major = eido.eidoVersion.split('.')[0]
  const encodedId = encodeURIComponent(incidentId)
  const incidentUrl = incidentBase + '/incidents/' + encodedId
  const referenceUrl = incidentBase + '/references/' + encodedId
  const payload = JSON.stringify(eido)

  return (request, response) => {
    response.setHeader('Cache-Control', 'no-store')
    if (request.headers.authorization !== 'Bearer ' + token) {
      response.writeHead(403).end()
      return
    }
    const pathname = new URL(request.url || '/', 'http://' + LOOPBACK).pathname
    if (request.method !== 'GET' || (pathname !== referenceUrl && pathname !== incidentUrl)) {
      response.writeHead(404).end()
      return
    }
    if (pathname === referenceUrl) {
      response.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' })
        .end('http://' + LOOPBACK + ':' + request.socket.localPort + incidentUrl)
      return
    }

    const compatible = (request.headers.accept || '').split(',').some(value => {
      const [type, ...params] = value.split(';').map(part => part.trim())
      return type === mediaType && params.includes('version=' + major)
    })
    if (!compatible) {
      response.writeHead(406).end()
      return
    }
    response.writeHead(200, { 'Content-Type': mediaType + '; version=' + major }).end(payload)
  }
}

async function start(file) {
  const token = process.env.NENA_FIXTURE_TOKEN
  if (!token) throw new Error('Set NENA_FIXTURE_TOKEN to a synthetic local token.')
  const port = Number(process.env.NENA_FIXTURE_PORT || 0)
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new TypeError('Invalid fixture port.')
  const eido = file ? JSON.parse(await readFile(file, 'utf8')) : await loadPinnedSample()
  const handler = createIncidentFixtureHandler({ incidentId: demoIncidentId, token, eido })
  const server = createServer(handler)
  server.listen(port, LOOPBACK, () => {
    console.log('Local dispatch fixture: http://' + LOOPBACK + ':' + server.address().port + incidentBase + '/references/' + demoIncidentId)
  })
}

async function loadPinnedSample() {
  const response = await fetch(upstreamSample, { signal: AbortSignal.timeout(10_000) })
  if (!response.ok) throw new Error('The pinned NENA sample returned HTTP ' + response.status)
  return response.json()
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await start(process.argv[2])
}
