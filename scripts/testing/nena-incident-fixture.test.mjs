// Flow contract: a loopback dispatch fixture returns the pinned EIDO through a dereference link and rejects requests for unknown incidents or media types.
import { createServer } from 'node:http'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import test from 'node:test'
import * as fixture from './nena-incident-fixture.mjs'

test('relays one synthetic case across the local dispatch HTTP boundary', async t => {
  const token = 'unit-test-only-incident-fixture-token'
  const incidentId = 'synthetic-inc-001'
  const eido = { eidoVersion: '1.0', callComponent: [] }
  const server = createServer(fixture.createIncidentFixtureHandler({ incidentId, token, eido }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => server.close(resolve)))
  const origin = 'http://127.0.0.1:' + server.address().port
  const headers = { Authorization: 'Bearer ' + token }
  const reference = origin + '/IncidentData/v1/references/' + incidentId
  assert.equal((await fetch(reference)).status, 403)
  const link = await fetch(reference, { headers })
  assert.equal(link.status, 200)
  const url = await link.text()
  assert.equal((await fetch(url, { headers })).status, 406)
  const response = await fetch(url, { headers: { ...headers, Accept: 'application/emergency.eido+json; version=1' } })
  assert.equal(response.status, 200)
  assert.match(response.headers.get('content-type'), /application\/emergency\.eido\+json/u)
  assert.deepEqual(await response.json(), eido)
  assert.equal((await fetch(reference + '-wrong', { headers })).status, 404)
})
