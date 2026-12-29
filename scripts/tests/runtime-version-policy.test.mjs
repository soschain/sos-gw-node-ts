// Flow contract: local integrators can install and run the gateway on the supported Node.js 26.x LTS line without relaxing the container runtime baseline.
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

const root = new URL('../../', import.meta.url)

test('package metadata accepts Node.js 26.x', async () => {
  const packageJson = JSON.parse(await readFile(new URL('package.json', root), 'utf8'))

  assert.equal(packageJson.engines?.node, '26.x')
})

test('both container stages use the validated Node.js 26.15.1 patch', async () => {
  const dockerfile = await readFile(new URL('Dockerfile', root), 'utf8')

  assert.match(dockerfile, /^FROM node:26\.15\.1-alpine AS builder$/mu)
  assert.match(dockerfile, /^FROM node:26\.15\.1-alpine$/mu)
})
