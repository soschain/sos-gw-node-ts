// Flow contract: each tier has one generic, secret-free template; the operator reference covers its settings and ignored .env files hold deployment values.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  AllowedEnvironmentTemplates,
  EnvironmentTemplateViolation,
  validateEnvironmentTemplateFiles,
  validateEnvironmentTemplateRepository,
} from '../validate-environment-template.mjs'

const SAFE_TEMPLATE = [
  'PUBLIC_BASE_URL=https://service.example',
  'CLIENT_SECRET=replace-in-ignored-env-file',
  '',
].join('\n')

test('accepts the canonical template and ignored runtime environment contract', () => {
  assert.deepEqual(validateEnvironmentTemplateFiles({
    environmentTemplate: SAFE_TEMPLATE,
    gitignore: '.env*\n',
    legacyTemplateExists: false,
    legacyTemplateInstructionExists: false,
    trackedEnvironmentTemplates: AllowedEnvironmentTemplates,
  }), [])
})

test('rejects the legacy filename, unignored runtime files and populated secrets', () => {
  assert.deepEqual(validateEnvironmentTemplateFiles({
    environmentTemplate: 'CLIENT_SECRET=real-secret-value\nHOST_ADMIN_EMAIL=admin@real-company.test\n',
    gitignore: '.env.local\n',
    legacyTemplateExists: true,
    legacyTemplateInstructionExists: true,
    trackedEnvironmentTemplates: ['env.test.example', 'env.customer.example'],
  }), [
    EnvironmentTemplateViolation.LegacyTemplate,
    EnvironmentTemplateViolation.UnexpectedTemplate,
    EnvironmentTemplateViolation.RuntimeFilesNotIgnored,
    EnvironmentTemplateViolation.PopulatedSecret,
    EnvironmentTemplateViolation.PopulatedOperationalIdentity,
    EnvironmentTemplateViolation.LegacyTemplateInstruction,
  ])
})

test('keeps the gateway compliant with the environment template contract', () => {
  const repositoryRoot = fileURLToPath(new URL('../..', import.meta.url))
  assert.deepEqual(validateEnvironmentTemplateRepository(repositoryRoot), [])
})

test('documents environment template settings and both storage selectors in the operator reference', () => {
  const repositoryRoot = fileURLToPath(new URL('../..', import.meta.url))
  const reference = readFileSync(resolve(repositoryRoot, 'docs/environment-variables.md'), 'utf8')
  const documented = new Set(Array.from(reference.matchAll(/`([A-Z][A-Z0-9_]+)`/g), match => match[1]))
  const configured = new Set([
    'STORAGE_LAYOUT', 'DEPLOYMENT_ENV', 'NETWORK_MODE', 'HOST_STORAGE_SCOPE',
    'HOST_LEGACY_PHYSICAL_COLLECTION', 'FIRESTORE_DATABASE_ID',
  ])
  for (const template of AllowedEnvironmentTemplates) {
    const example = readFileSync(resolve(repositoryRoot, template), 'utf8')
    for (const match of example.matchAll(/^\s*#?\s*([A-Z][A-Z0-9_]+)=/gm)) configured.add(match[1])
  }
  assert.deepEqual([...configured].filter(name => !documented.has(name)).sort(), [])
})
