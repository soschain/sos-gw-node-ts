// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
import { afterEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { deleteApp, getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { FirebaseAdminAuthProvider } from '../../src/auth/FirebaseAdminAuthProvider.ts';

const primary = 'example-primary-auth';
const secondary = 'example-secondary-auth';

afterEach(async () => {
  await Promise.all(getApps().map(app => deleteApp(app)));
});

test('initializes the exact primary authentication project without a storage adapter', async () => {
  const provider = new FirebaseAdminAuthProvider();
  const secondaryVerifier = await provider.forProject(secondary, primary);

  const [first, second] = await Promise.all([
    provider.forProject(primary, primary),
    provider.forProject(primary, primary),
  ]);

  assert.equal(getApp().options.projectId, primary);
  assert.equal(first, getAuth(getApp()));
  assert.equal(second, first);
  assert.notEqual(secondaryVerifier, first);
});

test('reuses the initialized data app when it belongs to the primary authentication project', async () => {
  const app = initializeApp({ projectId: primary });
  const provider = new FirebaseAdminAuthProvider();

  assert.equal(await provider.forProject(primary, primary), getAuth(app));
  assert.deepEqual(getApps(), [app]);
});

test('uses a separate verifier when the pre-existing data app belongs to another project', async () => {
  const app = initializeApp({ projectId: secondary });
  const provider = new FirebaseAdminAuthProvider();
  const authOnly = await provider.forProject(primary, primary);

  assert.equal(getApp(), app);
  assert.notEqual(authOnly, getAuth(app));
  assert.equal(authOnly, getAuth(getApp(`firebase-auth-${primary}`)));
});
