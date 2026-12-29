// Flow contract: select the named Gateway Firestore on the existing data app and preserve default and Demo selection.
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { deleteApp, initializeApp, type App } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';
import * as firebase from '../../../utils/firebase';

describe('Gateway database selection', () => {
  let app: App;

  beforeAll(() => {
    app = initializeApp({ projectId: 'gateway-firestore-probe' });
  });

  afterAll(() => deleteApp(app));

  it('uses the exact database on the existing data app when configured', () => {
    expect(firebase.getGatewayFirestore({ FIRESTORE_DATABASE_ID: 'clinical-test' }))
      .toBe(getFirestore(app, 'clinical-test'));
  });

  it('preserves the default Firestore instance when the setting is absent or blank', () => {
    expect(firebase.getGatewayFirestore({})).toBe(getFirestore(app));
    expect(firebase.getGatewayFirestore({ FIRESTORE_DATABASE_ID: ' ' })).toBe(getFirestore(app));
  });
});
