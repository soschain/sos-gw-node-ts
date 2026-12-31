// Flow contract: only the exact authorized route and subject can start, resume or open a private imaging import, and only DICOM bytes reach the instance operation.
import express from 'express';
import request from 'supertest';
import { jest } from '@jest/globals';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import {
  buildPersonalImagingStudyPath, dicomMediaType, PERSONAL_IMAGING_STUDY_IMPORT_EXAMPLE,
} from 'sos-data-utils-ts/personal-imaging-study-contract';
import { createPersonalImagingStudyRouter } from '../../routes/personal-imaging-study';

it('authenticates the selected subject before invoking the import and instance services', async () => {
  const subject = `did:web:${safe.domain}:subject`;
  const scope = { subjectDid: subject, vaultId: safe.tenantId, collection: safe.tenantId };
  const body = PERSONAL_IMAGING_STUDY_IMPORT_EXAMPLE;
  const status = { id: 'opaque-study-id', received: [], complete: false };
  const start = jest.fn(async () => status);
  const storeInstance = jest.fn(async () => {});
  const unexpectedOperation = async () => { throw new Error('Unexpected operation'); };
  const app = express().use(createPersonalImagingStudyRouter({
    async authenticate(input) {
      return input.bearer === 'allowed' && input.subjectDid === subject && input.tenantId === safe.tenantId ? scope : undefined;
    },
    manager: {
      start, storeInstance, status: unexpectedOperation, complete: unexpectedOperation,
      readInstance: unexpectedOperation, list: unexpectedOperation, readStudy: unexpectedOperation,
    },
  }));
  const route = buildPersonalImagingStudyPath({ tenantId: safe.tenantId, jurisdiction: 'CA', sector: 'health-care' });
  const begin = `${route}/_import`;
  await request(app).post(begin).query({ subject }).send(body).expect(401);
  await request(app).post(begin).query({ subject: `${subject}:other` }).set('Authorization', 'Bearer allowed').send(body).expect(403);
  expect(start).not.toHaveBeenCalled();
  await request(app).post(begin).query({ subject }).set('Authorization', 'Bearer allowed').send(body).expect(200, status);
  expect(start).toHaveBeenCalledWith(scope, body.resource, body.manifest);

  const instance = body.manifest[0];
  const path = `${begin}/${status.id}/series/${instance.seriesUid}/instances/${instance.instanceUid}`;
  await request(app).put(path).query({ subject }).set('Authorization', 'Bearer allowed').send({ request: 'wrong media format' }).expect(415);
  expect(storeInstance).not.toHaveBeenCalled();
  const bytes = Buffer.from('binary request');
  await request(app).put(path).query({ subject }).set('Authorization', 'Bearer allowed')
    .type(dicomMediaType).send(bytes).expect(204);
  expect(storeInstance).toHaveBeenCalledWith(scope, status.id, { seriesUid: instance.seriesUid, instanceUid: instance.instanceUid }, bytes);
});
