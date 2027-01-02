// Flow contract: only the authorized card can import and retrieve DICOMweb originals. HTTP upload never registers a study.
import express from 'express';
import request from 'supertest';
import { jest } from '@jest/globals';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import {
  buildDicomStoreInstanceResponse, buildPersonalDicomWebPath, buildPersonalImagingStudyPath, dicomMediaType, PERSONAL_IMAGING_STUDY_IMPORT_EXAMPLE,
} from 'sos-data-utils-ts/personal-imaging-study-contract';
import { createPersonalImagingStudyRouter } from '../../routes/personal-imaging-study';

it('authenticates the selected subject before invoking the import and instance services', async () => {
  const subject = `did:web:${safe.domain}:subject`;
  const scope = { subjectDid: subject, vaultId: safe.tenantId, collection: safe.tenantId };
  const body = PERSONAL_IMAGING_STUDY_IMPORT_EXAMPLE;
  const status = { id: 'opaque-study-id', received: [], complete: false };
  const start = jest.fn(async () => status);
  const storeInstance = jest.fn(async () => {});
  const sopClassUid = '1.2.840.10008.5.1.4.1.1.4';
  const storeDicom = jest.fn(async () => ({ instanceUid: body.manifest[0].instanceUid, sopClassUid }));
  const readDicom = jest.fn(async () => Buffer.from('binary request'));
  const unexpectedOperation = async () => { throw new Error('Unexpected operation'); };
  const app = express().use(createPersonalImagingStudyRouter({
    async authenticate(input) {
      return input.bearer === 'allowed' && input.subjectDid === subject && input.tenantId === safe.tenantId ? scope : undefined;
    },
    manager: {
      start, storeInstance, storeDicom, readDicom, status: unexpectedOperation,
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
  const dicomWeb = buildPersonalDicomWebPath({ tenantId: safe.tenantId, jurisdiction: 'CA', sector: 'health-care' });
  const studyPath = `${dicomWeb}/${instance.studyUid}`;
  await request(app).post(studyPath).query({ subject }).type(dicomMediaType).send(bytes).expect(401);
  expect(storeDicom).not.toHaveBeenCalled();
  await request(app).post(studyPath).query({ subject }).set('Authorization', 'Bearer allowed')
    .type(dicomMediaType).send(bytes).expect(200, buildDicomStoreInstanceResponse(instance.instanceUid, sopClassUid));
  const multipart = Buffer.concat([Buffer.from('--fixture\r\nContent-Type: application/dicom\r\n\r\n'), bytes,
    Buffer.from('\r\n--fixture--\r\n')]);
  await request(app).post(studyPath).query({ subject }).set('Authorization', 'Bearer allowed')
    .set('Content-Type', 'multipart/related; type="application/dicom"; boundary=fixture').send(multipart).expect(200);
  expect(storeDicom).toHaveBeenLastCalledWith(scope, instance.studyUid, bytes);
  await request(app).get(`${studyPath}/series/${instance.seriesUid}/instances/${instance.instanceUid}`)
    .query({ subject }).set('Authorization', 'Bearer allowed').set('Accept', dicomMediaType).expect(200);
  expect(readDicom).toHaveBeenCalledWith(scope, instance.studyUid, instance.seriesUid, instance.instanceUid);
  await request(app).post(`${begin}/${status.id}/_complete`).query({ subject }).set('Authorization', 'Bearer allowed').expect(404);
});
