// Flow contract: the polling store holds only authenticated ciphertext and returns a fresh result to the matching thread.
// Copyright 2025 Antifraud Services Inc. under the Apache License, Version 2.0.

import { AsyncResponseStoreMem } from '../../../adapters/async-response-store.mem';
import { testThid1, testPendingJob, testCompletedJob } from '../../data/async-response.data';

describe('AsyncResponseStoreMem', () => {
  let store: AsyncResponseStoreMem;

  beforeEach(() => {
    store = new AsyncResponseStoreMem();
  });

  it('should set and get a job successfully', () => {
    // Arrange
    const thid = testThid1;
    const job = testPendingJob;

    // Act
    store.set(thid, job);
    const retrievedJob = store.get(thid);

    // Assert
    expect(retrievedJob).toBeDefined();
    expect(retrievedJob).toEqual(job);
  });

  it('seals results in memory and rejects a result moved to another thread', () => {
    const response = { ...testCompletedJob, result: 'synthetic confidential response' };
    store.set(testThid1, response);
    const records = (store as unknown as { store: Map<string, unknown> }).store;
    expect(JSON.stringify(records.get(testThid1))).not.toContain(response.result);
    expect(store.get(testThid1)).toEqual(response);
    records.set('other-thread', records.get(testThid1));
    expect(() => store.get('other-thread')).toThrow();
  });

  it('should return undefined for a non-existent job', () => {
    // Act
    const retrievedJob = store.get('non-existent-thid');

    // Assert
    expect(retrievedJob).toBeUndefined();
  });

  it('should delete a job successfully', () => {
    // Arrange
    const thid = testThid1;
    store.set(thid, testPendingJob);
    
    // Act
    store.delete(thid);
    const retrievedJob = store.get(thid);

    // Assert
    expect(retrievedJob).toBeUndefined();
  });

  it('should overwrite an existing job with the same thid', () => {
    // Arrange
    const thid = testThid1;
    store.set(thid, testPendingJob);

    // Act
    store.set(thid, testCompletedJob);
    const retrievedJob = store.get(thid);

    // Assert
    expect(retrievedJob).toEqual(testCompletedJob);
  });
});
