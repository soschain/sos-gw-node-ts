// Copyright 2026 Antifraud Services Inc. under the Apache License, Version 2.0.
import { v5 as uuidv5 } from 'uuid';
import type { RecordBase } from 'sos-data-utils-ts/confidential-storage';
import type { IVaultRepository } from '../database/repositories/vault/vault.repository';
import { getEnvSectionId } from './section-env';

type StripeLicenseFulfillment = {
  repository: IVaultRepository;
  offerId: string;
  licenseVault: string;
  licenseSection: string;
  receiptVault: string;
  receiptSection: string;
  licenseDocs: readonly RecordBase[];
};

export function stripeLicenseFulfillmentId(licenseVault: string, offerId: string): string {
  return uuidv5(JSON.stringify(['stripe-licence-fulfillment', licenseVault, offerId]), uuidv5.URL);
}

export async function persistStripeLicenseFulfillment<T extends RecordBase>(
  input: StripeLicenseFulfillment,
  createReceipt: (id: string) => Promise<T>,
): Promise<T> {
  const { repository, offerId, licenseVault, licenseSection, receiptVault, receiptSection } = input;
  const fulfillmentId = stripeLicenseFulfillmentId(licenseVault, offerId);
  const marker = { sectionId: getEnvSectionId('license-fulfillments'), documentId: fulfillmentId };
  const receipts = { sectionId: receiptSection, documentId: fulfillmentId };
  const seats = input.licenseDocs.map(document => ({ sectionId: licenseSection, documentId: document.id }));

  // The host receipt may live in a different vault. Commit the marker together
  // with the seats so a later retry can finish the receipt without replacing seats.
  await repository.transactVaultDocuments<RecordBase, void>(licenseVault, [marker, ...seats], async transaction => {
    if (transaction.read(marker)) return;
    for (const [index, address] of seats.entries()) {
      transaction.write(address, input.licenseDocs[index]);
    }
    transaction.write(marker, { id: fulfillmentId });
  });

  const existing = await repository.get<T>(receiptVault, fulfillmentId, receiptSection);
  if (existing) return existing;
  const receipt = await createReceipt(fulfillmentId);
  return repository.transactVaultDocuments<T, T>(receiptVault, [receipts], async transaction => {
    const current = transaction.read(receipts);
    if (current) return current;
    transaction.write(receipts, receipt);
    return receipt;
  });
}
