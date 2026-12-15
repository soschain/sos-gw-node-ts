import type { RecordBase } from 'sos-data-utils-ts/confidential-storage';
import type { VaultDocumentAddress, VaultDocumentTransaction } from './vault.repository';

function addressKey({ sectionId, documentId }: VaultDocumentAddress): string {
  return JSON.stringify([sectionId, documentId]);
}

export function declaredVaultDocuments(addresses: readonly VaultDocumentAddress[]): VaultDocumentAddress[] {
  const declared = new Map<string, VaultDocumentAddress>();
  for (const { sectionId, documentId } of addresses) {
    if ([sectionId, documentId].some(part => !part?.trim() || part.includes('/') || part === '.' || part === '..')) {
      throw new TypeError('Invalid vault document address.');
    }
    const address = { sectionId, documentId };
    declared.set(addressKey(address), address);
  }
  return [...declared.keys()].sort().map(key => declared.get(key)!);
}

export async function collectVaultDocumentWrites<T extends RecordBase, R>(
  addresses: readonly VaultDocumentAddress[],
  documents: ReadonlyArray<T | undefined>,
  apply: (transaction: VaultDocumentTransaction<T>) => Promise<R>,
): Promise<{ result: R; sections: ReadonlyMap<string, T[]> }> {
  const current = new Map(addresses.map((address, index) => [addressKey(address), documents[index]]));
  const pending = new Map<string, { sectionId: string; document: T }>();
  const declaredKey = (address: VaultDocumentAddress) => {
    const key = addressKey(address);
    if (!current.has(key)) throw new Error('Vault document access is outside the declared transaction.');
    return key;
  };
  const result = await apply({
    read(address) {
      const key = declaredKey(address);
      return structuredClone(pending.get(key)?.document ?? current.get(key));
    },
    write(address, document) {
      const key = declaredKey(address);
      if (document.id !== address.documentId) throw new TypeError('Vault document id differs from its address.');
      pending.set(key, { sectionId: address.sectionId, document: structuredClone(document) });
    },
  });
  const sections = new Map<string, T[]>();
  for (const { sectionId, document } of pending.values()) {
    const records = sections.get(sectionId) ?? [];
    records.push(document);
    sections.set(sectionId, records);
  }
  return { result, sections };
}
