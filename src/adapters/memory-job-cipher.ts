import { createCipheriv, createDecipheriv, createSecretKey, randomBytes } from 'node:crypto';
import { deserialize, serialize } from 'node:v8';

export type SealedMemoryJob = Readonly<{ nonce: Buffer; tag: Buffer; ciphertext: Buffer }>;

/** Each adapter instance owns its key for the lifetime of its transient records. */
export class MemoryJobCipher {
  readonly #key = createSecretKey(randomBytes(32));

  seal(value: unknown, context: string): SealedMemoryJob {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.#key, nonce);
    cipher.setAAD(Buffer.from(context, 'utf8'));
    const plaintext = serialize(value);
    try {
      return { nonce, ciphertext: Buffer.concat([cipher.update(plaintext), cipher.final()]), tag: cipher.getAuthTag() };
    } finally {
      plaintext.fill(0);
    }
  }

  open<T>(record: SealedMemoryJob, context: string): T {
    const decipher = createDecipheriv('aes-256-gcm', this.#key, record.nonce);
    decipher.setAAD(Buffer.from(context, 'utf8'));
    decipher.setAuthTag(record.tag);
    const plaintext = decipher.update(record.ciphertext);
    try {
      decipher.final();
      // Deserialized binary fields can share the input buffer.
      return deserialize(plaintext) as T;
    } catch (error) {
      plaintext.fill(0);
      throw error;
    }
  }
}
