// Flow contract: a zero-total member licence order yields an invoice projection with a readable PDF and the original zero amount.
import { Buffer } from 'node:buffer';
import { describe, expect, it } from '@jest/globals';
import { PDFDocument } from 'pdf-lib';
import { EXAMPLE_LICENSE_INVOICE_ID } from 'sos-data-utils-ts/gateway-flow-examples';
import { EXAMPLE_LICENSE_PAYMENT_METHOD_INVOICE } from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { buildGatewayInvoiceBundle } from '../../../utils/invoice-bundle';

describe('licence invoice artifacts', () => {
  it('produces a readable PDF for a zero-total member licence order', async () => {
    const bundle = await buildGatewayInvoiceBundle({
      invoiceId: EXAMPLE_LICENSE_INVOICE_ID,
      subjectReference: 'urn:tenant:example-buyer',
      issuerReference: 'did:web:issuer.example',
      recipientReference: 'urn:tenant:example-buyer',
      issuedAt: '2026-01-21T00:00:00.000Z',
      amount: '0',
      currency: 'EUR',
      paymentMethod: EXAMPLE_LICENSE_PAYMENT_METHOD_INVOICE,
    });
    const entries = bundle.entry as { resource: Record<string, unknown> }[];
    expect(entries[0].resource.totalGross).toEqual({ value: 0, currency: 'EUR' });
    const pdf = entries
      .flatMap(({ resource }) => (resource.content as { attachment: { contentType: string; data: string } }[] | undefined) ?? [])
      .find(({ attachment }) => attachment.contentType === 'application/pdf');
    expect(pdf).toBeDefined();
    const document = await PDFDocument.load(Buffer.from(pdf!.attachment.data, 'base64'));
    expect(document.getPageCount()).toBe(1);
  });
});
