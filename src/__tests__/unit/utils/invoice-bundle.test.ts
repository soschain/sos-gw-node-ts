// Flow contract: a zero-total member licence order yields an invoice projection with a readable PDF and the original zero amount. The structured invoice preserves the issued identifier, seller, buyer, quantity and amount, and its digest covers the delivered XML bytes.
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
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

  it('emits a namespaced UBL invoice line with the actual licence quantity and XML-safe identifiers', async () => {
    const input = {
      invoiceId: 'invoice-2026-0042',
      subjectReference: 'urn:tenant:example-buyer',
      issuerReference: 'did:web:issuer.example',
      recipientReference: 'urn:tenant:example-buyer',
      issuedAt: '2026-01-21T00:00:00.000Z',
      quantity: 3,
      itemName: 'Professional licences & support',
      amount: '45.00',
      currency: 'EUR',
    };
    const bundle = await buildGatewayInvoiceBundle(input);
    const entries = bundle.entry as { resource: { content?: { attachment: { contentType: string; data: string; hash?: string } }[] } }[];
    const xml = entries.flatMap(({ resource }) => resource.content ?? [])
      .find(({ attachment }) => attachment.contentType === 'application/xml')?.attachment;
    expect(xml).toBeDefined();
    const bytes = Buffer.from(xml!.data, 'base64');
    const document = bytes.toString('utf8');
    expect(document).toContain('xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"');
    expect(document).toContain('<cbc:UBLVersionID>2.4</cbc:UBLVersionID>');
    expect(document).toContain('<cbc:ID>invoice-2026-0042</cbc:ID>');
    expect(document).toContain('<cbc:EndpointID>did:web:issuer.example</cbc:EndpointID>');
    expect(document).toContain('<cbc:EndpointID>urn:tenant:example-buyer</cbc:EndpointID>');
    expect(document).toContain('<cac:InvoiceLine>');
    expect(document).toContain('<cbc:InvoicedQuantity unitCode="C62">3</cbc:InvoicedQuantity>');
    expect(document).toContain('<cbc:Name>Professional licences &amp; support</cbc:Name>');
    expect(document).toContain('<cbc:PayableAmount currencyID="EUR">45.00</cbc:PayableAmount>');
    expect(xml!.hash).toBe(createHash('sha256').update(bytes).digest('hex'));
  });
});
