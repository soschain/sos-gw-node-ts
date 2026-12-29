import { ResourceTypesFhirR4 } from 'fhir-data-utils-ts';
import { Buffer } from 'buffer';
import { breakTextIntoLines, PDFDocument, StandardFonts } from 'pdf-lib';
import { v5 as uuidv5 } from 'uuid';

type SandboxPaymentReceipt = Readonly<{ amountTotalMinor: number; currency: string }>;

type InvoiceBundleInput = Readonly<{
  invoiceId: string;
  subjectReference: string;
  issuerReference?: string;
  issuerDisplay?: string;
  recipientReference?: string;
  issuedAt: string;
  quantity?: number;
  itemName?: string;
  amount?: string;
  currency?: string;
  paymentMethod?: string;
  paymentUrl?: string;
  sandboxPaymentReceipt?: SandboxPaymentReceipt & Readonly<{ itemIdentifier: string }>;
}>;

function normalizeText(value: unknown): string | undefined {
  const normalized = String(value ?? '').trim();
  return normalized || undefined;
}

function toInvoiceResourceId(value: string): string {
  return /^[A-Za-z0-9.-]{1,64}$/.test(value) ? value : uuidv5(`urn:sos:licence-invoice:${value}`, uuidv5.URL);
}

function encodeBase64(value: string): string {
  return Buffer.from(value, 'utf8').toString('base64');
}

async function buildInvoicePdfBase64(input: InvoiceBundleInput): Promise<string> {
  const document = await PDFDocument.create({ updateMetadata: false });
  document.setTitle(`Invoice ${input.invoiceId}`);
  const issueDate = new Date(input.issuedAt);
  if (Number.isFinite(issueDate.getTime())) {
    document.setCreationDate(issueDate);
    document.setModificationDate(issueDate);
  }

  const font = await document.embedFont(StandardFonts.Helvetica);
  const supportedCharacters = new Set(font.getCharacterSet());
  const issuer = input.issuerReference || input.issuerDisplay;
  const amount = [input.amount, input.currency].filter(Boolean).join(' ');
  const fields = [
    `Invoice ${input.invoiceId}`,
    `Issued ${input.issuedAt}`,
    ...(issuer ? [`Issuer ${issuer}`] : []),
    `Recipient ${input.recipientReference || input.subjectReference}`,
    ...(input.itemName ? [input.itemName] : []),
    ...(input.quantity ? [`Quantity ${input.quantity}`] : []),
    ...(amount ? [`Amount ${amount}`] : []),
    ...(input.paymentMethod ? [`Payment ${input.paymentMethod}`] : []),
    ...(input.paymentUrl ? [input.paymentUrl] : []),
  ];

  const fontSize = 12;
  const margin = 48;
  const pageSize: [number, number] = [595, 842];
  let page = document.addPage(pageSize);
  let y = page.getHeight() - margin;
  for (const field of fields) {
    // Identifiers stay reversible even when the standard font lacks a character.
    const printable = Array.from(field, character => {
      const codePoint = character.codePointAt(0)!;
      return supportedCharacters.has(codePoint) ? character : `\\u{${codePoint.toString(16)}}`;
    }).join('');
    const lines = breakTextIntoLines(printable, [''], page.getWidth() - 2 * margin, line => font.widthOfTextAtSize(line, fontSize));
    for (const line of lines) {
      if (y < margin) {
        page = document.addPage(pageSize);
        y = page.getHeight() - margin;
      }
      page.drawText(line, { x: margin, y, size: fontSize, font });
      y -= 18;
    }
  }
  return document.saveAsBase64();
}

function buildSandboxPaymentReceiptEntry(input: InvoiceBundleInput, receipt: SandboxPaymentReceipt) {
  const receiptReference = `${input.invoiceId}-payment-receipt`;
  const paymentStatus = receipt.amountTotalMinor === 0 ? 'no-payment-required' : 'paid';
  return {
    resource: {
      resourceType: ResourceTypesFhirR4.DocumentReference,
      id: toInvoiceResourceId(receiptReference),
      status: 'current',
      identifier: [{ value: receiptReference }],
      subject: { reference: input.subjectReference },
      date: input.issuedAt,
      description: 'Gateway verification of sandbox Checkout',
      relatesTo: [{ code: 'appends', target: { reference: `DocumentReference/${toInvoiceResourceId(`${input.invoiceId}-pdf`)}` } }],
      content: [{
        attachment: {
          contentType: 'application/json',
          title: `${receiptReference}.json`,
          creation: input.issuedAt,
          data: encodeBase64(JSON.stringify({
            receiptReference,
            invoiceReference: input.invoiceId,
            verifiedAt: input.issuedAt,
            environment: 'sandbox',
            paymentStatus,
            amountTotalMinor: receipt.amountTotalMinor,
            currency: receipt.currency,
          })),
        },
      }],
    },
  };
}

function buildInvoiceJson(input: InvoiceBundleInput): string {
  return JSON.stringify({
    invoiceId: input.invoiceId,
    issuedAt: input.issuedAt,
    quantity: input.quantity,
    itemName: input.itemName,
    amount: input.amount,
    currency: input.currency,
    paymentMethod: input.paymentMethod,
    paymentUrl: input.paymentUrl,
    subjectReference: input.subjectReference,
    recipientReference: input.recipientReference,
    issuerReference: input.issuerReference,
    issuerDisplay: input.issuerDisplay,
  });
}

function escapeXmlText(value: string): string {
  return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

function buildInvoiceXml(input: InvoiceBundleInput): string | undefined {
  const amount = normalizeText(input.amount);
  const currency = normalizeText(input.currency);
  const issueDate = input.issuedAt.slice(0, 10);
  if (!amount || !/^\d+(?:\.\d+)?$/.test(amount) || !currency || !/^[A-Z]{3}$/.test(currency)
    || !/^\d{4}-\d{2}-\d{2}$/.test(issueDate)) return undefined;

  const buyer = input.recipientReference || input.subjectReference;
  const quantity = input.quantity;
  const receipt = input.sandboxPaymentReceipt;
  const supplierIdentifier = receipt && normalizeText(input.issuerReference);
  let unitPrice: string | undefined;
  if (receipt) {
    if (!supplierIdentifier || !quantity || !Number.isSafeInteger(quantity) || quantity < 1
        || !Number.isSafeInteger(receipt.amountTotalMinor) || receipt.amountTotalMinor < 0
        || receipt.amountTotalMinor % quantity !== 0 || receipt.currency !== currency
        || (receipt.amountTotalMinor / 100).toFixed(2) !== amount) {
      throw new TypeError('The professional licence invoice does not reconcile with its confirmed payment.');
    }
    unitPrice = (receipt.amountTotalMinor / quantity / 100).toFixed(2);
  }
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"',
    '  xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"',
    '  xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">',
    '  <cbc:UBLVersionID>2.4</cbc:UBLVersionID>',
    `  <cbc:ID>${escapeXmlText(input.invoiceId)}</cbc:ID>`,
    `  <cbc:IssueDate>${issueDate}</cbc:IssueDate>`,
    ...(input.paymentMethod ? [`  <cbc:Note>${escapeXmlText(input.paymentMethod)}</cbc:Note>`] : []),
    `  <cbc:DocumentCurrencyCode>${currency}</cbc:DocumentCurrencyCode>`,
    '  <cac:AccountingSupplierParty>',
    '    <cac:Party>',
    ...(input.issuerReference ? [`      <cbc:EndpointID>${escapeXmlText(input.issuerReference)}</cbc:EndpointID>`] : []),
    ...(supplierIdentifier ? [`      <cac:PartyIdentification><cbc:ID>${escapeXmlText(supplierIdentifier)}</cbc:ID></cac:PartyIdentification>`] : []),
    ...(input.issuerDisplay ? [`      <cac:PartyName><cbc:Name>${escapeXmlText(input.issuerDisplay)}</cbc:Name></cac:PartyName>`] : []),
    '    </cac:Party>',
    '  </cac:AccountingSupplierParty>',
    `  <cac:AccountingCustomerParty><cac:Party><cbc:EndpointID>${escapeXmlText(buyer)}</cbc:EndpointID></cac:Party></cac:AccountingCustomerParty>`,
    '  <cac:LegalMonetaryTotal>',
    `    <cbc:LineExtensionAmount currencyID="${currency}">${amount}</cbc:LineExtensionAmount>`,
    `    <cbc:PayableAmount currencyID="${currency}">${amount}</cbc:PayableAmount>`,
    '  </cac:LegalMonetaryTotal>',
    '  <cac:InvoiceLine>',
    '    <cbc:ID>1</cbc:ID>',
    ...(quantity && Number.isSafeInteger(quantity) && quantity > 0
      ? [`    <cbc:InvoicedQuantity unitCode="C62">${quantity}</cbc:InvoicedQuantity>`] : []),
    `    <cbc:LineExtensionAmount currencyID="${currency}">${amount}</cbc:LineExtensionAmount>`,
    receipt
      ? `    <cac:Item><cbc:Name>${escapeXmlText(input.itemName || 'Licence')}</cbc:Name><cac:SellersItemIdentification><cbc:ID>${escapeXmlText(receipt.itemIdentifier)}</cbc:ID></cac:SellersItemIdentification></cac:Item>`
      : `    <cac:Item><cbc:Name>${escapeXmlText(input.itemName || 'Licence')}</cbc:Name></cac:Item>`,
    ...(unitPrice === undefined ? [] : [`    <cac:Price><cbc:PriceAmount currencyID="${currency}">${unitPrice}</cbc:PriceAmount></cac:Price>`]),
    '  </cac:InvoiceLine>',
    '</Invoice>',
  ].join('\n');
}

/**
 * Builds the current invoice bundle projection returned by portal-managed and
 * direct GW order confirmations.
 *
 * The gateway keeps order claims for compatibility, but the user-facing
 * readback should rely on this richer `Bundle` with:
 * - one FHIR `Invoice`
 * - one `DocumentReference` carrying the PDF representation
 * - one `DocumentReference` carrying the structured JSON and UBL/XML payload
 */
export async function buildGatewayInvoiceBundle(
  input: InvoiceBundleInput,
): Promise<Record<string, unknown>> {
  const structuredJson = buildInvoiceJson(input);
  const structuredXml = buildInvoiceXml(input);
  return {
    resourceType: ResourceTypesFhirR4.Bundle,
    type: 'collection',
    entry: [
      {
        resource: {
          resourceType: ResourceTypesFhirR4.Invoice,
          id: toInvoiceResourceId(input.invoiceId),
          status: 'issued',
          identifier: [{ value: input.invoiceId }],
          subject: { reference: input.subjectReference },
          recipient: input.recipientReference ? { reference: input.recipientReference } : undefined,
          issuer: input.issuerReference || input.issuerDisplay
            ? { reference: input.issuerReference, display: input.issuerDisplay }
            : undefined,
          date: input.issuedAt,
          paymentTerms: input.paymentMethod,
          note: input.paymentUrl ? [{ text: input.paymentUrl }] : undefined,
          totalNet: normalizeText(input.amount)
            ? { value: Number(input.amount), currency: input.currency }
            : undefined,
          totalGross: normalizeText(input.amount)
            ? { value: Number(input.amount), currency: input.currency }
            : undefined,
        },
      },
      {
        resource: {
          resourceType: ResourceTypesFhirR4.DocumentReference,
          id: toInvoiceResourceId(`${input.invoiceId}-pdf`),
          status: 'current',
          identifier: [{ value: `${input.invoiceId}-pdf` }],
          subject: { reference: input.subjectReference },
          date: input.issuedAt,
          description: 'Human-readable invoice PDF',
          content: [{
            attachment: {
              contentType: 'application/pdf',
              data: await buildInvoicePdfBase64(input),
              title: `${input.invoiceId}.pdf`,
              language: 'en',
              creation: input.issuedAt,
            },
          }],
        },
      },
      {
        resource: {
          resourceType: ResourceTypesFhirR4.DocumentReference,
          id: toInvoiceResourceId(`${input.invoiceId}-json`),
          status: 'current',
          identifier: [{ value: `${input.invoiceId}-json` }],
          subject: { reference: input.subjectReference },
          date: input.issuedAt,
          description: 'Structured invoice payloads',
          content: [
            {
              attachment: {
                contentType: 'application/json',
                data: encodeBase64(structuredJson),
                title: `${input.invoiceId}.json`,
                language: 'en',
                creation: input.issuedAt,
              },
            },
            ...(structuredXml ? [{
              attachment: {
                contentType: 'application/xml',
                data: encodeBase64(structuredXml),
                title: `${input.invoiceId}.xml`,
                language: 'en',
                creation: input.issuedAt,
              },
            }] : []),
          ],
        },
      },
      ...(input.sandboxPaymentReceipt ? [buildSandboxPaymentReceiptEntry(input, input.sandboxPaymentReceipt)] : []),
    ],
  };
}
