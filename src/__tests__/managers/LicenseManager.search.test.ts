// Flow contract: License search returns 0..n actual resources as Bundle
// entries. The registered profile must authorize each requested contact before
// the manager reads any tenant seats.
import { HttpRequestMethods } from 'sos-data-utils-ts/bff-wire-contract';
import { mock, MockProxy } from 'jest-mock-extended';

import type { IVaultRepository } from '../../database/repositories/vault/vault.repository';
import type { IKmsService } from '../../gdc-backend-utils-node/models/IKmsService';
import { LicenseManager } from '../../managers/LicenseManager';
import { getEnvSectionId } from '../../utils/section-env';

import { JobStatus, type JobRequest } from 'sos-data-utils-ts/confidential-job';
import type { ConfidentialStorageDoc } from 'sos-data-utils-ts/confidential-storage';
import type { DeviceLicense } from 'sos-data-utils-ts/device-license-contract';
import { buildTenantResourceActionPath } from 'sos-sdk-core-ts/gateway-routing';
import { GatewayRouteSections, GatewayRouteFormats } from 'sos-data-utils-ts/gateway-response-contract';
import { GatewayResourceTypes, GatewayJobActions } from 'sos-data-utils-ts/gateway-profile-values';
import { buildFhirParametersResourceFromSearchParams } from 'fhir-data-utils-ts/fhir-parameters';
import { EXAMPLE_BUNDLE_RESOURCE_TYPE, EXAMPLE_BUNDLE_TYPE_BATCH, EXAMPLE_CONTENT_TYPE_APPLICATION_JSON, EXAMPLE_HEALTHCARE_ACTOR_ROLE_GENERALIST_MEDICAL_PRACTITIONER, EXAMPLE_JOB_IDENTIFIER_LICENSE_SEARCH, EXAMPLE_LICENSE_OFFER_ID, EXAMPLE_LICENSE_RUNTIME_DEFAULTS, EXAMPLE_LICENSE_SUBJECT_ID_AVAILABLE, EXAMPLE_SERVICE_PUBLIC_DID, EXAMPLE_THREAD_IDENTIFIER_LICENSE_SEARCH } from 'sos-data-utils-ts/gateway-resource-flow-examples';
import { EXAMPLE_API_ORGANIZATION_DID, EXAMPLE_EMAIL_CONTROLLER_ORG, EXAMPLE_JURISDICTION, EXAMPLE_LICENSE_SEAT_UUID_ACTIVE, EXAMPLE_LICENSE_SEAT_UUID_AVAILABLE, EXAMPLE_LICENSE_SUBJECT_ID_ACTIVE, EXAMPLE_ROUTE_VERSION, EXAMPLE_SECTOR, EXAMPLE_TENANT_IDENTIFIER } from 'sos-data-utils-ts/gateway-flow-examples';
import { LicenseListSearchEditor } from 'sos-sdk-core-ts/license-list-search';
import { buildLicenseSearchEntry, LicenseCategories } from 'sos-data-utils-ts/license-commercial-contract';
import { normalizeUuid } from 'antifraud-data-utils-ts/organization-identity';
import { DeviceAppTypes, DeviceUserClasses, LicenseStatuses } from "sos-data-utils-ts/device-license-contract";
import { SchemaOrgIndividualProductClaim, SchemaOrgOfferClaim, SchemaOrgOrganizationClaim, SchemaOrgPersonClaim } from 'antifraud-data-utils-ts/schema-org-claims';
import {
  SearchResponseProfileEnvironment,
  SearchResponseProfiles,
} from '../../utils/didcomm-response';
import { REPOSITORY_SAFE_EXAMPLES as safe } from 'sos-data-utils-ts/repository-privacy';
import { REGISTERED_PROFILE_ACCOUNT_DIRECTORY_META } from '../../utils/secure-route-bearer-binding';

const TEST_TENANT_ID = EXAMPLE_TENANT_IDENTIFIER;
const TEST_SECTOR = EXAMPLE_SECTOR;
const TEST_VAULT_ID = `${TEST_SECTOR}_${TEST_TENANT_ID}`;
const TEST_THREAD_ID = EXAMPLE_THREAD_IDENTIFIER_LICENSE_SEARCH;
const TEST_ISSUER = EXAMPLE_API_ORGANIZATION_DID;
const TEST_AUDIENCE = EXAMPLE_SERVICE_PUBLIC_DID;
const TEST_LICENSE_TYPE_ACTIVE = DeviceAppTypes.Mobile;
const TEST_LICENSE_TYPE_AVAILABLE = DeviceAppTypes.Web;
const TEST_LICENSE_USER_CLASS_ACTIVE = DeviceUserClasses.Employee;
const TEST_LICENSE_USER_CLASS_AVAILABLE = DeviceUserClasses.Individual;

/**
 * Canonical tenant-scoped GW route selector for license search operations.
 *
 * Keeping this shared shape explicit makes the test reflect the real endpoint
 * structure instead of a shortcut target string.
 */
const TEST_LICENSE_SEARCH_SELECTOR = Object.freeze({
  tenantId: TEST_TENANT_ID,
  jurisdiction: EXAMPLE_JURISDICTION,
  version: EXAMPLE_ROUTE_VERSION,
  sector: TEST_SECTOR,
  section: GatewayRouteSections.Entity,
  format: GatewayRouteFormats.SchemaOrg,
  resourceType: GatewayResourceTypes.License,
  action: GatewayJobActions._search,
} as const);

/**
 * Builds one async job shaped exactly as the worker/router would send it to
 * `LicenseManager` for the canonical tenant-scoped `License/_search` action.
 *
 * Test intent:
 * - keep the search action explicit in the helper name
 * - avoid retyping the job envelope inline in each test
 * - make the business payload (`entry`) the only moving part per scenario
 */
function newJobSearchLicense(entry: Record<string, unknown>): JobRequest {
  return {
    id: EXAMPLE_JOB_IDENTIFIER_LICENSE_SEARCH,
    sequence: 0,
    status: JobStatus.DRAFT,
    createdAtTimestamp: Date.now(),
    tenantId: TEST_TENANT_ID,
    jurisdiction: EXAMPLE_JURISDICTION,
    apiVersion: EXAMPLE_ROUTE_VERSION,
    sector: TEST_SECTOR,
    section: TEST_LICENSE_SEARCH_SELECTOR.section,
    format: TEST_LICENSE_SEARCH_SELECTOR.format,
    resourceType: TEST_LICENSE_SEARCH_SELECTOR.resourceType,
    action: TEST_LICENSE_SEARCH_SELECTOR.action,
    content: {
      thid: TEST_THREAD_ID,
      iss: TEST_ISSUER,
      aud: TEST_AUDIENCE,
      type: EXAMPLE_CONTENT_TYPE_APPLICATION_JSON,
      body: {
        resourceType: EXAMPLE_BUNDLE_RESOURCE_TYPE,
        type: EXAMPLE_BUNDLE_TYPE_BATCH,
        entry: [entry],
      },
    } as any,
  };
}

function asRegisteredProfileDirectory(
  job: JobRequest,
  contact: { email?: string; telephone?: string },
): JobRequest {
  (job.content as any).meta = {
    [REGISTERED_PROFILE_ACCOUNT_DIRECTORY_META]: {
      clientId: 'personal-client-1',
      actorDid: 'did:web:example.org:individual:multibase:z123:member:z456:role:RESPRSN',
      authenticatedSubject: 'firebase-account-1',
      ...(contact.email ? { authenticatedEmail: contact.email } : {}),
      ...(contact.telephone ? { authenticatedTelephone: contact.telephone } : {}),
    },
  };
  return job;
}

/**
 * Returns one tiny tenant pool with:
 * - one active employee/professional seat
 * - one available individual seat
 *
 * These two rows are enough to demonstrate that the search layer can filter
 * both by lifecycle status and by controller-oriented claims such as
 * `email`, `role`, `category`, `type`, and `subjectId`.
 */
function newDocumentsLicenseSearchFixture(): ConfidentialStorageDoc[] {
  const activeLicense: DeviceLicense & Record<string, unknown> = {
    id: EXAMPLE_LICENSE_SEAT_UUID_ACTIVE,
    tenantId: TEST_TENANT_ID,
    orderId: EXAMPLE_LICENSE_OFFER_ID,
    userClass: TEST_LICENSE_USER_CLASS_ACTIVE,
    type: TEST_LICENSE_TYPE_ACTIVE,
    status: LicenseStatuses.Active,
    plan: EXAMPLE_LICENSE_RUNTIME_DEFAULTS.plan,
    renewalCycle: EXAMPLE_LICENSE_RUNTIME_DEFAULTS.renewalCycle,
    reactivationEnabled: EXAMPLE_LICENSE_RUNTIME_DEFAULTS.reactivationEnabled,
    exp: Math.floor(Date.now() / 1000) + 3600,
    subjectId: EXAMPLE_LICENSE_SUBJECT_ID_ACTIVE,
    issuedToEmail: EXAMPLE_EMAIL_CONTROLLER_ORG,
    issuedToRole: EXAMPLE_HEALTHCARE_ACTOR_ROLE_GENERALIST_MEDICAL_PRACTITIONER,
    maxDevices: 2,
    deviceBindings: [{ clientId: 'client-one', clientInstanceId: 'install-one', status: 'active', deviceInfo: { clientInstanceId: 'install-one', model: 'Browser A' }, activatedAt: 1 }],
  };

  const availableLicense: DeviceLicense & Record<string, unknown> = {
    id: EXAMPLE_LICENSE_SEAT_UUID_AVAILABLE,
    tenantId: TEST_TENANT_ID,
    orderId: EXAMPLE_LICENSE_OFFER_ID,
    userClass: TEST_LICENSE_USER_CLASS_AVAILABLE,
    type: TEST_LICENSE_TYPE_AVAILABLE,
    status: LicenseStatuses.Available,
    plan: EXAMPLE_LICENSE_RUNTIME_DEFAULTS.plan,
    renewalCycle: EXAMPLE_LICENSE_RUNTIME_DEFAULTS.renewalCycle,
    reactivationEnabled: EXAMPLE_LICENSE_RUNTIME_DEFAULTS.reactivationEnabled,
    exp: Math.floor(Date.now() / 1000) + 3600,
    subjectId: EXAMPLE_LICENSE_SUBJECT_ID_AVAILABLE,
  };

  return [
    { id: activeLicense.id, status: activeLicense.status, sequence: 0, content: activeLicense },
    { id: availableLicense.id, status: availableLicense.status, sequence: 0, content: availableLicense },
  ] as ConfidentialStorageDoc[];
}

describe('LicenseManager (_search)', () => {
  let mockVaultRepository: MockProxy<IVaultRepository>;
  let manager: LicenseManager;

  beforeEach(() => {
    process.env[SearchResponseProfileEnvironment.Variable] = SearchResponseProfiles.PrimaryResource;
    mockVaultRepository = mock<IVaultRepository>();
    manager = new LicenseManager(mockVaultRepository);
    mockVaultRepository.getContainersInSection.mockResolvedValue(newDocumentsLicenseSearchFixture() as any);
  });

  afterEach(() => {
    delete process.env[SearchResponseProfileEnvironment.Variable];
  });

  it('searches device licenses from one shared claims-first search entry', async () => {
    // High-level flow:
    // 1. frontend/BFF builds one semantic search draft
    // 2. common-utils maps it to the current claims-first entry
    // 3. GW returns normalized seat rows compatible with shared readers
    const entry = new LicenseListSearchEditor()
      .setSerialNumbers([EXAMPLE_LICENSE_SEAT_UUID_ACTIVE])
      .setUserClass(DeviceUserClasses.Employee)
      .setAppType(DeviceAppTypes.Mobile)
      .setEmail(EXAMPLE_EMAIL_CONTROLLER_ORG)
      .setRole(EXAMPLE_HEALTHCARE_ACTOR_ROLE_GENERALIST_MEDICAL_PRACTITIONER)
      .setStatus(LicenseStatuses.Active)
      .setSubjectId(EXAMPLE_LICENSE_SUBJECT_ID_ACTIVE)
      .buildSearchEntry();

    const response = await manager.process(newJobSearchLicense(entry as unknown as Record<string, unknown>));

    const firstEntry = (response.body as any).data[0];
    expect(firstEntry.response.status).toBe('200');
    expect((response.body as any).total).toBe(1);
    expect(firstEntry.resource).toEqual(
      expect.objectContaining({
        id: EXAMPLE_LICENSE_SEAT_UUID_ACTIVE,
        meta: expect.objectContaining({
          status: LicenseStatuses.Active,
          subjectId: EXAMPLE_LICENSE_SUBJECT_ID_ACTIVE,
          maxDevices: 2,
          deviceBindings: [expect.objectContaining({ clientId: 'client-one', status: 'active' })],
          claims: expect.objectContaining({
            [SchemaOrgOfferClaim.SerialNumber]: EXAMPLE_LICENSE_SEAT_UUID_ACTIVE,
            [SchemaOrgIndividualProductClaim.Category]: LicenseCategories.Professional,
            [SchemaOrgIndividualProductClaim.AdditionalType]: DeviceAppTypes.Mobile,
            [SchemaOrgPersonClaim.Email]: EXAMPLE_EMAIL_CONTROLLER_ORG,
            [SchemaOrgPersonClaim.OccupationIdentifierValue]: EXAMPLE_HEALTHCARE_ACTOR_ROLE_GENERALIST_MEDICAL_PRACTITIONER,
          }),
        }),
      }),
    );
    expect(firstEntry.resource.data).toBeUndefined();
    expect(mockVaultRepository.getContainersInSection).toHaveBeenCalledWith(
      TEST_VAULT_ID,
      getEnvSectionId('device-licenses'),
    );
  });

  it('allows the pre-SMART personal directory to search only its protected profile contact', async () => {
    const entry = new LicenseListSearchEditor()
      .setEmail(EXAMPLE_EMAIL_CONTROLLER_ORG)
      .setStatus(LicenseStatuses.Active)
      .buildSearchEntry();
    const response = await manager.process(asRegisteredProfileDirectory(
      newJobSearchLicense(entry as unknown as Record<string, unknown>),
      { email: EXAMPLE_EMAIL_CONTROLLER_ORG },
    ));

    expect((response.body as any).data[0]?.response?.status).toBe('200');
  });

  function migratedProfileLicenseSearch(email: string, emailVerified: boolean, subjectMatches = true, includePhone = true) {
    const job = asRegisteredProfileDirectory(newJobSearchLicense({
      resource: { meta: { status: LicenseStatuses.Active, claims: {
        [SchemaOrgPersonClaim.Email]: email,
        ...(includePhone ? { [SchemaOrgPersonClaim.Telephone]: safe.phoneE164 } : {}),
      } } },
    }), { telephone: safe.phoneE164 });
    const meta = (job.content as any).meta;
    meta.bearer = { jwt: { payload: {
      sub: subjectMatches ? meta[REGISTERED_PROFILE_ACCOUNT_DIRECTORY_META].authenticatedSubject : safe.resourceUuid,
      email: safe.individualEmail,
      email_verified: emailVerified,
      phone_number: safe.phoneE164,
    } } };
    return job;
  }

  it('retains only the registered phone licence after the same account links a verified email', async () => {
    const [bound, other] = newDocumentsLicenseSearchFixture();
    mockVaultRepository.getContainersInSection.mockResolvedValue([
      { ...bound, content: { ...bound.content, issuedToEmail: undefined, issuedToPhone: safe.phoneE164 } },
      { ...other, status: LicenseStatuses.Active, content: { ...other.content,
        status: LicenseStatuses.Active, issuedToEmail: safe.individualEmail } },
    ] as any);

    const response = await manager.process(migratedProfileLicenseSearch(safe.individualEmail, true));

    expect((response.body as any).data.map((row: any) => [row.resource.id, row.response.status]))
      .toEqual([[bound.id, '200']]);
  });

  it.each([
    ['unverified email', safe.individualEmail, false, true, true],
    ['different email', safe.firstContactEmail, true, true, true],
    ['different account', safe.individualEmail, true, false, true],
    ['missing registered filter', safe.individualEmail, true, true, false],
  ] as const)('denies a linked-contact search with %s before reading the tenant', async (
    _label, email, verified, sameAccount, includePhone,
  ) => {
    const response = await manager.process(migratedProfileLicenseSearch(email, verified, sameAccount, includePhone));

    expect((response.body as any).data[0]?.response?.status).toBe('403');
    expect(mockVaultRepository.getContainersInSection).not.toHaveBeenCalled();
  });

  it.each([
    {
      label: 'omits a contact filter',
      entry: new LicenseListSearchEditor().setStatus(LicenseStatuses.Active).buildSearchEntry(),
    },
    {
      label: 'queries another contact',
      entry: new LicenseListSearchEditor().setEmail('attacker@example.org').buildSearchEntry(),
    },
    {
      label: 'contains a contact outside the verified profile',
      entry: new LicenseListSearchEditor()
        .setEmail(`${EXAMPLE_EMAIL_CONTROLLER_ORG},other-profile@example.test`)
        .buildSearchEntry(),
    },
  ])('rejects a registered-profile directory search that $label', async ({ entry }) => {
    const response = await manager.process(asRegisteredProfileDirectory(
      newJobSearchLicense(entry as unknown as Record<string, unknown>),
      { email: EXAMPLE_EMAIL_CONTROLLER_ORG },
    ));

    expect((response.body as any).data[0]?.response?.status).toBe('403');
    expect((response.body as any).data[0]?.response?.outcome?.issue?.[0]?.diagnostics)
      .toContain('protected profile contact');
    expect(mockVaultRepository.getContainersInSection).not.toHaveBeenCalled();
  });

  it('reads only the selected organization member pool after current controller verification', async () => {
    const ownerId = normalizeUuid(EXAMPLE_LICENSE_SEAT_UUID_ACTIVE)!;
    const foreignId = normalizeUuid(EXAMPLE_LICENSE_SEAT_UUID_AVAILABLE)!;
    const organization = { id: ownerId, sequence: 0, status: 'active', jwe: { ciphertext: 'encrypted-owner' } };
    const kms = mock<IKmsService>();
    const seats = newDocumentsLicenseSearchFixture();
    mockVaultRepository.get.mockResolvedValue(organization);
    kms.unprotectConfidentialData.mockResolvedValue({
      status: 'active',
      claims: { [SchemaOrgOrganizationClaim.OwnerEmail]: EXAMPLE_EMAIL_CONTROLLER_ORG },
    });
    const scopedSeats: ConfidentialStorageDoc[] = [
      { ...seats[1]!, content: { ...seats[1]!.content, ownerOrganizationId: ownerId } },
      { ...seats[1]!, content: { ...seats[1]!.content, ownerOrganizationId: foreignId } },
      { ...seats[0]!, content: { ...seats[0]!.content, ownerOrganizationId: ownerId } },
    ];
    mockVaultRepository.getContainersInSection.mockResolvedValue(scopedSeats);
    manager = new LicenseManager(mockVaultRepository, kms);
    const search = (email: string, ownerOrganizationId: string) => {
      const entry = buildLicenseSearchEntry({ ownerOrganizationId, userClass: DeviceUserClasses.Individual });
      const job = asRegisteredProfileDirectory(newJobSearchLicense(entry as unknown as Record<string, unknown>), { email });
      return manager.process({ ...job, section: 'individual' });
    };

    const owned = await search(EXAMPLE_EMAIL_CONTROLLER_ORG, EXAMPLE_LICENSE_SEAT_UUID_ACTIVE);
    expect(owned.body.data).toHaveLength(1);
    expect(owned.body.data[0]).toMatchObject({
      response: { status: '200' },
      resource: { id: EXAMPLE_LICENSE_SEAT_UUID_AVAILABLE, meta: { ownerOrganizationId: ownerId } },
    });
    expect(mockVaultRepository.get).toHaveBeenCalledWith(TEST_VAULT_ID, ownerId, getEnvSectionId('individual'));
    await expect(search('foreign-owner@example.test', ownerId)).resolves.toMatchObject({
      body: { data: [{ response: { status: '403' } }] },
    });
    await expect(search(EXAMPLE_EMAIL_CONTROLLER_ORG, `${ownerId},${foreignId}`)).resolves.toMatchObject({
      body: { data: [{ response: { status: '403' } }] },
    });
    expect(mockVaultRepository.getContainersInSection).toHaveBeenCalledTimes(1);
  });

  it('decrypts an active DCR-bound seat before projecting the authorized inventory', async () => {
    // High-level flow:
    // 1. DCR has encrypted an activated professional seat at rest.
    // 2. The organization controller lists the complete seat inventory.
    // 3. GW decrypts inside the trusted tenant boundary and returns only the
    //    normalized public inventory row; ciphertext is never treated as a
    //    missing licence and plaintext activation material is never exposed.
    const activeDocument = newDocumentsLicenseSearchFixture()[0]!;
    const protectedDocument = {
      id: activeDocument.id,
      status: activeDocument.status,
      sequence: 1,
      content: { protected: 'compact-jwe-at-rest' },
    } as unknown as ConfidentialStorageDoc;
    const kmsService = mock<IKmsService>();
    kmsService.unprotectConfidentialData.mockResolvedValue(activeDocument.content as never);
    mockVaultRepository.getContainersInSection.mockResolvedValue([protectedDocument] as any);
    manager = new LicenseManager(mockVaultRepository, kmsService);

    const response = await manager.process(newJobSearchLicense(
      new LicenseListSearchEditor().setUserClass(DeviceUserClasses.Employee).buildSearchEntry() as unknown as Record<string, unknown>,
    ));

    expect((response.body as any).total).toBe(1);
    expect((response.body as any).data[0]?.resource).toMatchObject({
      id: EXAMPLE_LICENSE_SEAT_UUID_ACTIVE,
      meta: { status: LicenseStatuses.Active },
    });
    expect(kmsService.unprotectConfidentialData).toHaveBeenCalledWith(protectedDocument, TEST_VAULT_ID);
    expect(JSON.stringify(response.body)).not.toContain('compact-jwe-at-rest');
  });

  it('searches device licenses from one FHIR Parameters wrapper', async () => {
    // Same business search, but through the canonical FHIR `_search` wrapper.
    const response = await manager.process(newJobSearchLicense({
      request: {
        method: HttpRequestMethods.Post,
        url: buildTenantResourceActionPath(TEST_LICENSE_SEARCH_SELECTOR),
      },
      resource: buildFhirParametersResourceFromSearchParams({
        status: LicenseStatuses.Available,
        subjectId: EXAMPLE_LICENSE_SUBJECT_ID_AVAILABLE,
      }),
    }));

    const firstEntry = (response.body as any).data[0];
    expect(firstEntry.response.status).toBe('200');
    expect((response.body as any).total).toBe(1);
    expect(firstEntry.resource).toEqual(expect.objectContaining({
      id: EXAMPLE_LICENSE_SEAT_UUID_AVAILABLE,
      meta: expect.objectContaining({
        status: LicenseStatuses.Available,
        subjectId: EXAMPLE_LICENSE_SUBJECT_ID_AVAILABLE,
      }),
    }));
  });
});
