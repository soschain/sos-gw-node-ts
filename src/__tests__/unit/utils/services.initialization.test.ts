// Flow contract: initialized tenant DIDs advertise network enrollment and each organization write used by the public notification journey.
// Copyright 2025 Antifraud Services Inc. under the Apache License, Version 2.0.

import { initializeTenantServicesConfig } from '../../../utils/services';
import { GatewaySector } from 'sos-data-utils-ts/gateway-sector-contract';
import { DidService } from '../../../gdc-backend-utils-node/models/did';

describe('initializeTenantServicesConfig', () => {
  it('advertises both organization R5 public notification writes for human and veterinary publishers', () => {
    for (const sector of [GatewaySector.HEALTH_CARE, 'animal-care' as GatewaySector]) {
      const services = initializeTenantServicesConfig(sector);
      const resources = services.filter(service => service.selector?.section === 'organization'
        && service.selector?.format === 'org.hl7.fhir.r5'
        && service.actions?.includes('_batch')).flatMap(service => service.serviceEndpoint.split(','));
      expect(resources).toEqual(expect.arrayContaining(['CommunicationRequest', 'DocumentReference']));
    }
  });

  it('should include the "test-network" enrollment service by default for all new tenants', () => {
    // --- Arrange ---
    const tenantSector = GatewaySector.HEALTH_CARE;

    // --- Act ---
    const services: DidService[] = initializeTenantServicesConfig(tenantSector);

    // --- Assert ---
    const enrollmentService = services.find(s => s.type === 'NetworkEnrollmentService');
    
    expect(enrollmentService).toBeDefined();
    expect(enrollmentService?.type).toBe('NetworkEnrollmentService');
    expect(enrollmentService?.serviceEndpoint).toBe('Action');
    expect(enrollmentService?.actions).toEqual(['_batch']);

    const messagingService = services.find(
      (s) =>
        s.selector?.section === 'messaging' &&
        s.selector?.format === 'post-quantum' &&
        s.actions?.includes('_messages') &&
        s.actions?.includes('_get'),
    );
    expect(messagingService).toBeDefined();
  });
});
