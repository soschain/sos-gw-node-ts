import { emergencySupportPanels } from 'sos-data-utils-ts/emergency-questionnaire';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';
import { buildEmergencyPanelRequest } from 'sos-sdk-core-ts/emergency-panel-request';

const subject = `urn:uuid:${REPOSITORY_SAFE_EXAMPLES.resourceUuid}`;

export const DEMO_EMERGENCY_PANEL_EXAMPLE = {
  scopeKey: 'test/demo/soschain/demo-soschain',
  generationId: REPOSITORY_SAFE_EXAMPLES.organizationScopedResources.placeUuid,
  expiresAt: 1798318800000,
  communication: buildEmergencyPanelRequest({
    subject,
    sender: `urn:uuid:${REPOSITORY_SAFE_EXAMPLES.organizationScopedResources.placeUuid}`,
    panelCode: emergencySupportPanels[0].code,
    operation: { kind: 'read' },
  }).body,
};
