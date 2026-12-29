// Flow contract: the exact approved publisher writes one private revision into encrypted tenant storage; authorized recipients can read an exact current version or allowed historical version; withdrawal, membership loss and scope changes deny readback.
import { describe, expect, it, jest } from '@jest/globals';
import { buildInstitutionalPublication, type InstitutionalPublication } from 'antifraud-data-utils-ts/institutional-publication';
import { REPOSITORY_SAFE_EXAMPLES } from 'sos-data-utils-ts/repository-privacy';
import { VaultMemRepository } from '../../../database/repositories/vault/vault.mem.repository';
import type { IKmsService } from '../../../gdc-backend-utils-node/models/IKmsService';
import { OrganizationPublicationVault } from '../../../services/OrganizationPublicationVault';

const scope = {
  publisher: REPOSITORY_SAFE_EXAMPLES.didWeb,
  organization: REPOSITORY_SAFE_EXAMPLES.tenantId,
  jurisdiction: 'CA-BC', sector: 'health-care',
};
const context = {
  ...scope, collectionName: 'organization-private-fixture', vaultId: 'organization-vault-fixture',
  publisherActor: 'PractitionerRole/publisher',
};
const member = 'RelatedPerson/member';
const group = 'Group/collection-staff';
const notice: InstitutionalPublication = {
  ...scope, id: REPOSITORY_SAFE_EXAMPLES.resourceUuid, version: 'revision-one', topic: 'staff-notices',
  title: 'Collection staff briefing', text: 'Please check the updated rota.',
  action: 'publish', publishedAt: '2026-12-29T15:00:00.000Z', changedAt: '2026-12-29T15:00:00.000Z',
  expiresAt: '2026-12-30T15:00:00.000Z', actor: context.publisherActor,
  audience: {type: 'organization', recipients: [member, group]},
};
const revised: InstitutionalPublication = {
  ...notice, action: 'update', version: 'revision-two', previousVersion: notice.version,
  changedAt: '2026-12-29T16:00:00.000Z', title: 'Updated collection staff briefing',
  audience: {type: 'organization', recipients: [group]},
};
const at = '2026-12-29T18:00:00.000Z';

function provision() {
  const repository = new VaultMemRepository();
  const protect = jest.fn(async (record: any, _vaultId: string) => ({
    ...record, content: Buffer.from(JSON.stringify(record.content)).toString('base64url'),
  }));
  const kms = {
    protectConfidentialData: protect,
    unprotectConfidentialData: async (record: any) => JSON.parse(Buffer.from(record.content, 'base64url').toString('utf8')),
  } as unknown as IKmsService;
  const vault = new OrganizationPublicationVault(repository, kms);
  return {repository, protect, vault};
}

describe('OrganizationPublicationVault', () => {
  it('commits private claims and their revision atomically and excludes revoked or unrelated readers', async () => {
    const {repository, protect, vault} = provision();
    const publish = (value: InstitutionalPublication) => vault.commit(context, buildInstitutionalPublication(value), at);
    const read = (recipients: readonly string[], version?: string) =>
      vault.read(context, {id: notice.id, version, at}, async () => ({...scope, recipients}));
    await expect(publish(notice)).resolves.toEqual({id:notice.id, version:notice.version, status:'created'});
    await expect(publish(notice)).resolves.toEqual({id:notice.id, version:notice.version, status:'unchanged'});
    expect(protect).toHaveBeenCalledWith(expect.objectContaining({content: {
      claims: buildInstitutionalPublication(notice).data[0].meta.claims,
    }}), context.vaultId);
    expect(await repository.get(context.collectionName, notice.id, 'care-communication-requests')).toBeUndefined();
    expect((await read([member]))?.data[0].meta.claims['org.schema.SpecialAnnouncement.version']).toBe(notice.version);

    await expect(publish(revised)).resolves.toEqual({id:notice.id, version:revised.version, status:'updated'});
    await expect(read([member], notice.version)).resolves.toBeUndefined();
    expect((await read([group], notice.version))?.data[0].meta.claims).toEqual(buildInstitutionalPublication(notice).data[0].meta.claims);
    expect((await read([group]))?.data[0].meta.claims).toEqual(buildInstitutionalPublication(revised).data[0].meta.claims);
    await expect(vault.read(context, {id: notice.id, at}, async () =>
      ({...scope, organization: 'foreign-organization', recipients:[group]}))).resolves.toBeUndefined();

    const withdrawn: InstitutionalPublication = {
      ...revised, action:'withdraw', version:'revision-three', previousVersion:revised.version, changedAt:at,
    };
    await expect(publish(withdrawn)).resolves.toEqual({id:notice.id, version:withdrawn.version, status:'updated'});
    await expect(read([group])).resolves.toBeUndefined();
    await expect(read([group], notice.version)).resolves.toBeUndefined();
  });

  it('rejects public or foreign claims and preserves one head across competing revisions', async () => {
    const {vault, protect} = provision();
    const publish = (value: InstitutionalPublication) => vault.commit(context, buildInstitutionalPublication(value), at);
    await expect(publish({...notice, audience: {type:'public'}})).rejects.toThrow();
    await expect(publish({...notice, actor: 'PractitionerRole/another'})).rejects.toThrow();
    await expect(publish({...notice, organization: 'foreign-organization'})).rejects.toThrow();
    expect(protect).not.toHaveBeenCalled();
    await publish(notice);
    const results = await Promise.allSettled([
      publish(revised), publish({...revised, version:'racing-version'}),
    ]);
    expect(results.map(result => result.status).sort()).toEqual(['fulfilled','rejected']);
  });
});
