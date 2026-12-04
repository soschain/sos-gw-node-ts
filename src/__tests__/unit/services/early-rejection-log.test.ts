// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Flow contract: authentication rejection logs correlate the returned response without capturing its diagnostics.
import type { Request, Response } from 'express';
import { IssueType } from 'fhir-data-utils-ts/operation-outcome';
import { sendDidcommEarlyError } from '../../../utils/didcomm-error-response';

it('logs safe metadata for a rejection and returns the same request ID and full response detail', () => {
  const log = jest.spyOn(console, 'error').mockImplementation(() => {});
  try {
    const req = {
      headers: { authorization: 'Bearer test-only-secret' },
      params: {},
      method: 'POST',
      route: { path: '/:tenantId/entity/:resourceType/:action' },
    } as unknown as Request;
    const res = { status: jest.fn().mockReturnThis(), json: jest.fn(), setHeader: jest.fn() };
    const diagnostics = 'Diagnostic representation contains caller identity';
    sendDidcommEarlyError(req, res as unknown as Response, 401, IssueType.Security, diagnostics);
    expect(log).toHaveBeenCalledTimes(1);
    const event = JSON.parse(String(log.mock.calls[0][0]));
    expect(event).toMatchObject({
      event: 'http_auth_rejected', method: 'POST', route: req.route.path,
      status: 401, reason: 'authentication_rejected',
    });
    expect(res.setHeader).toHaveBeenCalledWith('X-Request-Id', event.requestId);
    expect(log.mock.calls[0][0]).not.toContain(diagnostics);
    expect(log.mock.calls[0][0]).not.toContain('test-only-secret');
    expect(res.json).toHaveBeenCalledWith(expect.objectContaining({
      body: expect.objectContaining({ issues: { issue: [expect.objectContaining({ diagnostics })] } }),
    }));
  } finally {
    log.mockRestore();
  }
});
