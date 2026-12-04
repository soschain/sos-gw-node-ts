# Integration testing and production admission

Developers can use the [local release checks](LOCAL_FIRST_RELEASE_CONTRACT.md)
and the [Gateway Helm validation example](../charts/sos-gateway/README.md) to
exercise integration behavior. An authorized Test Network environment uses a
separate host identity, credentials and services, with synthetic data.

Before a Gateway can be deployed or connected in production, the operating
organization must be a member of the data space and the proposed deployment
must pass the data space security and conformance audit. A successful Test
Network integration is evidence for review. Production authorization requires
a separate decision.

The administrative process for the production audit is still being defined.
Production deployment is coordinated through the managed deployment service
under the data space governance rules. Deployment configuration, operating
procedures and audit evidence are exchanged through restricted channels.

See the [public security assessment](../deliverables/SECURITY-ASSESSMENT.md)
for the engineering controls and the evidence used to evaluate them.
