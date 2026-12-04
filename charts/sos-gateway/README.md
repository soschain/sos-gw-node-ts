# Gateway Helm integration validation

The chart renders a Gateway workload and an internal ClusterIP Service.
The validation example exercises the chart's requirements for an immutable
image reference, HTTPS, strict runtime configuration and external key custody.

Run these checks from the repository root with the example values.

```bash
helm lint charts/sos-gateway -f charts/sos-gateway/ci/example-values.yaml --set networkMode=test-network
helm template gateway charts/sos-gateway -f charts/sos-gateway/ci/example-values.yaml --set networkMode=test-network
node --test scripts/tests/helm-sos-gateway.contract.test.mjs
```

For integration against an authorized Test Network, use its assigned host
identity and synthetic data. Verify authenticated requests and persistence
in that environment.

Production participation requires data space membership and a security and
conformance audit for the proposed Gateway deployment. See the
[integration and production admission requirements](../../docs/OPERATOR_DEPLOYMENT_AND_IMPORT.md).
