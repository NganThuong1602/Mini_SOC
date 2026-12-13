
## 10. Phase 8 Advanced Detection

Phase 8 extends the original security and health alerts
with derived correlation findings.

The advanced rule registry is maintained in
`config.detection.json`.

Correlation findings preserve references to normalized
events and remain separate from the original alerts.

Additional analysis includes:

- Device risk prioritization.
- Alert enrichment.
- Conservative MITRE ATT&CK candidate annotations.
- Manual analyst review.
- Synthetic detection evaluation.

Review decisions do not automatically suppress
or delete source alerts.

See [Advanced Detection Engine](advanced_detection.md)
for implementation details, evaluation results
and known limitations.
