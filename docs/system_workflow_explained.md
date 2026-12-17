# System workflow

1. Read Sysmon process creation records and join parent-child processes within
   a dataset and host. Keep original raw logs unchanged.
2. Deduplicate child/parent SHA256 values. Look up binary metadata, xCyclopedia,
   Winbindex and the CIRCL cache. Query CIRCL only for unknown hashes and save
   responses. NSRL is accessed through CIRCL.
3. Resolve Microsoft binary identity by exact hash and catalog publisher/origin.
   A pair is eligible if at least one side is identified as Microsoft. Unknown
   identities remain unknown; names and Company fields are not proof.
4. Extract 44 features: 18 child command features, 18 parent command features,
   and 8 context features F19-F26. F23 uses seconds directly. Train-only corpus
   statistics and FastText embeddings are frozen for test transformations.
   F26 is 1 unless both parent and child are identified as Microsoft by exact
   hash lookup; a missing hash or an unrecognized identity also produces 1.
5. Train IsolationForest directly on the feature matrix. No scaler is used.
6. Predict eligible rows. Preserve skipped rows with a clear identity status.
   Calculate Precision/Recall/F1/FPR only on labeled scored samples. Report
   excluded and unlabeled counts separately.

Raw telemetry does not need a certificate-validation field. No certificate
validation is performed. Hash identity and anomaly prediction are separate:
a known Microsoft binary can still execute an attack command.

See [feature definitions](features.md) and [CLI commands](../README.md).
