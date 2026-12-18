# Publishing an artifact and its Sigstore bundle

Build the final artifact first. Obtain the active signing configuration through a
trusted TUF updater and select the supported log and timestamp authority from it.
Select the signing key or obtain a Fulcio certificate using the CI job's OIDC
identity.

Use `signArtifact()` for a direct message signature, or `signAttestation()` for a
DSSE payload such as an in-toto statement. Save the returned bundle JSON beside
the exact artifact with the `.sigstore.json` suffix. Keep any required RFC 3161
timestamp in the bundle, particularly for Rekor v2.

Before publishing, verify the resulting bundle and artifact under the consumer's
expected signing identity and trust roots. For a GitHub Actions keyless signature,
pin the expected repository, workflow and release ref in the verification policy.
For a public-key bundle, configure the verifier with the approved key.

Publish both files together after verification succeeds. Consumer verification
must use the same artifact bytes. See the [signing setup](../README.md#configure-the-signing-services)
and [k2gl/sigstore-verify](https://github.com/k2gl/sigstore-verify).
