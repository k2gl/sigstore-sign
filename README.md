# Sign with Sigstore from PHP

[![CI](https://img.shields.io/github/actions/workflow/status/k2gl/sigstore-sign/ci.yml?branch=main&label=CI&logo=github)](https://github.com/k2gl/sigstore-sign/actions/workflows/ci.yml)
[![Latest Stable Version](https://img.shields.io/packagist/v/k2gl/sigstore-sign?logo=packagist&logoColor=white)](https://packagist.org/packages/k2gl/sigstore-sign)
[![PHPStan Level](https://img.shields.io/badge/PHPStan-level%209-2a5ea7?logo=php&logoColor=white)](https://phpstan.org)
[![License](https://img.shields.io/packagist/l/k2gl/sigstore-sign?color=yellowgreen)](https://packagist.org/packages/k2gl/sigstore-sign)

The Sigstore signing flow, end to end, in PHP: **sign** an artifact or an attestation,
**log** the entry to a Rekor transparency log, **timestamp** the signature, and
**assemble** the `.sigstore.json` bundle — the emit counterpart to
[`k2gl/sigstore-verify`](https://github.com/k2gl/sigstore-verify).

It ties the family together: [`k2gl/dsse`](https://github.com/k2gl/dsse) signs,
[`k2gl/rekor-client`](https://github.com/k2gl/rekor-client) logs,
[`k2gl/sigstore-bundle`](https://github.com/k2gl/sigstore-bundle) is emitted. It does both
**keyful** signing (you bring the key and its certificate or a public-key hint) and
**keyless** signing (an ephemeral key certified by Fulcio against a CI OIDC identity).

## Requirements

- PHP 8.1+
- A PSR-18 HTTP client and PSR-17 factory (for Rekor and the timestamp authority)
- `k2gl/dsse`, `k2gl/rekor-client`, `k2gl/sigstore-bundle`

## Installation

```bash
composer require k2gl/sigstore-sign
```

## Usage

### Configure the signing services

The examples below use Rekor v2. Install `k2gl/tuf` and bootstrap its updater
with a trusted Sigstore public-good `root.json`. Fetch the signing configuration
through that updater so you get the active log and its timestamp authority when
endpoints rotate. The standard public target, `signing_config.v0.2.json`, selects
Rekor v1. [Configure the TUF updater](https://github.com/k2gl/tuf#usage)

```php
use K2gl\RekorClient\{RekorApiVersion, RekorClient};
use K2gl\SigstoreSign\{FulcioClient, SigstoreSigner, SigningConfig, TsaClient};

$updater->refresh();
$target = $updater->getTargetInfo('signing_config_rekor_v2.v0.2.json')
    ?? throw new RuntimeException('The Sigstore Rekor v2 signing config is missing.');
$config = SigningConfig::fromJson($updater->downloadTarget($target));

$log = $config->rekorLog(supportedApiVersions: [2]);
$timestampAuthority = $config->timestampAuthorities()[0]
    ?? throw new RuntimeException('The signing config has no timestamp authority.');

$rekor = new RekorClient($psr18, $psr17, $psr17, $log->url, RekorApiVersion::from($log->majorApiVersion));
$tsa = new TsaClient($psr18, $psr17, $psr17, $timestampAuthority->url);
$fulcio = new FulcioClient($psr18, $psr17, $psr17, $config->certificateAuthority()->url);
$signer = new SigstoreSigner($rekor, $tsa);
```

`SigningConfig` selects services by validity window and supported API version.
Use `rekorLogs()` and `timestampAuthorities()` when you need the full selection
for a config that asks a client to contact multiple services.

### Sign with your own key

```php
use K2gl\Dsse\EcdsaP256Signer;
use K2gl\RekorClient\KeyDetails;
use K2gl\SigstoreSign\SigningKey;

// The key: a DSSE signer for the private half, plus the public half — here a
// public-key hint (or use SigningKey::certificate() with a Fulcio leaf).
$key = SigningKey::publicKey(
    signer:     EcdsaP256Signer::fromPem(file_get_contents('signing-key.pem'), null),
    publicKeyDer: $publicKeyDer,
    keyDetails: KeyDetails::PKIX_ECDSA_P256_SHA_256,
    hint:       $hexSha256OfThePublicKey,
);

// Sign an artifact → a message-signature bundle.
$bundleJson = $signer->signArtifact(file_get_contents('release.tar.gz'), $key)->toJson();

// …or sign an attestation payload (e.g. an in-toto Statement) → a DSSE bundle.
$bundleJson = $signer->signAttestation($statementJson, 'application/vnd.in-toto+json', $key)->toJson();
```

### Keyless signing (Fulcio + CI OIDC)

In CI, sign without a long-lived key: read the ambient OIDC identity, let Fulcio certify an
ephemeral key against it, and sign with that.

```php
use K2gl\SigstoreSign\{AmbientCredentials, FulcioSigningKey};

// The CI identity token (GitHub Actions needs `id-token: write`).
$oidcToken = AmbientCredentials::githubActions($psr18, $psr17);
// …or AmbientCredentials::gitlabCi() for a GitLab id_token.

$key = FulcioSigningKey::create($fulcio, $oidcToken); // ephemeral key + Fulcio certificate

$bundleJson = $signer->signArtifact($artifact, $key)->toJson();
```

`FulcioSigningKey` generates the ephemeral P-256 key, proves possession of it to Fulcio by
signing the token's `sub`, and returns a `SigningKey` bound to the issued certificate — the
same type keyful signing uses, so the rest of the flow is identical.

### Why the timestamp authority matters

A Rekor v2 entry has no integrated time, so a bundle needs a trusted RFC 3161 timestamp to
have a verifiable signing time. Build the `TsaClient` from the signing config so it uses
the full timestamp endpoint. A Rekor v1 entry carries its own signed integrated time.

### What gets signed

- **Artifact** — the signature is over the artifact's SHA-256 digest (the message-signature
  convention). Use an attestation for Ed25519 keys, which the message-signature path does not
  cover on the verify side.
- **Attestation** — the payload is wrapped in a DSSE envelope and the signature is over the
  PAE; the Rekor entry binds the PAE digest, as Rekor v2 records DSSE attestations.

## Errors

Everything thrown implements `K2gl\SigstoreSign\Exception\SigstoreSignException`:
`SigningException` (the signing flow), `TimestampException` (the timestamp authority), and
`FulcioException` (the OIDC credential or the Fulcio certificate step).

## Further reading

- [Publishing an artifact and its Sigstore bundle](docs/publishing-signed-artifacts.md)

## Pull requests are always welcome
[Collaborate with pull requests](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/proposing-changes-to-your-work-with-pull-requests/creating-a-pull-request)
