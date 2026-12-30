/**
 * Standalone Pulumi GCP reference snippet for provisioning a Cloud KMS key ring
 * and 90-day rotating symmetric encryption key with least-privilege IAM.
 *
 * Copy into your Pulumi project (not imported by the runtime package).
 * Requires `@pulumi/gcp` and `@pulumi/pulumi` in your infrastructure project.
 */
import * as gcp from "@pulumi/gcp";
import * as pulumi from "@pulumi/pulumi";

export interface KmsConfig {
  project: string;
  location: string;
  keyRingName: string;
  cryptoKeyName?: string;
  rotationPeriod?: string;
  dependsOn?: pulumi.Resource[];
  writerServiceAccountEmail: pulumi.Output<string>;
  readerServiceAccountEmail: pulumi.Output<string>;
}

export function createKmsResources(config: KmsConfig) {
  const keyRing = new gcp.kms.KeyRing(
    "token-encryption-keyring",
    {
      name: config.keyRingName,
      location: config.location,
    },
    { dependsOn: config.dependsOn, protect: true },
  );

  // AES-256 symmetric key with 90-day auto-rotation by default.
  // Existing key versions stay enabled so previously wrapped DEKs continue to decrypt.
  const cryptoKey = new gcp.kms.CryptoKey(
    "token-encryption-key",
    {
      name: config.cryptoKeyName ?? "token-encryption",
      keyRing: keyRing.id,
      rotationPeriod: config.rotationPeriod ?? "7776000s",
      purpose: "ENCRYPT_DECRYPT",
      versionTemplate: {
        algorithm: "GOOGLE_SYMMETRIC_ENCRYPTION",
      },
    },
    { dependsOn: [keyRing], protect: true },
  );

  // Writer service account: encrypts and decrypts envelope DEKs.
  new gcp.kms.CryptoKeyIAMMember(
    "writer-kms-encrypter-decrypter",
    {
      cryptoKeyId: cryptoKey.id,
      role: "roles/cloudkms.cryptoKeyEncrypterDecrypter",
      member: pulumi.interpolate`serviceAccount:${config.writerServiceAccountEmail}`,
    },
    { dependsOn: [cryptoKey] },
  );

  // Reader service account: decrypt-only (least privilege).
  new gcp.kms.CryptoKeyIAMMember(
    "reader-kms-decrypter",
    {
      cryptoKeyId: cryptoKey.id,
      role: "roles/cloudkms.cryptoKeyDecrypter",
      member: pulumi.interpolate`serviceAccount:${config.readerServiceAccountEmail}`,
    },
    { dependsOn: [cryptoKey] },
  );

  const keyName = pulumi.interpolate`projects/${config.project}/locations/${config.location}/keyRings/${keyRing.name}/cryptoKeys/${cryptoKey.name}`;

  return { keyRing, cryptoKey, keyName };
}
