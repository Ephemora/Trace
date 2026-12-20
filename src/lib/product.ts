/**
 * Product facts shared by every UI surface. Documentation and release metadata
 * are checked against these values by scripts/check_product_sync.py.
 */
export const PRODUCT = {
  name: "TRACE by Ephemora",
  cli: "trace",
  license: "FSL-1.1-ALv2",
  // The current release train is intentionally beta. A stable UI channel needs
  // a product decision and a version source; do not infer it in this module.
  releaseChannel: "beta",
} as const;

export const CLI_HELP_COMMAND = `${PRODUCT.cli} --help`;
export const LICENSE_ID = PRODUCT.license;
export const RELEASE_CHANNEL = PRODUCT.releaseChannel;
export const PRODUCT_NAME = PRODUCT.name;

/**
 * Technical identifiers intentionally do not follow the display name. They
 * remain stable for packages, bundle assets, environment variables and data
 * paths even when the user-facing brand changes.
 */
export const TECHNICAL_IDENTIFIERS = {
  npmPackage: "ephemora-trace",
  cargoCore: "ephemora-core",
  cargoDesktop: "ephemora-trace",
  tauriIdentifier: "com.ephemora.trace",
  assetPrefix: "EPHEMORA-TRACE",
  dataDirectory: ".ephemora-trace",
} as const;

export type ReleaseChannel = "stable" | "beta";

const SEMVER_PATTERN = /^[0-9]+[.][0-9]+[.][0-9]+(?:-[0-9A-Za-z-]+(?:[.][0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:[.][0-9A-Za-z-]+)*)?$/;

function assertSemver(version: string): void {
  if (!SEMVER_PATTERN.test(version)) {
    throw new Error(`Invalid semantic version: ${version}`);
  }
}

/** Derive the channel from a valid semantic version; prereleases are beta here. */
export function releaseChannelForVersion(version: string): ReleaseChannel {
  assertSemver(version);
  // A hyphen in build metadata is not a prerelease marker.
  return version.split("+", 1)[0].includes("-") ? "beta" : "stable";
}

/** Tag context is `v<version>`; invalid tags must not become a channel. */
export function releaseChannelForTag(tag: string): ReleaseChannel {
  const version = tag.startsWith("v") ? tag.slice(1) : "";
  if (!SEMVER_PATTERN.test(version)) {
    throw new Error(`Invalid release tag: ${tag}`);
  }
  return releaseChannelForVersion(version);
}
