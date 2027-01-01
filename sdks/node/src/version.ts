export const VERSION = "1.0.0.15.0f0e985";
export const VERSION_HEADER = "X-Toggle-Version";
export const INSTRUMENTATION_SCOPE_NAME = "@ttec/toggle-node";

const VERSION_PATTERN = /^\d+\.\d+\.\d+\.\d+\.[0-9a-f]{7}$/;

export function validateVersion(version: string): boolean {
  return VERSION_PATTERN.test(version);
}

export function userAgent(): string {
  return `toggle-node/${VERSION}`;
}
