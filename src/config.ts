import type { AppRegistration, Env } from "./types.js";

export interface Config {
  apps: Record<string, AppRegistration>;
  developerKeys: Record<string, string[]>;
}

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parse(value: string | undefined): Record<string, unknown> {
  const result: unknown = value ? JSON.parse(value) : {};
  if (!object(result)) throw new Error("Expected a JSON object");
  return Object.assign(Object.create(null), result);
}

function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.length > 0 &&
    value.every((item) => typeof item === "string" && item.trim().length > 0);
}

function validPolicy(value: unknown): boolean {
  if (!object(value) || Object.keys(value).some((key) =>
    !["required", "allowedValidationCategories", "allowedBundleVersions"].includes(key))) return false;
  const { required, allowedValidationCategories: categories, allowedBundleVersions: versions } = value;
  return (required === undefined || typeof required === "boolean") &&
    (categories === undefined || (Array.isArray(categories) && categories.length > 0 &&
      categories.every((category) => [2, 3, 4, 5, 6].includes(category)))) &&
    (versions === undefined || strings(versions));
}

function validAppleId(value: unknown): value is string {
  return typeof value === "string" && /^[a-zA-Z0-9]+\.[a-zA-Z0-9._-]+$/.test(value);
}

function validReceiptAppIds(value: unknown, registered: string[]): boolean {
  return object(value) && Object.entries(value).every(([rpId, receiptId]) =>
    registered.includes(rpId) && validAppleId(receiptId));
}

export function readConfig(env: Env): Config {
  const apps = parse(env.APP_ATTEST_APPS);
  for (const [id, app] of Object.entries(apps)) {
    if (!/^[a-zA-Z0-9._-]+$/.test(id) || !object(app) || !strings(app.appleAppIds) ||
      !app.appleAppIds.every(validAppleId) ||
      (app.receiptAppIds !== undefined && !validReceiptAppIds(app.receiptAppIds, app.appleAppIds)) ||
      (app.macOSAppIds !== undefined && (!strings(app.macOSAppIds) ||
        !app.macOSAppIds.every((value) => (app.appleAppIds as string[]).includes(value)))) ||
      (app.authenticatorExtensions !== undefined && !validPolicy(app.authenticatorExtensions)) ||
      !strings(app.audiences) || !app.audiences.every((value) => /^[a-zA-Z0-9._-]+$/.test(value)) ||
      (app.allowDevelopmentEnvironment !== undefined && typeof app.allowDevelopmentEnvironment !== "boolean")) {
      throw new Error("Invalid app registration");
    }
  }
  const developerKeys = parse(env.APP_ATTEST_DEVELOPER_KEYS);
  for (const [appId, keys] of Object.entries(developerKeys)) {
    if (!Object.hasOwn(apps, appId) || !Array.isArray(keys) ||
      keys.some((key) => typeof key !== "string" || key.length < 32 || key.length > 4096)) {
      throw new Error("Invalid developer key configuration");
    }
  }
  return { apps, developerKeys } as Config;
}
