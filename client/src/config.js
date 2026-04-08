const trimTrailingSlash = (value = "") => value.replace(/\/+$/, "");

const configuredServerUrl = trimTrailingSlash(process.env.REACT_APP_SERVER_URL || "");
const baseApiFromEnv = trimTrailingSlash(
  process.env.REACT_APP_BASE_API || process.env.REACT_APP_API_URL || ""
);
const serverUrlFromEnv = trimTrailingSlash(process.env.REACT_APP_SERVER_URL || "");

const inferServerBaseUrl = (apiUrl) =>
  apiUrl.endsWith("/api") ? apiUrl.slice(0, -4) : apiUrl;

export const API_BASE_URL =
  baseApiFromEnv || (configuredServerUrl ? `${configuredServerUrl}/api` : "/api");

export const SERVER_BASE_URL =
  serverUrlFromEnv ||
  (API_BASE_URL ? inferServerBaseUrl(API_BASE_URL) : configuredServerUrl) ||
  configuredServerUrl;

export const buildUploadUrl = (filename) =>
  `${SERVER_BASE_URL}/uploads/${encodeURIComponent(filename)}`;
