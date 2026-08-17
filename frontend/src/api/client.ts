import { ApiError, type ApiErrorBody, NetworkError } from "./errors";

const configuredBase = import.meta.env.VITE_API_BASE || "/api/v1";
export const API_BASE = configuredBase.startsWith("/") ? configuredBase : "/api/v1";

export const AUTH_UNAUTHORIZED_EVENT = "vulnplatform:auth-unauthorized";
export const AUTH_REMEDIATION_EVENT = "vulnplatform:auth-remediation";
const CSRF_COOKIE_NAME = "__Host-vulnplatform_csrf";

export function apiUrl(path: string): string {
  if (!path.startsWith("/")) throw new Error("API path must be relative");
  return `${API_BASE}${path}`;
}

async function parseError(response: Response): Promise<ApiErrorBody> {
  try {
    const body: unknown = await response.json();
    if (typeof body === "object" && body !== null) {
      const topLevel = body as Record<string, unknown>;
      if (typeof topLevel.code === "string") return { code: topLevel.code };
      if (typeof topLevel.detail === "object" && topLevel.detail !== null) {
        const detail = topLevel.detail as Record<string, unknown>;
        if (typeof detail.code === "string") return { code: detail.code };
      }
    }
  } catch {
    // Error bodies are intentionally not surfaced.
  }
  return {};
}

function publishAuthState(error: ApiError): void {
  if (error.status === 401) window.dispatchEvent(new Event(AUTH_UNAUTHORIZED_EVENT));
  if (error.status === 403 && error.code === "CREDENTIAL_REMEDIATION_REQUIRED") {
    window.dispatchEvent(new Event(AUTH_REMEDIATION_EVENT));
  }
}

export async function apiRaw(path: string, init: RequestInit = {}): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(apiUrl(path), { ...init, credentials: "include" });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new NetworkError();
  }
  if (!response.ok) {
    const body = await parseError(response);
    const error = new ApiError(response.status, body.code);
    publishAuthState(error);
    throw error;
  }
  return response;
}

export async function apiGet<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await apiRaw(path, { method: "GET", signal });
  return (await response.json()) as T;
}

export function readCsrfToken(): string | null {
  const prefix = `${CSRF_COOKIE_NAME}=`;
  for (const part of document.cookie.split(";")) {
    const cookie = part.trim();
    if (cookie.startsWith(prefix)) return decodeURIComponent(cookie.slice(prefix.length));
  }
  return null;
}

export function jsonHeaders(extra: Record<string, string> = {}): HeadersInit {
  return { "Content-Type": "application/json", ...extra };
}

export function buildQuery(values: Record<string, string | number | boolean | null | undefined>): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== null && value !== "") params.set(key, String(value));
  }
  const query = params.toString();
  return query ? `?${query}` : "";
}
