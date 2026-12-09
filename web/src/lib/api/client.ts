export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;
  readonly requestId: string | null;

  constructor(
    status: number,
    code: string,
    message: string,
    details: unknown = null,
    requestId: string | null = null
  ) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.details = details;
    this.requestId = requestId;
  }
}

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export async function apiFetch<TResponse>(
  path: string,
  options: RequestInit = {}
): Promise<TResponse> {
  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers);
  if (!headers.has("Content-Type") && options.body && typeof options.body === "string") {
    headers.set("Content-Type", "application/json");
  }
  if (MUTATING_METHODS.has(method)) {
    headers.set("X-Requested-With", "cockpit");
  }

  const res = await fetch(path, {
    ...options,
    method,
    headers,
    credentials: "include",
  });

  const requestId = res.headers.get("X-Request-ID");

  if (!res.ok) {
    let code = `HTTP_${res.status}`;
    let message = res.statusText || "Request failed";
    let details: unknown = null;
    try {
      const parsed = (await res.json()) as Partial<ApiErrorEnvelope>;
      if (parsed && parsed.error) {
        code = parsed.error.code || code;
        message = parsed.error.message || message;
        details = parsed.error.details ?? null;
      }
    } catch {
      // Non-JSON error body
    }

    if (
      res.status === 401 &&
      typeof window !== "undefined" &&
      !path.startsWith("/api/auth/login") &&
      window.location.pathname !== "/login"
    ) {
      window.location.assign("/login");
    }

    throw new ApiClientError(res.status, code, message, details, requestId);
  }

  if (res.status === 204) {
    return undefined as TResponse;
  }
  return (await res.json()) as TResponse;
}
