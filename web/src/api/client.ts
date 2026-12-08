import { tokenStore } from "@/auth/tokenStore"

const apiPrefix = "/api/v1"

export type ErrorDetail = { field: string; reason: string }

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details: ErrorDetail[] = [],
  ) {
    super(message)
    this.name = "ApiError"
  }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function isErrorDetail(value: unknown): value is ErrorDetail {
  return isRecord(value) && typeof value.field === "string" && typeof value.reason === "string"
}

function responseError(status: number, value: unknown): ApiError {
  const body = isRecord(value) ? value.error : undefined
  if (isRecord(body) && typeof body.code === "string" && typeof body.message === "string") {
    const details = Array.isArray(body.details) ? body.details.filter(isErrorDetail) : []
    return new ApiError(status, body.code, body.message, details)
  }
  return new ApiError(status, `http_${status}`, `HTTP ${status} の応答を受信しました。`)
}

type ApiRequest = RequestInit & { loginToken?: string }

export async function apiFetch(path: string, init: ApiRequest = {}): Promise<unknown> {
  const origin = window.location.origin
  const url = new URL(apiPrefix + path, origin)
  if (!path.startsWith("/") || path.startsWith("//") ||
      url.origin !== origin || !url.pathname.startsWith(apiPrefix + "/") || url.hash) {
    throw new ApiError(0, "invalid_api_path", "API パスが無効です。")
  }

  const { loginToken, ...options } = init
  const token = loginToken ?? tokenStore.getToken()
  const revision = tokenStore.getRevision()
  if (!token) throw new ApiError(401, "unauthorized", "ログインが必要です。")
  const headers = new Headers(options.headers)
  headers.set("Authorization", `Bearer ${token}`)
  headers.delete("Cookie")

  let response: Response
  try {
    response = await fetch(url, {
      ...options,
      headers,
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
    })
  } catch (error) {
    if (options.signal?.aborted) throw error
    throw new ApiError(0, "network_error", "サーバーとの通信に失敗しました。")
  }

  if (response.status === 401 && loginToken === undefined) tokenStore.expire(revision)
  if (response.status === 204) return undefined
  const value: unknown = await response.json().catch(() => undefined)
  if (!response.ok) throw responseError(response.status, value)
  if (value === undefined) throw new ApiError(response.status, "invalid_response", "応答を読み取れませんでした。")
  return value
}

export async function fetchChecked<T>(
  path: string,
  check: (value: unknown) => value is T,
  init?: ApiRequest,
): Promise<T> {
  const value = await apiFetch(path, init)
  if (!check(value)) throw new ApiError(200, "invalid_response", "応答形式が異なります。")
  return value
}

export async function apiFetchBlob(
  path: string,
  init: ApiRequest = {},
): Promise<{ data: ArrayBuffer; contentDisposition: string | null }> {
  const origin = window.location.origin
  const url = new URL(apiPrefix + path, origin)
  if (!path.startsWith("/") || path.startsWith("//") ||
      url.origin !== origin || !url.pathname.startsWith(apiPrefix + "/") || url.hash) {
    throw new ApiError(0, "invalid_api_path", "API パスが無効です。")
  }

  const { loginToken, ...options } = init
  const token = loginToken ?? tokenStore.getToken()
  const revision = tokenStore.getRevision()
  if (!token) throw new ApiError(401, "unauthorized", "ログインが必要です。")
  const headers = new Headers(options.headers)
  headers.set("Authorization", `Bearer ${token}`)
  headers.delete("Cookie")

  let response: Response
  try {
    response = await fetch(url, {
      ...options,
      headers,
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
    })
  } catch (error) {
    if (options.signal?.aborted) throw error
    throw new ApiError(0, "network_error", "サーバーとの通信に失敗しました。")
  }

  if (response.status === 401 && loginToken === undefined) tokenStore.expire(revision)
  if (!response.ok) {
    const value: unknown = await response.json().catch(() => undefined)
    throw responseError(response.status, value)
  }
  const data = await response.arrayBuffer()
  return {
    data,
    contentDisposition: response.headers.get("Content-Disposition"),
  }
}
