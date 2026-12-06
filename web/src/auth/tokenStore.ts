const storageKey = "wk.operator_token"

function loadToken(): string | null {
  try {
    return sessionStorage.getItem(storageKey) || null
  } catch {
    return null
  }
}

let token = loadToken()
let revision = 0
let snapshot = { authenticated: token !== null, expired: false }
const listeners = new Set<() => void>()

function replaceToken(next: string | null, expired: boolean) {
  token = next
  revision++
  try {
    if (next === null) sessionStorage.removeItem(storageKey)
    else sessionStorage.setItem(storageKey, next)
  } catch {
    // Keep the current tab usable when the browser disables storage.
  }
  snapshot = { authenticated: next !== null, expired }
  for (const listener of listeners) listener()
}

export const tokenStore = {
  getToken: () => token,
  getRevision: () => revision,
  getSnapshot: () => snapshot,
  subscribe(listener: () => void) {
    listeners.add(listener)
    return () => { listeners.delete(listener) }
  },
  set(value: string) {
    replaceToken(value, false)
  },
  clear() {
    replaceToken(null, false)
  },
  expire(requestRevision: number) {
    if (requestRevision === revision && token !== null) replaceToken(null, true)
  },
}
