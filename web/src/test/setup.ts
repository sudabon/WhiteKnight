import "@testing-library/jest-dom/vitest"
import { cleanup } from "@testing-library/react"
import { setupServer } from "msw/node"
import { afterAll, afterEach, beforeAll } from "vitest"

if (typeof window !== "undefined" && typeof globalThis.localStorage === "undefined") {
  const backing = new Map<string, string>()
  const fallbackStorage: Storage = {
    get length() { return backing.size },
    clear() { backing.clear() },
    getItem(key) { return backing.get(String(key)) ?? null },
    key(index) { return [...backing.keys()][index] ?? null },
    removeItem(key) { backing.delete(String(key)) },
    setItem(key, value) { backing.set(String(key), String(value)) },
  }
  Object.defineProperty(globalThis, "localStorage", {
    value: window.localStorage ?? fallbackStorage,
    configurable: true,
    writable: true,
  })
}

export const server = setupServer()

beforeAll(() => server.listen({ onUnhandledRequest: "error" }))
afterEach(() => {
  cleanup()
  server.resetHandlers()
})
afterAll(() => server.close())
