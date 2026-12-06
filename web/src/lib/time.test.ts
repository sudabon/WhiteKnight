import { afterEach, expect, it, vi } from "vitest"
import { localTimeToUTC } from "@/lib/time"

afterEach(() => { vi.unstubAllEnvs() })

it("converts a Tokyo datetime-local value to UTC RFC 3339", () => {
  vi.stubEnv("TZ", "Asia/Tokyo")
  expect(localTimeToUTC("2026-01-01T09:00")).toBe("2026-01-01T00:00:00Z")
  expect(localTimeToUTC("")).toBeUndefined()
})
