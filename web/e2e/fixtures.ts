import { expect, test as base } from "@playwright/test"
import type { Page } from "@playwright/test"

export function checkSameOrigin(page: Page, baseURL: string) {
  const origin = new URL(baseURL).origin
  const foreignRequests = new Set<string>()
  page.on("request", (request) => {
    const destination = new URL(request.url()).origin
    if (destination !== origin) foreignRequests.add(destination)
  })
  return () => expect([...foreignRequests], "origins contacted by the console").toEqual([])
}

export const test = base.extend<{ sameOrigin: void }>({
  sameOrigin: [async ({ page, baseURL }, use) => {
    if (!baseURL) throw new Error("The console base URL is required")
    const check = checkSameOrigin(page, baseURL)
    await use()
    check()
  }, { auto: true }],
})

export { expect }
