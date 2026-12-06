import { expect, it } from "vitest"
import packageJson from "../package.json"

it("has no runtime HTML or Markdown renderers or telemetry SDKs", () => {
  const renderers = new Set([
    "marked", "markdown-it", "react-markdown", "dompurify", "html-react-parser",
  ])
  const telemetry = /^(?:@sentry\/|@datadog\/|@opentelemetry\/|@segment\/|@amplitude\/|@posthog\/|(?:analytics|mixpanel-browser|posthog-js|logrocket|rollbar|trackjs|react-ga4)$)/
  const forbidden = Object.keys(packageJson.dependencies).filter(
    (name) => renderers.has(name) || telemetry.test(name),
  )
  expect(forbidden).toEqual([])
})
