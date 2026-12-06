import js from "@eslint/js"
import { defineConfig, globalIgnores } from "eslint/config"
import react from "eslint-plugin-react"
import reactHooks from "eslint-plugin-react-hooks"
import globals from "globals"
import tseslint from "typescript-eslint"

const forbiddenElements = ["a", "img", "iframe", "object", "embed"]
const forbiddenSyntax = [
  {
    selector: "JSXOpeningElement[name.name='form'] > JSXAttribute[name.name='action']",
    message: "Submit forms through the same-origin API client.",
  },
]
const anchorCreation = {
  selector: "CallExpression[callee.property.name='createElement'][arguments.0.value='a']",
  message: "Create download anchors only from lib/download.ts.",
}

export default defineConfig(
  globalIgnores(["dist", "playwright-report", "test-results"]),
  js.configs.recommended,
  tseslint.configs.recommended,
  {
    files: ["*.config.{js,ts}", "e2e/**/*.ts"],
    languageOptions: { globals: globals.node },
  },
  {
    files: ["src/**/*.{ts,tsx}"],
    languageOptions: { globals: globals.browser },
    plugins: { react, "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.flat.recommended.rules,
      "react/no-danger": "error",
      "react/forbid-elements": ["error", { forbid: forbiddenElements }],
      "no-restricted-properties": [
        "error",
        { property: "innerHTML" },
        { property: "outerHTML" },
        { property: "insertAdjacentHTML" },
        { object: "document", property: "write" },
      ],
      "no-restricted-globals": ["error", "eval"],
      "no-eval": "error",
      "no-new-func": "error",
      "no-restricted-syntax": ["error", ...forbiddenSyntax, anchorCreation],
      "no-restricted-imports": [
        "error",
        {
          patterns: [{
            group: ["**/approval", "**/approval.*", "approval", "approval.*"],
            importNames: ["buildDestructiveApproval"],
            message: "Only DestructiveApprovalDialog may build this request.",
          }],
        },
      ],
    },
  },
  {
    files: ["src/**/DestructiveApprovalDialog.tsx", "src/domain/approval.test.ts"],
    rules: { "no-restricted-imports": "off" },
  },
  {
    files: ["src/lib/download.ts"],
    rules: {
      "react/forbid-elements": ["error", { forbid: forbiddenElements.filter((tag) => tag !== "a") }],
      "no-restricted-syntax": ["error", ...forbiddenSyntax],
    },
  },
)
