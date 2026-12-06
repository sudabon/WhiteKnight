import type { ReactNode } from "react"

export function TextBlock({ children }: { children: ReactNode }) {
  return (
    <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-md bg-background p-3 text-xs leading-relaxed">
      {children}
    </pre>
  )
}
