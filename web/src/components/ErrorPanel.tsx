import { ApiError } from "@/api/client"
import type { ErrorDetail } from "@/api/client"

export function ErrorPanel({
  error,
  message,
  details,
}: {
  error?: unknown
  message?: string
  details?: ErrorDetail[]
}) {
  const shownDetails = details ?? (error instanceof ApiError ? error.details : [])
  return (
    <div role="alert" className="grid gap-1 rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-950">
      {message && <p>{message}</p>}
      {error instanceof ApiError ? (
        <>
          <code className="break-words font-semibold">{error.code}</code>
          <p className="whitespace-pre-wrap break-words">{error.message}</p>
          {shownDetails.length > 0 && (
            <ul className="list-disc space-y-1 pl-5">
              {shownDetails.map(({ field, reason }, index) => (
                <li key={index} className="break-words">{field} — {reason}</li>
              ))}
            </ul>
          )}
        </>
      ) : !message ? <p>操作を完了できませんでした。</p> : null}
    </div>
  )
}
