import { TextBlock } from "@/components/TextBlock"

export function BodyView({
  body,
  encoding,
  truncated = false,
}: {
  body: string
  encoding: string
  truncated?: boolean
}) {
  const isBase64 = encoding === "base64"
  return (
    <div className="grid gap-1">
      {(isBase64 || truncated) && (
        <div className="flex flex-wrap gap-2 text-xs">
          {isBase64 && (
            <span className="rounded bg-amber-100 px-2 py-0.5 font-medium text-amber-950">
              base64（復号せずそのまま表示）
            </span>
          )}
          {truncated && (
            <span className="rounded bg-slate-200 px-2 py-0.5 font-medium text-slate-900">
              切り詰め済み (body_truncated)
            </span>
          )}
        </div>
      )}
      {body === "" ? (
        <p className="text-xs text-muted">(空の本文)</p>
      ) : (
        <TextBlock>{body}</TextBlock>
      )}
    </div>
  )
}
