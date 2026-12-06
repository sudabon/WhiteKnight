import type { RenderedRequest } from "@/api/types"
import { BodyView } from "@/components/BodyView"

export function DryRunRequestList({ requests }: { requests: RenderedRequest[] }) {
  return (
    <ol className="grid gap-3">
      {requests.map((req, index) => (
        <li key={index} className="grid gap-2 rounded-md border border-border bg-background p-3 text-xs">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="font-semibold">#{index + 1}</span>
            <span className="rounded bg-card px-2 py-0.5 font-mono font-semibold">{req.method}</span>
            <code className="break-all">{req.url}</code>
            <span className="rounded bg-card px-2 py-0.5 text-muted">auth_ctx: {req.auth_ctx}</span>
          </div>
          {req.note && <p className="whitespace-pre-wrap break-words text-muted">{req.note}</p>}
          {req.headers.length > 0 && (
            <div className="grid gap-1">
              <p className="font-medium text-muted">ヘッダ</p>
              <ul className="grid gap-1 font-mono">
                {req.headers.map((header, hIdx) => (
                  <li
                    key={hIdx}
                    className={
                      header.placeholder
                        ? "flex flex-wrap items-center gap-2 rounded bg-amber-50 px-2 py-1 text-amber-950"
                        : "break-all"
                    }
                  >
                    <code className="break-all">{header.name}: {header.value}</code>
                    {header.placeholder && (
                      <span className="rounded bg-amber-200 px-1.5 py-0.5 text-[11px] font-sans font-medium">
                        プレースホルダ（実値ではありません）
                      </span>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <div className="grid gap-1">
            <p className="font-medium text-muted">本文</p>
            <BodyView body={req.body} encoding={req.body_encoding} />
          </div>
        </li>
      ))}
    </ol>
  )
}
