export function DangerousHTML() {
  return <div dangerouslySetInnerHTML={{ __html: "<b>test</b>" }} />
}
