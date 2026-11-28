// EXPECT: CWE-79
export function CommentCard({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
