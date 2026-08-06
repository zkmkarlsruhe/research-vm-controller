import { useMemo } from "react";
import { Typography } from "@mantine/core";
import { marked } from "marked";

// Minimal markdown renderer for the drive's OWN analysis deliverables (kb docs
// written by autopsy onto the drive — same trust domain as the app itself).
export function Markdown({ text }: { text: string }) {
  const html = useMemo(() => marked.parse(text, { async: false }), [text]);
  return (
    <Typography>
      {/* biome-ignore lint/security/noDangerouslySetInnerHtml: rendering our OWN autopsy
          kb markdown (same trust domain as the app) — see the note above. */}
      <div dangerouslySetInnerHTML={{ __html: html }} />
    </Typography>
  );
}
