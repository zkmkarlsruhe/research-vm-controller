import { useMemo } from "react";
import { Typography } from "@mantine/core";
import { marked } from "marked";

// Raw HTML in the markdown is escaped, not passed through: the autopsy kb docs quote
// artwork member paths verbatim, and an archive arrives from outside, so a crafted
// file name could otherwise close a code span and inject script into the session.
const escapeHtml = (s: string) =>
  s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
marked.use({ renderer: { html: ({ text }) => escapeHtml(text) } });

// Minimal markdown renderer for the drive's analysis deliverables (kb docs
// written by autopsy onto the drive).
export function Markdown({ text }: { text: string }) {
  const html = useMemo(() => marked.parse(text, { async: false }), [text]);
  return (
    <Typography>
      {/* biome-ignore lint/security/noDangerouslySetInnerHtml: marked output with raw
          HTML escaped by the renderer override above. */}
      <div dangerouslySetInnerHTML={{ __html: html }} />
    </Typography>
  );
}
