import type { CSSProperties } from "react";

/**
 * Research VM Controller mark.
 *
 * A minimal, monochrome glyph: a rounded display/screen frame (the virtual
 * machine surface) carrying a centred power/run dot, set on a small base — a
 * quiet nod to a preserved, running born-digital artwork. Drawn with
 * `currentColor` so it inherits the Mantine text colour and adapts to the
 * light/dark theme automatically.
 */
export function Logo({
  size = 28,
  style,
}: {
  size?: number;
  style?: CSSProperties;
}) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      role="img"
      aria-label="Research VM Controller"
      style={style}
    >
      {/* screen / VM surface */}
      <rect
        x="3.5"
        y="5"
        width="25"
        height="17"
        rx="3"
        stroke="currentColor"
        strokeWidth="2"
      />
      {/* run / power indicator */}
      <circle cx="16" cy="13.5" r="3.4" stroke="currentColor" strokeWidth="2" />
      <line
        x1="16"
        y1="9.6"
        x2="16"
        y2="13.5"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
      />
      {/* stand / base — the conservation pedestal */}
      <line
        x1="16"
        y1="22"
        x2="16"
        y2="25.5"
        stroke="currentColor"
        strokeWidth="2"
      />
      <line
        x1="10.5"
        y1="26.5"
        x2="21.5"
        y2="26.5"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
      />
    </svg>
  );
}
