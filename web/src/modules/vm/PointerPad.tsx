// === pointer pad ===
// Relative cursor control for guests whose noVNC mouse is unusable — notably Mac OS 9,
// where QEMU's usb-mouse is *relative* and noVNC's absolute positions desync (the cursor
// drifts / can't reach buttons). This drives the controller's QMP `input-send-event`
// (POST /instances/{iid}/input) with relative deltas + clicks, which is deterministic and
// offset-immune. Three ways to drive it: a drag-trackpad, arrow buttons, and — with the
// "Catch input" checkbox on — the physical keyboard (arrows = move, keys = click).
import { useEffect, useRef, useState } from "react";
import {
  Button,
  Card,
  Checkbox,
  Group,
  NumberInput,
  Stack,
  Text,
  Title,
} from "@mantine/core";

import { post } from "../../lib/api";

export function PointerPad({ iid }: { iid: string }) {
  const [step, setStep] = useState(20); // px per arrow-key / arrow-button nudge
  const [catchInput, setCatchInput] = useState(false);

  const send = (body: { dx?: number; dy?: number; click?: string }) =>
    post(`/api/v1/instances/${iid}/input`, body).catch(() => {});

  // --- drag-trackpad: accumulate relative movement, flush throttled -----------
  const accum = useRef({ dx: 0, dy: 0 });
  const timer = useRef<number | null>(null);
  const dragging = useRef(false);
  const flush = () => {
    const { dx, dy } = accum.current;
    if (dx || dy) {
      send({ dx: Math.round(dx), dy: Math.round(dy) });
      accum.current = { dx: 0, dy: 0 };
    }
  };
  const queue = (dx: number, dy: number) => {
    accum.current.dx += dx;
    accum.current.dy += dy;
    if (timer.current == null)
      timer.current = window.setTimeout(() => {
        timer.current = null;
        flush();
      }, 40);
  };
  const onDown = (e: React.PointerEvent) => {
    dragging.current = true;
    (e.target as HTMLElement).setPointerCapture(e.pointerId);
  };
  const onMove = (e: React.PointerEvent) => {
    if (dragging.current) queue(e.movementX, e.movementY);
  };
  const onUp = () => {
    dragging.current = false;
    flush();
  };

  // --- keyboard nav (only when "Catch input" is on) --------------------------
  // Captured at window level with preventDefault so the keys move the cursor instead
  // of scrolling the page or being forwarded to the guest by noVNC.
  useEffect(() => {
    if (!catchInput) return;
    const onKey = (e: KeyboardEvent) => {
      let ok = true;
      switch (e.key) {
        case "ArrowUp":
          send({ dy: -step });
          break;
        case "ArrowDown":
          send({ dy: step });
          break;
        case "ArrowLeft":
          send({ dx: -step });
          break;
        case "ArrowRight":
          send({ dx: step });
          break;
        case " ":
        case "Enter":
        case "z":
        case "Z":
          send({ click: "left" });
          break;
        case "x":
        case "X":
          send({ click: "right" });
          break;
        case "d":
        case "D":
          send({ click: "double" });
          break;
        default:
          ok = false;
      }
      if (ok) {
        e.preventDefault();
        e.stopPropagation();
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [catchInput, step, iid]);

  const Dir = ({
    label,
    dx,
    dy,
  }: {
    label: string;
    dx: number;
    dy: number;
  }) => (
    <Button
      size="xs"
      variant="default"
      w={36}
      onClick={() => send({ dx: dx * step, dy: dy * step })}
    >
      {label}
    </Button>
  );

  return (
    <Card withBorder>
      <Group justify="space-between" mb="xs">
        <Title order={6}>
          Pointer pad{" "}
          <Text span size="xs" c="dimmed">
            — relative cursor control for stubborn mice (e.g. Mac OS 9)
          </Text>
        </Title>
        <Checkbox
          size="xs"
          label="Catch input (keyboard nav)"
          checked={catchInput}
          onChange={(e) => setCatchInput(e.currentTarget.checked)}
        />
      </Group>

      <Group align="flex-start" gap="xl">
        <div
          onPointerDown={onDown}
          onPointerMove={onMove}
          onPointerUp={onUp}
          onPointerLeave={onUp}
          style={{
            width: 190,
            height: 120,
            border: "1px dashed var(--mantine-color-gray-5)",
            borderRadius: 8,
            cursor: "crosshair",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            userSelect: "none",
            touchAction: "none",
          }}
        >
          <Text size="xs" c="dimmed">
            drag here to move the cursor
          </Text>
        </div>

        <Stack gap={4} align="center">
          <Dir label="↑" dx={0} dy={-1} />
          <Group gap={4}>
            <Dir label="←" dx={-1} dy={0} />
            <Dir label="→" dx={1} dy={0} />
          </Group>
          <Dir label="↓" dx={0} dy={1} />
        </Stack>

        <Stack gap={6}>
          <Button size="xs" onClick={() => send({ click: "left" })}>
            Left click
          </Button>
          <Button
            size="xs"
            variant="light"
            onClick={() => send({ click: "double" })}
          >
            Double-click
          </Button>
          <Button
            size="xs"
            variant="default"
            onClick={() => send({ click: "right" })}
          >
            Right click
          </Button>
          <NumberInput
            size="xs"
            w={92}
            label="step px"
            min={1}
            max={200}
            step={5}
            value={step}
            onChange={(v) => setStep(typeof v === "number" ? v : 20)}
          />
        </Stack>
      </Group>

      {catchInput && (
        <Text size="xs" c="dimmed" mt="xs">
          Keyboard captured: <b>arrows</b> = move · <b>Space/Z</b> = click ·{" "}
          <b>X</b> = right-click · <b>D</b> = double-click
        </Text>
      )}
    </Card>
  );
}
