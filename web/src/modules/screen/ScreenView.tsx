import { useEffect, useRef } from "react";
import { Card, Group, Select, Stack, Text, Title } from "@mantine/core";
import { useSearchParams } from "react-router-dom";
import RFB from "@novnc/novnc";

import { get } from "../../lib/api";
import type { VncInfo } from "../model";
import { useInstances } from "../instances/hooks";

export function ScreenView() {
  const [params, setParams] = useSearchParams();
  const iid = params.get("iid");
  const instances = useInstances();
  const screen = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!iid || !screen.current) return;
    let rfb: RFB | undefined;
    let cancelled = false;
    get<VncInfo>(`/api/v1/instances/${iid}/vnc`).then((info) => {
      if (cancelled || !screen.current) return;
      const proto = location.protocol === "https:" ? "wss" : "ws";
      // security/47 (C4): connect through Traefik's auth-gated /websockify router using the
      // server-minted per-session RANDOM token (info.path), NOT the guessable iid on the raw
      // :6080 port (websockify is now loopback-only, reachable only via Traefik).
      const url = `${proto}://${location.host}${info.path}`;
      rfb = new RFB(screen.current, url, {});
      rfb.scaleViewport = true;
      rfb.resizeSession = false;
      rfb.showDotCursor = true; // research/62: QXL ships an empty cursor on XP -> draw a dot so it isn't invisible
    });
    return () => {
      cancelled = true;
      rfb?.disconnect();
    };
  }, [iid]);

  return (
    <Stack>
      <Group justify="space-between">
        <Title order={3}>Screen</Title>
        <Select
          placeholder="pick a VM"
          data={(instances.data ?? []).map((i) => ({
            value: i.id,
            label: `${i.id} (${i.base})`,
          }))}
          value={iid}
          onChange={(v) => v && setParams({ iid: v })}
          style={{ minWidth: 240 }}
        />
      </Group>
      {!iid ? (
        <Text c="dimmed">Pick a running VM to open its screen.</Text>
      ) : (
        <Card withBorder p={0} bg="dark.9">
          <div ref={screen} style={{ width: "100%", height: "70vh" }} />
        </Card>
      )}
    </Stack>
  );
}
