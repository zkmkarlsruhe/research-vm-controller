// In-guest agent heartbeat verdict from the instance view (`agent`): ok / slow /
// unreachable. "slow" = the agent answers, but late or after 1-2 missed pings; it is
// unreachable only after several misses in a row. Nothing shown while unknown.
import { Badge, Tooltip } from "@mantine/core";

import type { Instance } from "../model";

const AGENT: Record<string, { color: string; label: string; tip: string }> = {
  ok: {
    color: "teal",
    label: "agent ok",
    tip: "The in-guest agent answers the heartbeat.",
  },
  slow: {
    color: "yellow",
    label: "agent slow",
    tip: "The in-guest agent answers late or missed a ping; the work is usually busy.",
  },
  unreachable: {
    color: "red",
    label: "agent unreachable",
    tip: "The in-guest agent missed several pings in a row. The VM itself may still run.",
  },
};

export function AgentBadge({ inst }: { inst: Pick<Instance, "agent"> }) {
  const a = inst.agent ? AGENT[inst.agent] : undefined;
  if (!a) return null;
  return (
    <Tooltip label={a.tip}>
      <Badge variant="light" color={a.color}>
        {a.label}
      </Badge>
    </Tooltip>
  );
}
