import { useEffect, useRef, useState } from "react";
import {
  ActionIcon,
  Alert,
  Card,
  Group,
  Loader,
  ScrollArea,
  Select,
  Stack,
  Text,
  Textarea,
  Tooltip,
} from "@mantine/core";
import { IconPlus, IconRobot, IconSend } from "@tabler/icons-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { get, post } from "../../lib/api";
import { publishChatThread } from "../../lib/breadcrumbs"; // "Report a problem" (research/35 v1)
import type {
  ChatDetail,
  ChatMessage,
  ChatModel,
  ChatSummary,
  ChatTurnReply,
  NewChatReply,
} from "../model";

/**
 * AI chat docked beside the VM screen (research/16 Option 2 + research/27 persistence).
 * Talks to the SHARED OWUI server-side via the controller, scoped to the project's MCP
 * tools so the agent can drive THIS VM — run AS the real user (per-user OWUI key) so its
 * tool calls reach /mcp with the right identity. Each conversation is a REAL OWUI chat
 * object: the panel can start a New chat, load/continue older chats, and every turn is
 * persisted server-side (and is openable in OWUI itself). Stays SIMPLE — not an OWUI embed.
 * When OWUI is unconfigured (empty model list) it degrades to a clear notice.
 */
export function ChatPanel({
  pid,
  iid,
  height = "58vh",
}: {
  pid: string;
  iid?: string;
  height?: string | number;
}) {
  const qc = useQueryClient();
  const [model, setModel] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [thread, setThread] = useState<ChatMessage[]>([]);
  const [chatId, setChatId] = useState<string | null>(null);
  const viewport = useRef<HTMLDivElement>(null);

  const models = useQuery({
    queryKey: ["chat-models", pid],
    queryFn: () => get<ChatModel[]>(`/api/v1/projects/${pid}/chat/models`),
    staleTime: 60_000,
  });
  const configured = (models.data?.length ?? 0) > 0;

  const chats = useQuery({
    queryKey: ["chats", pid],
    queryFn: () => get<ChatSummary[]>(`/api/v1/projects/${pid}/chats`),
    enabled: configured,
    staleTime: 10_000,
  });

  const refreshChats = () => qc.invalidateQueries({ queryKey: ["chats", pid] });

  // create a chat lazily, returning its id (used by submit + the New-chat button)
  const ensureChat = async (): Promise<string> => {
    if (chatId) return chatId;
    const r = await post<NewChatReply>(`/api/v1/projects/${pid}/chats`, {
      model: model ?? "",
      instance_id: iid ?? "",
    });
    setChatId(r.id);
    refreshChats();
    return r.id;
  };

  const newChat = () => {
    setChatId(null);
    setThread([]);
    setDraft("");
  };

  const loadChat = async (cid: string | null) => {
    if (!cid) return newChat();
    setChatId(cid);
    setDraft("");
    try {
      const r = await get<ChatDetail>(`/api/v1/projects/${pid}/chats/${cid}`);
      setThread(r.messages ?? []);
    } catch {
      setThread([]);
    }
  };

  const send = useMutation({
    mutationFn: async (content: string) => {
      const cid = await ensureChat();
      return post<ChatTurnReply>(
        `/api/v1/projects/${pid}/chats/${cid}/message`,
        {
          content,
          model: model ?? "",
          instance_id: iid ?? "",
        },
      );
    },
    onSuccess: (r) => {
      setThread((t) => [...t, { role: "assistant", content: r.reply }]);
      refreshChats(); // title/updated_at may have changed
    },
    onError: (e: any) =>
      setThread((t) => [
        ...t,
        {
          role: "assistant",
          content: `(error: ${e?.response?.data?.detail ?? String(e)})`,
        },
      ]),
  });

  useEffect(() => {
    viewport.current?.scrollTo({
      top: viewport.current.scrollHeight,
      behavior: "smooth",
    });
  }, [thread, send.isPending]);

  // publish the current transcript so a bug report can capture this panel's chat
  // (incl. "(OWUI error …)" / "(error …)" replies) without prop-drilling.
  useEffect(() => {
    publishChatThread(thread);
  }, [thread]);

  const submit = () => {
    const text = draft.trim();
    if (!text || send.isPending) return;
    setThread((t) => [...t, { role: "user", content: text }]);
    setDraft("");
    send.mutate(text);
  };

  const modelData = (models.data ?? []).map((m) => ({
    value: m.id,
    label: m.name ?? m.id,
  }));
  const chatData = (chats.data ?? []).map((ch) => ({
    value: ch.id,
    label: ch.title || "(untitled)",
  }));

  return (
    <Card
      withBorder
      p={0}
      style={{ display: "flex", flexDirection: "column", height }}
    >
      <Group justify="space-between" p="xs" bg="dark.6" wrap="nowrap">
        <Group gap={6} wrap="nowrap">
          <IconRobot size={16} />
          <Text size="sm" fw={600}>
            AI assistant
          </Text>
        </Group>
        {configured && (
          <Group gap={6} wrap="nowrap">
            <Select
              size="xs"
              w={150}
              placeholder="older chats"
              data={chatData}
              value={chatId}
              onChange={loadChat}
              searchable
              clearable
              nothingFoundMessage="no chats yet"
            />
            <Tooltip label="New chat">
              <ActionIcon
                size="md"
                variant="default"
                aria-label="new chat"
                onClick={newChat}
              >
                <IconPlus size={16} />
              </ActionIcon>
            </Tooltip>
            <Select
              size="xs"
              w={150}
              placeholder="model (default)"
              data={modelData}
              value={model}
              onChange={setModel}
              searchable
              clearable
              nothingFoundMessage="no models"
            />
          </Group>
        )}
      </Group>

      <ScrollArea style={{ flex: 1 }} viewportRef={viewport} p="sm">
        {models.isLoading ? (
          <Loader size="sm" />
        ) : !configured ? (
          <Alert color="gray" variant="light" title="AI not configured">
            The AI assistant isn't available yet — OWUI is not connected. Ask an
            admin to deploy OWUI and set <code>owui_url</code>.
          </Alert>
        ) : thread.length === 0 ? (
          <Text size="sm" c="dimmed">
            Ask the assistant to inspect or operate this VM — it can see the
            screen, send keys, power-cycle, snapshot, capture traffic, and run
            guest commands (within your access). Conversations are saved and
            openable in OpenWebUI.
          </Text>
        ) : (
          <Stack gap="xs">
            {thread.map((m, i) => (
              <Bubble key={i} role={m.role} content={m.content} />
            ))}
            {send.isPending && (
              <Group gap={6}>
                <Loader size="xs" />
                <Text size="xs" c="dimmed">
                  thinking…
                </Text>
              </Group>
            )}
          </Stack>
        )}
      </ScrollArea>

      <Group gap="xs" p="xs" bg="dark.6" align="flex-end" wrap="nowrap">
        <Textarea
          style={{ flex: 1 }}
          autosize
          minRows={1}
          maxRows={5}
          size="sm"
          placeholder={configured ? "Ask about this VM…" : "AI not configured"}
          value={draft}
          disabled={!configured || send.isPending}
          onChange={(e) => setDraft(e.currentTarget.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              submit();
            }
          }}
        />
        <ActionIcon
          size="lg"
          variant="filled"
          aria-label="send"
          disabled={!configured || !draft.trim()}
          loading={send.isPending}
          onClick={submit}
        >
          <IconSend size={16} />
        </ActionIcon>
      </Group>
    </Card>
  );
}

function Bubble({ role, content }: { role: string; content: string }) {
  const mine = role === "user";
  return (
    <Card
      withBorder={!mine}
      padding="xs"
      radius="md"
      bg={mine ? "blue.8" : "dark.5"}
      style={{ alignSelf: mine ? "flex-end" : "flex-start", maxWidth: "85%" }}
    >
      <Text size="sm" style={{ whiteSpace: "pre-wrap" }}>
        {content}
      </Text>
    </Card>
  );
}
