"""OWUI chat-CRUD client — persist the app's chat panel as real OWUI chats (research/27).

OWUI's `POST /api/chat/completions` is OpenAI-compatible and **stateless wrt the chat row**
(it runs the model + MCP tool loop but does NOT append turns to a chat object). So the
controller is the client that owns the chat object: per user turn we run the completion
(via `agent_chat`) and then read-modify-write the OWUI chat JSON so the conversation
persists and shows up in OWUI itself.

Everything here authenticates with the **per-user OWUI key** (rvmc.owui.OwuiKeys) so the
chat is owned by the real user and OWUI forwards that user to /mcp (the svc-403 fix). All
endpoint shapes were proven live against OWUI 0.9.6 (research/27 §B).

Chats are tagged `proj-<pid>` for the per-project selector (tags are per-user in OWUI, so
each user only ever sees their own).
"""

from __future__ import annotations

import contextlib
import time
import uuid

import httpx


def _tag(pid: str) -> str:
    return f"proj-{pid}"


class OwuiChats:
    def __init__(self, config) -> None:
        self.cfg = config

    @property
    def base(self) -> str:
        return (self.cfg.owui_url or "").rstrip("/")

    def _h(self, key: str) -> dict:
        return {"Content-Type": "application/json", "Authorization": f"Bearer {key}"}

    def _client(self) -> httpx.Client:
        return httpx.Client(timeout=30)

    # --- CRUD ---------------------------------------------------------------
    def new_chat(self, key: str, pid: str, title: str, model: str) -> dict:
        """Create an empty chat owned by the key's user, tag it proj-<pid>.
        Returns {id, title}."""
        chat = {
            "title": title or "New chat",
            "models": [model] if model else [],
            "messages": [],
            "history": {"currentId": None, "messages": {}},
            "files": [],
            "tags": [],
            "timestamp": int(time.time() * 1000),
        }
        with self._client() as c:
            r = c.post(f"{self.base}/api/v1/chats/new", headers=self._h(key), json={"chat": chat})
            r.raise_for_status()
            row = r.json()
            cid = row["id"]
            # tag for the per-project selector (best-effort)
            with contextlib.suppress(Exception):
                c.post(
                    f"{self.base}/api/v1/chats/{cid}/tags",
                    headers=self._h(key),
                    json={"name": _tag(pid)},
                )
        return {"id": cid, "title": row.get("title", title)}

    def list_chats(self, key: str, pid: str) -> list[dict]:
        """List this user's chats for the project (filtered by the proj-<pid> tag),
        newest first. Returns [{id, title, updated_at}]."""
        with self._client() as c:
            r = c.post(
                f"{self.base}/api/v1/chats/tags", headers=self._h(key), json={"name": _tag(pid)}
            )
            r.raise_for_status()
            rows = r.json() or []
        return [
            {"id": x["id"], "title": x.get("title", ""), "updated_at": x.get("updated_at")}
            for x in rows
        ]

    def get_chat(self, key: str, cid: str) -> dict:
        """Full chat row (incl. the `chat` JSON blob)."""
        with self._client() as c:
            r = c.get(f"{self.base}/api/v1/chats/{cid}", headers=self._h(key))
            r.raise_for_status()
            return r.json()

    def delete_chat(self, key: str, cid: str) -> bool:
        with self._client() as c:
            r = c.delete(f"{self.base}/api/v1/chats/{cid}", headers=self._h(key))
            r.raise_for_status()
            return bool(r.json())

    # --- the read-modify-write that makes a turn persist --------------------
    def append_turn(
        self, key: str, cid: str, user_content: str, assistant_content: str, model: str
    ) -> dict:
        """Fetch the chat, append the user+assistant turn to BOTH the history tree
        (history.messages + currentId) and the flat messages[] view (OWUI-native;
        research/27 §A), title it from the first user message, then full-replace the
        chat blob via POST /chats/{id}. Returns the updated row."""
        row = self.get_chat(key, cid)
        chat = row.get("chat") or {}
        chat.setdefault("models", [model] if model else [])
        hist = chat.setdefault("history", {"currentId": None, "messages": {}})
        msgs = hist.setdefault("messages", {})
        flat = chat.setdefault("messages", [])
        now = int(time.time())

        parent = hist.get("currentId")
        uid = str(uuid.uuid4())
        aid = str(uuid.uuid4())
        u_node = {
            "id": uid,
            "parentId": parent,
            "childrenIds": [aid],
            "role": "user",
            "content": user_content,
            "timestamp": now,
        }
        a_node = {
            "id": aid,
            "parentId": uid,
            "childrenIds": [],
            "role": "assistant",
            "content": assistant_content,
            "timestamp": now,
            "model": model,
            "done": True,
        }
        if parent and parent in msgs:
            msgs[parent].setdefault("childrenIds", []).append(uid)
        msgs[uid] = u_node
        msgs[aid] = a_node
        hist["currentId"] = aid
        flat.append({"role": "user", "content": user_content, "timestamp": now})
        flat.append(
            {"role": "assistant", "content": assistant_content, "timestamp": now, "model": model}
        )

        if not (chat.get("title") and chat["title"] != "New chat"):
            chat["title"] = (user_content or "New chat")[:60]
        chat["timestamp"] = int(time.time() * 1000)

        with self._client() as c:
            r = c.post(f"{self.base}/api/v1/chats/{cid}", headers=self._h(key), json={"chat": chat})
            r.raise_for_status()
            return r.json()

    @staticmethod
    def thread_from_chat(row: dict) -> list[dict]:
        """Hydrate a flat [{role, content}] thread from a chat row (the panel's view).
        Prefer the flat messages[]; fall back to walking the history tree."""
        chat = row.get("chat") or {}
        flat = chat.get("messages") or []
        if flat:
            return [
                {"role": m.get("role", "assistant"), "content": m.get("content", "")}
                for m in flat
                if m.get("role") in ("user", "assistant")
            ]
        hist = chat.get("history") or {}
        msgs = hist.get("messages") or {}
        out: list[dict] = []
        cur = hist.get("currentId")
        chain = []
        while cur and cur in msgs:
            chain.append(msgs[cur])
            cur = msgs[cur].get("parentId")
        for n in reversed(chain):
            if n.get("role") in ("user", "assistant"):
                out.append({"role": n["role"], "content": n.get("content", "")})
        return out
