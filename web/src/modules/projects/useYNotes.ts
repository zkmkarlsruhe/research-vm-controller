import { useCallback, useEffect, useRef, useState } from "react";
import * as Y from "yjs";
import { readSyncMessage, writeSyncStep1, writeUpdate } from "y-protocols/sync";
import * as encoding from "lib0/encoding";
import * as decoding from "lib0/decoding";

// y-protocols message types (must match the server in rvmc/notes_sync.py).
const MSG_SYNC = 0;

export type NotesStatus = "connecting" | "connected" | "disconnected";

// A minimal Yjs <-> textarea binding over the project's notes WebSocket.
//
// Why a CRDT: two researchers editing the same project's notes at once must not
// clobber each other. Yjs merges concurrent edits character-wise; the server
// (rvmc/notes_sync.py) is the persistence + relay peer. We diff the textarea's
// value against the shared Y.Text on every change and apply only the delta, so a
// remote insert/delete and a local one converge instead of overwriting.
export function useYNotes(pid: string) {
  const [text, setTextState] = useState("");
  const [status, setStatus] = useState<NotesStatus>("connecting");
  const docRef = useRef<Y.Doc | null>(null);
  const ytextRef = useRef<Y.Text | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  // Guard so applying a *remote* update to the textarea doesn't loop back into a
  // local diff (and so a local diff doesn't fight the observer).
  const applyingRemote = useRef(false);

  useEffect(() => {
    if (!pid) return;
    const doc = new Y.Doc();
    const ytext = doc.getText("notes");
    docRef.current = doc;
    ytextRef.current = ytext;

    // Reflect any doc change (local or remote) into React state.
    const observer = () => {
      applyingRemote.current = true;
      setTextState(ytext.toString());
      applyingRemote.current = false;
    };
    ytext.observe(observer);

    // Send a local Yjs update to the server (and thus other peers).
    const onUpdate = (update: Uint8Array, origin: unknown) => {
      const ws = wsRef.current;
      if (origin === "remote" || !ws || ws.readyState !== WebSocket.OPEN)
        return;
      const enc = encoding.createEncoder();
      encoding.writeVarUint(enc, MSG_SYNC);
      writeUpdate(enc, update);
      ws.send(encoding.toUint8Array(enc));
    };
    doc.on("update", onUpdate);

    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(
      `${proto}://${location.host}/ws/projects/${pid}/notes`,
    );
    ws.binaryType = "arraybuffer";
    wsRef.current = ws;

    ws.onopen = () => {
      setStatus("connected");
      // SyncStep1: send our state vector so the server replies with what we lack.
      const enc = encoding.createEncoder();
      encoding.writeVarUint(enc, MSG_SYNC);
      writeSyncStep1(enc, doc);
      ws.send(encoding.toUint8Array(enc));
    };

    ws.onmessage = (ev: MessageEvent) => {
      const data = new Uint8Array(ev.data as ArrayBuffer);
      const dec = decoding.createDecoder(data);
      const msgType = decoding.readVarUint(dec);
      if (msgType !== MSG_SYNC) return; // awareness/presence not modelled here
      const enc = encoding.createEncoder();
      encoding.writeVarUint(enc, MSG_SYNC);
      // readSyncMessage applies the inbound step/update with origin "remote" and may
      // write a reply (e.g. SyncStep2) into enc.
      readSyncMessage(dec, enc, doc, "remote");
      if (encoding.length(enc) > 1) ws.send(encoding.toUint8Array(enc));
    };

    ws.onclose = () => setStatus("disconnected");
    ws.onerror = () => setStatus("disconnected");

    return () => {
      ytext.unobserve(observer);
      doc.off("update", onUpdate);
      try {
        ws.close();
      } catch {
        /* already closing */
      }
      doc.destroy();
      docRef.current = null;
      ytextRef.current = null;
      wsRef.current = null;
    };
  }, [pid]);

  // Apply a new full textarea value as a minimal CRDT delta (so concurrent remote
  // edits survive). Computes the common prefix/suffix and replaces only the middle.
  const setText = useCallback((next: string) => {
    const ytext = ytextRef.current;
    const doc = docRef.current;
    if (!ytext || !doc || applyingRemote.current) return;
    const cur = ytext.toString();
    if (cur === next) return;
    let start = 0;
    const maxStart = Math.min(cur.length, next.length);
    while (start < maxStart && cur[start] === next[start]) start++;
    let endCur = cur.length;
    let endNext = next.length;
    while (
      endCur > start &&
      endNext > start &&
      cur[endCur - 1] === next[endNext - 1]
    ) {
      endCur--;
      endNext--;
    }
    doc.transact(() => {
      const removeLen = endCur - start;
      if (removeLen > 0) ytext.delete(start, removeLen);
      const insert = next.slice(start, endNext);
      if (insert) ytext.insert(start, insert);
    });
  }, []);

  return { text, setText, status };
}
