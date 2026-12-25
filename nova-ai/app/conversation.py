import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from app.config import get_settings


class ConversationStore:
    def __init__(self, db_path: Optional[str] = None) -> None:
        self.db_path = db_path or get_settings().conversation_db_path
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        return c

    def _init_db(self) -> None:
        with self._conn() as c:
            c.execute("""
                CREATE TABLE IF NOT EXISTS conversations (
                    id TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    title TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            c.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tool_activities TEXT DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE
                )
            """)

    def create_conversation(self, username: str, first_message: str) -> str:
        cid = f"CONV-{uuid.uuid4().hex[:10].upper()}"
        now = datetime.now(timezone.utc).isoformat()
        title = (first_message.strip()[:60] + ("..." if len(first_message.strip()) > 60 else "")) or "New Conversation"
        with self._conn() as c:
            c.execute(
                "INSERT INTO conversations (id, username, title, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                (cid, username, title, now, now),
            )
        return cid

    def add_message(self, conversation_id: str, role: str, content: str, tool_activities: Optional[List[Dict[str, Any]]] = None) -> None:
        now = datetime.now(timezone.utc).isoformat()
        acts_json = json.dumps(tool_activities or [], ensure_ascii=False)
        with self._conn() as c:
            c.execute(
                "INSERT INTO messages (conversation_id, role, content, tool_activities, created_at) VALUES (?, ?, ?, ?, ?)",
                (conversation_id, role, content, acts_json, now),
            )
            c.execute("UPDATE conversations SET updated_at = ? WHERE id = ?", (now, conversation_id))

    def list_conversations(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT id, username, title, created_at, updated_at FROM conversations ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_conversation(self, conversation_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as c:
            row = c.execute(
                "SELECT id, username, title, created_at, updated_at FROM conversations WHERE id = ?",
                (conversation_id,),
            ).fetchone()
            if not row:
                return None
            msgs = c.execute(
                "SELECT role, content, tool_activities, created_at FROM messages WHERE conversation_id = ? ORDER BY id ASC",
                (conversation_id,),
            ).fetchall()
            out = dict(row)
            out["messages"] = [
                {
                    "role": m["role"],
                    "content": m["content"],
                    "tool_activities": json.loads(m["tool_activities"] or "[]"),
                    "created_at": m["created_at"],
                }
                for m in msgs
            ]
            return out

    def delete_conversation(self, conversation_id: str) -> bool:
        with self._conn() as c:
            c.execute("DELETE FROM messages WHERE conversation_id = ?", (conversation_id,))
            cur = c.execute("DELETE FROM conversations WHERE id = ?", (conversation_id,))
            return cur.rowcount > 0


_store: Optional[ConversationStore] = None


def get_conversation_store() -> ConversationStore:
    global _store
    if _store is None:
        _store = ConversationStore()
    return _store
