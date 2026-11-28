"""黑板存储层（SQLite）。

文档里有一条硬约束：

    「调度器不直接连接数据库，统一走 HTTP 接口，未来更换存储层不影响调度器代码。」

落地方式：调度器的业务代码只依赖本模块暴露的 BlackboardStore 接口；
Worker 连这个接口都看不到，只能通过 scheduler 的 HTTP API 访问。

想换 Postgres？再写一个同名接口的实现即可，scheduler/api.py 一行不用改。
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from .models import Fact, FactStatus, Hint, Intent, IntentStatus, now

_SCHEMA = """
CREATE TABLE IF NOT EXISTS facts (
    id          TEXT PRIMARY KEY,
    category    TEXT NOT NULL,
    status      TEXT NOT NULL,
    severity    TEXT NOT NULL,
    dedupe_key  TEXT NOT NULL DEFAULT '',
    chain_id    TEXT NOT NULL DEFAULT '',
    author      TEXT NOT NULL DEFAULT '',
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    payload     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS intents (
    id          TEXT PRIMARY KEY,
    status      TEXT NOT NULL,
    owner       TEXT NOT NULL DEFAULT '',
    lease_until REAL NOT NULL DEFAULT 0,
    dedupe_key  TEXT NOT NULL DEFAULT '',
    chain_id    TEXT NOT NULL DEFAULT '',
    dimension   TEXT NOT NULL DEFAULT '',
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    payload     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hints (
    id         TEXT PRIMARY KEY,
    kind       TEXT NOT NULL DEFAULT 'steer',
    consumed   INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    payload    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     REAL NOT NULL,
    kind   TEXT NOT NULL,
    actor  TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_facts_category ON facts(category);
CREATE INDEX IF NOT EXISTS idx_facts_status   ON facts(status);
CREATE INDEX IF NOT EXISTS idx_facts_dedupe   ON facts(dedupe_key);
CREATE INDEX IF NOT EXISTS idx_intents_status ON intents(status);
CREATE INDEX IF NOT EXISTS idx_intents_lease  ON intents(lease_until);
CREATE INDEX IF NOT EXISTS idx_hints_consumed ON hints(consumed);
"""


class BlackboardStore:
    """单写者存储。只有 scheduler 进程持有它的实例。"""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---- Fact ----------------------------------------------------------
    def add_fact(self, fact: Fact) -> Fact:
        """按 dedupe_key 幂等写入；现象可以被后续验证升级成漏洞。"""
        with self._lock:
            fact.dedupe_key = fact.dedupe_key or fact.computed_dedupe()
            row = self._conn.execute(
                "SELECT payload FROM facts WHERE dedupe_key = ? AND dedupe_key <> ''",
                (fact.dedupe_key,),
            ).fetchone()
            if row is not None:
                existing = Fact.model_validate_json(row["payload"])
                if (
                    existing.status is FactStatus.VULNERABILITY
                    or fact.status is not FactStatus.VULNERABILITY
                ):
                    return existing
                # 现象 -> 漏洞：原地升级，保留原 id 与创建时间
                fact.id = existing.id
                fact.created_at = existing.created_at
                self._save_fact(fact)
                return fact

            self._save_fact(fact)
            return fact

    def _save_fact(self, fact: Fact) -> None:
        self._conn.execute(
            """
            INSERT INTO facts (id, category, status, severity, dedupe_key,
                               chain_id, author, created_at, updated_at, payload)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                category=excluded.category,
                status=excluded.status,
                severity=excluded.severity,
                dedupe_key=excluded.dedupe_key,
                chain_id=excluded.chain_id,
                author=excluded.author,
                updated_at=excluded.updated_at,
                payload=excluded.payload
            """,
            (
                fact.id,
                fact.category.value,
                fact.status.value,
                fact.severity.value,
                fact.dedupe_key,
                fact.chain_id,
                fact.author,
                fact.created_at,
                fact.updated_at,
                fact.model_dump_json(),
            ),
        )
        self._conn.commit()

    def update_fact(self, fact: Fact) -> Fact:
        with self._lock:
            fact.updated_at = now()
            self._save_fact(fact)
            return fact

    def get_fact(self, fact_id: str) -> Fact | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM facts WHERE id = ?", (fact_id,)
            ).fetchone()
        return Fact.model_validate_json(row["payload"]) if row else None

    def list_facts(
        self,
        status: FactStatus | None = None,
        category=None,
        limit: int = 500,
    ) -> list[Fact]:
        sql = "SELECT payload FROM facts"
        clauses: list[str] = []
        args: list[object] = []
        if status is not None:
            clauses.append("status = ?")
            args.append(status.value)
        if category is not None:
            clauses.append("category = ?")
            args.append(getattr(category, "value", category))
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at ASC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [Fact.model_validate_json(row["payload"]) for row in rows]

    # ---- Intent --------------------------------------------------------
    def add_intent(self, intent: Intent) -> Intent:
        """去重粒度是「动作 + 维度」。

        同一动作可以同时属于两个维度（比如 /search?q= 既是入口也是前端注入面），
        但同一维度里绝不重复投放；done 过的方向也不会再冒出来。
        只有 failed / dropped 允许重试。
        """
        with self._lock:
            key = intent.action.key
            rows = self._conn.execute(
                "SELECT payload FROM intents "
                "WHERE dedupe_key = ? AND status IN ('open', 'claimed', 'done')",
                (key,),
            ).fetchall()
            for row in rows:
                existing = Intent.model_validate_json(row["payload"])
                if existing.dimension == intent.dimension:
                    return existing
            self._save_intent(intent)
            return intent

    def find_intent_by_key(self, key: str) -> Intent | None:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM intents WHERE status IN ('open', 'claimed')"
            ).fetchall()
        for row in rows:
            intent = Intent.model_validate_json(row["payload"])
            if intent.action.key == key:
                return intent
        return None

    def _save_intent(self, intent: Intent) -> None:
        self._conn.execute(
            """
            INSERT INTO intents (id, status, owner, lease_until, dedupe_key,
                                 chain_id, dimension, created_at, updated_at, payload)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                status=excluded.status,
                owner=excluded.owner,
                lease_until=excluded.lease_until,
                dedupe_key=excluded.dedupe_key,
                chain_id=excluded.chain_id,
                dimension=excluded.dimension,
                updated_at=excluded.updated_at,
                payload=excluded.payload
            """,
            (
                intent.id,
                intent.status.value,
                intent.owner,
                intent.lease_until,
                intent.action.key,
                intent.chain_id,
                intent.dimension,
                intent.created_at,
                intent.updated_at,
                intent.model_dump_json(),
            ),
        )
        self._conn.commit()

    def get_intent(self, intent_id: str) -> Intent | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM intents WHERE id = ?", (intent_id,)
            ).fetchone()
        return Intent.model_validate_json(row["payload"]) if row else None

    def list_intents(
        self, status: IntentStatus | None = None, limit: int = 500
    ) -> list[Intent]:
        sql = "SELECT payload FROM intents"
        args: list[object] = []
        if status is not None:
            sql += " WHERE status = ?"
            args.append(status.value)
        sql += " ORDER BY created_at ASC LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self._conn.execute(sql, args).fetchall()
        return [Intent.model_validate_json(row["payload"]) for row in rows]

    def claim_intent(
        self, intent_id: str, owner: str, lease_seconds: int
    ) -> Intent | None:
        """认领成功返回 Intent；已被别人占用返回 None。

        过期未续租的租约允许被抢占，这就是文档里的「超时则释放」。
        """
        with self._lock:
            intent = self.get_intent(intent_id)
            if intent is None:
                return None
            current = now()
            claimable = intent.status is IntentStatus.OPEN or (
                intent.status is IntentStatus.CLAIMED
                and intent.lease_until < current
            )
            if not claimable:
                return None
            intent.status = IntentStatus.CLAIMED
            intent.owner = owner
            intent.lease_until = current + lease_seconds
            intent.heartbeat_at = current
            intent.attempts += 1
            intent.updated_at = current
            self._save_intent(intent)
            return intent

    def heartbeat_intent(
        self, intent_id: str, owner: str, lease_seconds: int
    ) -> bool:
        with self._lock:
            intent = self.get_intent(intent_id)
            if (
                intent is None
                or intent.status is not IntentStatus.CLAIMED
                or intent.owner != owner
            ):
                return False
            intent.lease_until = now() + lease_seconds
            intent.heartbeat_at = now()
            intent.updated_at = now()
            self._save_intent(intent)
            return True

    def finish_intent(
        self,
        intent_id: str,
        status: IntentStatus,
        note: str = "",
        fact_ids: list[str] | None = None,
    ) -> Intent | None:
        with self._lock:
            intent = self.get_intent(intent_id)
            if intent is None:
                return None
            intent.status = status
            intent.result_note = note
            intent.result_facts = fact_ids or []
            intent.updated_at = now()
            self._save_intent(intent)
            return intent

    def release_expired(self) -> list[str]:
        """把租约过期的认领打回 open，让其他 Worker 可以接手。"""
        released: list[str] = []
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM intents WHERE status = 'claimed' AND lease_until < ?",
                (now(),),
            ).fetchall()
            for row in rows:
                intent = Intent.model_validate_json(row["payload"])
                intent.status = IntentStatus.OPEN
                intent.owner = ""
                intent.lease_until = 0.0
                intent.updated_at = now()
                self._save_intent(intent)
                released.append(intent.id)
        return released

    # ---- Hint ----------------------------------------------------------
    def add_hint(self, hint: Hint) -> Hint:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO hints (id, kind, consumed, created_at, payload) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    hint.id,
                    hint.kind,
                    int(hint.consumed),
                    hint.created_at,
                    hint.model_dump_json(),
                ),
            )
            self._conn.commit()
            return hint

    def list_hints(self, unconsumed_only: bool = False) -> list[Hint]:
        sql = "SELECT payload FROM hints"
        if unconsumed_only:
            sql += " WHERE consumed = 0"
        sql += " ORDER BY created_at ASC"
        with self._lock:
            rows = self._conn.execute(sql).fetchall()
        return [Hint.model_validate_json(row["payload"]) for row in rows]

    def consume_hint(self, hint_id: str, actor: str) -> Hint | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM hints WHERE id = ?", (hint_id,)
            ).fetchone()
            if row is None:
                return None
            hint = Hint.model_validate_json(row["payload"])
            hint.consumed = True
            hint.consumed_by = actor
            hint.consumed_at = now()
            self._conn.execute(
                "UPDATE hints SET consumed = 1, payload = ? WHERE id = ?",
                (hint.model_dump_json(), hint_id),
            )
            self._conn.commit()
            return hint

    # ---- 事件 / 汇总 ---------------------------------------------------
    def log_event(self, kind: str, actor: str, detail: dict | None = None) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO events (ts, kind, actor, detail) VALUES (?, ?, ?, ?)",
                (now(), kind, actor, json.dumps(detail or {}, ensure_ascii=False)),
            )
            self._conn.commit()

    def list_events(self, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, kind, actor, detail FROM events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "ts": row["ts"],
                "kind": row["kind"],
                "actor": row["actor"],
                "detail": json.loads(row["detail"]),
            }
            for row in rows
        ]

    def summary(self) -> dict:
        with self._lock:
            facts = self._conn.execute(
                "SELECT status, category, COUNT(*) AS n FROM facts GROUP BY status, category"
            ).fetchall()
            intents = self._conn.execute(
                "SELECT status, COUNT(*) AS n FROM intents GROUP BY status"
            ).fetchall()
            hints = self._conn.execute(
                "SELECT COUNT(*) AS n FROM hints WHERE consumed = 0"
            ).fetchone()
            events = self._conn.execute(
                "SELECT COUNT(*) AS n FROM events"
            ).fetchone()

        by_status: dict[str, int] = {}
        by_category: dict[str, dict[str, int]] = {}
        for row in facts:
            by_status[row["status"]] = by_status.get(row["status"], 0) + row["n"]
            bucket = by_category.setdefault(row["category"], {})
            bucket[row["status"]] = row["n"]

        return {
            "facts": {
                "total": sum(by_status.values()),
                "by_status": by_status,
                "by_category": by_category,
            },
            "intents": {row["status"]: row["n"] for row in intents},
            "hints_unconsumed": hints["n"] if hints else 0,
            "events": events["n"] if events else 0,
        }
