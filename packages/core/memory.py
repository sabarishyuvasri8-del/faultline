"""3-layer agent memory (episodic / semantic / procedural) with deterministic hashed embeddings
and hybrid RRF ranking (portable across SQLite dev and Postgres+pgvector prod)."""

from __future__ import annotations

import hashlib
import math
import re
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.core.db import MemoryItemRow
from packages.core.security import scrub_secrets


def _embed_text_local(text: str, dim: int = 32) -> list[float]:
    """Deterministic lightweight hashed bag-of-words embedding for zero-key semantic search."""
    vec = [0.0] * dim
    tokens = re.findall(r"[a-z0-9_]+", text.lower())
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.blake2b(tok.encode(), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "little") % dim
        sign = 1.0 if digest[4] % 2 == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 5) for v in vec]


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    return sum(x * y for x, y in zip(a, b, strict=False))


async def store_memory(
    session: AsyncSession,
    *,
    session_id: str,
    layer: str,  # episodic | semantic | procedural
    content: str,
    metadata: dict[str, Any] | None = None,
) -> MemoryItemRow:
    safe_content = str(scrub_secrets(content))
    item = MemoryItemRow(
        id=f"mem_{uuid.uuid4().hex[:12]}",
        session_id=session_id,
        layer=layer,
        content=safe_content,
        metadata_json=scrub_secrets(metadata or {}),
        embedding_json=_embed_text_local(safe_content),
    )
    session.add(item)
    await session.flush()
    return item


async def search_memory_rrf(
    session: AsyncSession,
    *,
    session_id: str,
    query: str,
    layer: str | None = None,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Hybrid Reciprocal Rank Fusion combining vector cosine similarity + lexical term overlap."""
    stmt = select(MemoryItemRow).where(MemoryItemRow.session_id == session_id)
    if layer is not None:
        stmt = stmt.where(MemoryItemRow.layer == layer)
    rows = list((await session.execute(stmt)).scalars().all())
    if not rows:
        return []

    q_vec = _embed_text_local(query)
    q_terms = set(re.findall(r"[a-z0-9_]+", query.lower()))

    vec_ranked = sorted(rows, key=lambda r: _cosine(q_vec, r.embedding_json), reverse=True)
    lex_ranked = sorted(
        rows,
        key=lambda r: len(q_terms & set(re.findall(r"[a-z0-9_]+", r.content.lower()))),
        reverse=True,
    )

    k = 60.0
    scores: dict[str, float] = {}
    by_id = {r.id: r for r in rows}
    for rank, r in enumerate(vec_ranked, 1):
        scores[r.id] = scores.get(r.id, 0.0) + 1.0 / (k + rank)
    for rank, r in enumerate(lex_ranked, 1):
        scores[r.id] = scores.get(r.id, 0.0) + 1.0 / (k + rank)

    top_ids = sorted(scores, key=lambda i: scores[i], reverse=True)[:limit]
    return [
        {
            "id": mid,
            "layer": by_id[mid].layer,
            "content": by_id[mid].content,
            "metadata": by_id[mid].metadata_json,
            "rrf_score": round(scores[mid], 5),
        }
        for mid in top_ids
    ]
