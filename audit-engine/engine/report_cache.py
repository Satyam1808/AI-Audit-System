"""Bounded process-local caching for completed report inputs only."""

import asyncio
import hashlib
import json
import time
from collections import OrderedDict


class ReportCache:
    def __init__(self, ttl=120, max_entries=32, max_bytes=24 * 1024 * 1024):
        self.ttl, self.max_entries, self.max_bytes = ttl, max_entries, max_bytes
        self.entries = OrderedDict()
        self.pending = {}
        self.size = 0

    def _drop(self, key):
        self.size -= self.entries.pop(key)[1]

    async def get(self, key, build):
        now = time.monotonic()
        for expired in [k for k, row in self.entries.items() if row[0] <= now]:
            self._drop(expired)
        if key in self.entries:
            self.entries.move_to_end(key)
            return self.entries[key][2]
        if key not in self.pending:
            self.pending[key] = asyncio.create_task(self._fill(key, build))
        return await asyncio.shield(self.pending[key])

    async def _fill(self, key, build):
        try:
            response = await build()
            size = len(json.dumps(response, ensure_ascii=False).encode())
            if size <= self.max_bytes and response.get("content") and response.get("cacheable", True):
                while self.entries and (len(self.entries) >= self.max_entries or self.size + size > self.max_bytes):
                    self._drop(next(iter(self.entries)))
                self.entries[key] = (time.monotonic() + self.ttl, size, response)
                self.size += size
            return response
        finally:
            self.pending.pop(key, None)


def fingerprint(actor, scope, report):
    # Always authorize and collect first. Any evidence, scope, sign-off, or
    # finding change produces a new key, even when the run ID is unchanged.
    payload = [actor.organization_id, actor.sub, actor.role, scope,
               {k: v for k, v in report.items() if k != "generated_at"}]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str,
                                     separators=(",", ":")).encode()).hexdigest()


rendered = ReportCache()
drafts = ReportCache(max_entries=64, max_bytes=2 * 1024 * 1024)
