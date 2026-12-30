import time
from collections import defaultdict
from datetime import UTC, datetime

from redis.asyncio import Redis
from sqlalchemy import JSON, DateTime, Float, Integer, String, func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Event(Base):
    __tablename__ = "security_events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC)
    )
    decision: Mapped[str] = mapped_column(String(16))
    provider: Mapped[str] = mapped_column(String(16))
    stage: Mapped[str] = mapped_column(String(16))
    security_ms: Mapped[float] = mapped_column(Float)
    total_ms: Mapped[float] = mapped_column(Float)
    findings: Mapped[list] = mapped_column(JSON)
    policy_version: Mapped[int] = mapped_column(Integer)


class Store:
    def __init__(self, url: str):
        self.engine = create_async_engine(url)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    async def initialize(self):
        async with self.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)

    async def record(self, **values):
        async with self.sessions() as session:
            session.add(Event(**values))
            await session.commit()

    async def summary(self):
        async with self.sessions() as session:
            counts = (
                await session.execute(select(Event.decision, func.count()).group_by(Event.decision))
            ).all()
            events = (
                await session.scalars(select(Event).order_by(Event.created_at.desc()).limit(30))
            ).all()
        return {
            "counts": dict(counts),
            "events": [
                {
                    "id": e.id,
                    "created_at": e.created_at.isoformat(),
                    "decision": e.decision,
                    "provider": e.provider,
                    "stage": e.stage,
                    "security_ms": round(e.security_ms, 2),
                    "total_ms": round(e.total_ms, 2),
                    "findings": e.findings,
                }
                for e in events
            ],
        }


class RateLimiter:
    """Fixed-window limits per gateway credential; shared atomically when Redis is set."""

    SCRIPT = """
    local count = redis.call('INCR', KEYS[1])
    if count == 1 then redis.call('EXPIRE', KEYS[1], 61) end
    return count
    """

    def __init__(self, url: str):
        self.redis = Redis.from_url(url) if url else None
        self.counts: dict = defaultdict(int)
        self.minute = 0

    async def allow(self, identity: str, limit: int):
        minute = int(time.time() // 60)
        if self.redis:
            count = await self.redis.eval(self.SCRIPT, 1, f"sentinel:rate:{identity}:{minute}")
            return count <= limit
        if minute != self.minute:
            self.counts.clear()
            self.minute = minute
        self.counts[identity] += 1
        return self.counts[identity] <= limit

    async def close(self):
        if self.redis:
            await self.redis.aclose()
