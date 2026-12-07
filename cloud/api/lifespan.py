"""Application lifespan: init engines, S3 buckets, Redis, seed."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

import redis.asyncio as aioredis
from fastapi import FastAPI

from cloud.db.session import (
    dispose_engine,
    get_session_factory,
    init_engine,
)
from cloud.services.trial_service import get_or_create_global_config
from cloud.settings import get_settings

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()

    init_engine()
    logger.info("Database engine initialised")

    # Seed global trial config if the table is empty.
    factory = get_session_factory()
    async with factory() as session:
        await get_or_create_global_config(session)

    app.state.redis = aioredis.from_url(
        settings.redis_url,
        encoding="utf-8",
        decode_responses=True,
    )
    await app.state.redis.ping()
    logger.info("Redis connected: %s", settings.redis_url)

    try:
        import boto3
        from botocore.client import Config as BotoConfig

        app.state.s3 = boto3.client(
            "s3",
            endpoint_url=settings.s3_endpoint,
            region_name=settings.s3_region,
            aws_access_key_id=settings.s3_access_key,
            aws_secret_access_key=settings.s3_secret_key,
            use_ssl=settings.s3_use_ssl,
            config=BotoConfig(signature_version="s3v4"),
        )
        _ensure_buckets(app.state.s3, settings)
        logger.info("S3 client ready: %s", settings.s3_endpoint)
    except Exception as e:
        logger.error("S3 init failed: %s", e)
        app.state.s3 = None

    try:
        yield
    finally:
        await app.state.redis.aclose()
        await dispose_engine()
        logger.info("Shutdown complete")


def _ensure_buckets(s3, settings) -> None:
    existing = {b["Name"] for b in s3.list_buckets().get("Buckets", [])}
    for name in (settings.s3_bucket_uploads, settings.s3_bucket_reports):
        if name not in existing:
            s3.create_bucket(Bucket=name)
            logger.info("Created S3 bucket: %s", name)
