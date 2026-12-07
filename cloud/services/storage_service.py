"""S3 object storage helpers."""
from __future__ import annotations

import logging
from typing import BinaryIO, Iterator, Optional

import boto3
from botocore.client import Config as BotoConfig
from botocore.exceptions import ClientError

from cloud.settings import get_settings

logger = logging.getLogger(__name__)


def _client():
    s = get_settings()
    return boto3.client(
        "s3",
        endpoint_url=s.s3_endpoint,
        region_name=s.s3_region,
        aws_access_key_id=s.s3_access_key,
        aws_secret_access_key=s.s3_secret_key,
        use_ssl=s.s3_use_ssl,
        config=BotoConfig(signature_version="s3v4"),
    )


def upload_fileobj(
    fileobj: BinaryIO,
    key: str,
    *,
    bucket: Optional[str] = None,
    content_type: str = "application/octet-stream",
) -> None:
    s = get_settings()
    bucket = bucket or s.s3_bucket_uploads
    _client().upload_fileobj(
        fileobj, bucket, key,
        ExtraArgs={"ContentType": content_type},
    )


def download_bytes(key: str, *, bucket: Optional[str] = None) -> bytes:
    s = get_settings()
    bucket = bucket or s.s3_bucket_uploads
    resp = _client().get_object(Bucket=bucket, Key=key)
    return resp["Body"].read()


def stream_bytes(
    key: str, *, bucket: Optional[str] = None, chunk_size: int = 64 * 1024,
) -> Iterator[bytes]:
    s = get_settings()
    bucket = bucket or s.s3_bucket_uploads
    resp = _client().get_object(Bucket=bucket, Key=key)
    body = resp["Body"]
    while True:
        chunk = body.read(chunk_size)
        if not chunk:
            break
        yield chunk


def delete_object(key: str, *, bucket: Optional[str] = None) -> None:
    s = get_settings()
    bucket = bucket or s.s3_bucket_uploads
    try:
        _client().delete_object(Bucket=bucket, Key=key)
    except ClientError as e:
        logger.warning("S3 delete failed for %s: %s", key, e)


def list_objects_by_prefix(
    prefix: str, *, bucket: Optional[str] = None,
) -> list[str]:
    """Return all keys under ``prefix`` (paginated)."""
    s = get_settings()
    bucket = bucket or s.s3_bucket_uploads
    keys: list[str] = []
    try:
        paginator = _client().get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
            for obj in page.get("Contents", []) or []:
                keys.append(obj["Key"])
    except ClientError as e:
        logger.warning(
            "S3 list failed for %s/%s: %s", bucket, prefix, e,
        )
    return keys


def delete_prefix(
    prefix: str, *, bucket: Optional[str] = None,
) -> int:
    """Delete every object under ``prefix``. Returns count deleted.

    Best-effort: individual key failures are logged but do not abort
    the batch. S3 delete_objects accepts up to 1000 keys per call.
    """
    keys = list_objects_by_prefix(prefix, bucket=bucket)
    if not keys:
        return 0

    s = get_settings()
    bucket = bucket or s.s3_bucket_uploads
    client = _client()
    deleted = 0
    errors: list[str] = []

    for i in range(0, len(keys), 1000):
        batch = keys[i:i + 1000]
        try:
            resp = client.delete_objects(
                Bucket=bucket,
                Delete={
                    "Objects": [{"Key": k} for k in batch],
                    "Quiet": True,
                },
            )
            errs = resp.get("Errors", []) or []
            deleted += len(batch) - len(errs)
            for e in errs:
                errors.append(f"{e.get('Key')}: {e.get('Message')}")
        except ClientError as e:
            logger.warning(
                "S3 batch delete failed for %s/%s: %s",
                bucket, prefix, e,
            )

    if errors:
        logger.warning(
            "S3 delete_prefix(%s) had %d errors: %s",
            prefix, len(errors), errors[:5],
        )
    return deleted
