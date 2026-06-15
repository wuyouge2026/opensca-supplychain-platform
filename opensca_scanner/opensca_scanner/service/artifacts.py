"""Artifact storage helpers for scanner input and output objects.

The first deployment stage uses MinIO in Docker Compose. Tests and local
developer runs may fall back to a filesystem-backed store when MINIO_ENDPOINT is
not configured.
"""

from __future__ import annotations

import logging
import mimetypes
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ArtifactObject:
    """Stored artifact metadata."""

    key: str
    size: int
    content_type: str = "application/octet-stream"

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "size": self.size,
            "content_type": self.content_type,
        }


class ArtifactStore:
    """Artifact store interface."""

    def download_file(self, object_key: str, destination: str | Path) -> Path:
        raise NotImplementedError

    def upload_file(
        self,
        file_path: str | Path,
        object_key: str,
        content_type: str | None = None,
    ) -> ArtifactObject:
        raise NotImplementedError

    def upload_directory(self, directory: str | Path, prefix: str) -> list[ArtifactObject]:
        directory_path = Path(directory)
        if not directory_path.is_dir():
            return []
        uploaded: list[ArtifactObject] = []
        for file_path in sorted(path for path in directory_path.rglob("*") if path.is_file()):
            relative = file_path.relative_to(directory_path).as_posix()
            object_key = "/".join(part.strip("/") for part in (prefix, relative) if part)
            uploaded.append(self.upload_file(file_path, object_key))
        return uploaded

    def ensure_bucket(self) -> None:
        return None


class LocalArtifactStore(ArtifactStore):
    """Filesystem artifact store used when MinIO is not configured."""

    def __init__(self, root_dir: str | Path):
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)

    def _path_for(self, object_key: str) -> Path:
        safe_parts = [part for part in object_key.replace("\\", "/").split("/") if part and part != ".."]
        if not safe_parts:
            raise ValueError("object_key 不能为空")
        return self.root_dir.joinpath(*safe_parts)

    def download_file(self, object_key: str, destination: str | Path) -> Path:
        source = self._path_for(object_key)
        if not source.is_file():
            raise FileNotFoundError(f"Artifact object not found: {object_key}")
        destination_path = Path(destination)
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination_path)
        return destination_path

    def upload_file(
        self,
        file_path: str | Path,
        object_key: str,
        content_type: str | None = None,
    ) -> ArtifactObject:
        source = Path(file_path)
        if not source.is_file():
            raise FileNotFoundError(source)
        target = self._path_for(object_key)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        guessed = content_type or mimetypes.guess_type(str(source))[0] or "application/octet-stream"
        return ArtifactObject(key=object_key, size=source.stat().st_size, content_type=guessed)


class MinioArtifactStore(ArtifactStore):
    """MinIO-backed artifact store."""

    def __init__(
        self,
        endpoint: str,
        access_key: str,
        secret_key: str,
        bucket: str,
        secure: bool = False,
    ):
        try:
            from minio import Minio
        except ImportError as exc:
            raise RuntimeError("MinIO artifact store requires package: minio") from exc

        self.bucket = bucket
        self.client = Minio(
            endpoint,
            access_key=access_key,
            secret_key=secret_key,
            secure=secure,
        )

    def ensure_bucket(self) -> None:
        if not self.client.bucket_exists(self.bucket):
            self.client.make_bucket(self.bucket)

    def download_file(self, object_key: str, destination: str | Path) -> Path:
        self.ensure_bucket()
        destination_path = Path(destination)
        destination_path.parent.mkdir(parents=True, exist_ok=True)
        self.client.fget_object(self.bucket, object_key, str(destination_path))
        return destination_path

    def upload_file(
        self,
        file_path: str | Path,
        object_key: str,
        content_type: str | None = None,
    ) -> ArtifactObject:
        self.ensure_bucket()
        source = Path(file_path)
        if not source.is_file():
            raise FileNotFoundError(source)
        guessed = content_type or mimetypes.guess_type(str(source))[0] or "application/octet-stream"
        self.client.fput_object(
            self.bucket,
            object_key,
            str(source),
            content_type=guessed,
        )
        return ArtifactObject(key=object_key, size=source.stat().st_size, content_type=guessed)


def create_artifact_store() -> ArtifactStore:
    """Create an artifact store from environment variables."""
    endpoint = os.getenv("MINIO_ENDPOINT", "").strip()
    if endpoint:
        store = MinioArtifactStore(
            endpoint=endpoint,
            access_key=os.getenv("MINIO_ACCESS_KEY", "opensca"),
            secret_key=os.getenv("MINIO_SECRET_KEY", "opensca_minio_2026"),
            bucket=os.getenv("MINIO_BUCKET", "opensca-artifacts"),
            secure=os.getenv("MINIO_SECURE", "false").lower() in {"1", "true", "yes", "on"},
        )
        logger.info("Artifact store: MinIO endpoint=%s bucket=%s", endpoint, store.bucket)
        return store

    root = os.getenv("OPENSCA_ARTIFACTS_DIR", "./artifacts")
    logger.info("Artifact store: local directory=%s", root)
    return LocalArtifactStore(root)
