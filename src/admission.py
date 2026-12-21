"""MEM-7: only reviewed source snapshots can feed the trusted index."""

import hashlib
import json
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

from langchain_core.documents import Document

from src.loaders.hr_record_loader import HRRecordLoader
from src.loaders.loader_factory import load_documents


class SourceRejected(ValueError):
    """Source admission failed before any index changes."""


def load_approved_sources(
    source_dir: str | Path,
    hr_records_path: str | Path | None,
    manifest_path: str | Path,
) -> list[Document]:
    """Parse the same bytes that were verified, never a second read of the input."""
    root = Path(source_dir).resolve(strict=True)
    manifest = Path(manifest_path).resolve(strict=True)
    if manifest.is_relative_to(root):
        raise SourceRejected("Keep the approval manifest outside the input tree")
    approved = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(approved, dict) or not approved:
        raise SourceRejected("Expected a nonempty source manifest")

    hr = Path(hr_records_path).absolute() if hr_records_path else None
    if hr and (hr.is_symlink() or not hr.resolve().is_relative_to(root)):
        raise SourceRejected("HR input must be inside the source tree")
    hr_name = hr.resolve().relative_to(root).as_posix() if hr else None
    with TemporaryDirectory() as directory:
        snapshot = Path(directory)
        seen = set()
        for path in root.rglob("*"):
            if path.is_symlink():
                raise SourceRejected(f"Symlink in input tree: {path}")
            if path.is_dir():
                continue
            name = path.relative_to(root).as_posix()
            if not path.is_file() or name not in approved:
                raise SourceRejected(f"Unapproved source: {name}")
            if name == hr_name and path.suffix.lower() != ".json":
                raise SourceRejected("HR records must be JSON")
            target = snapshot / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
            with target.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if digest != approved[name]:
                raise SourceRejected(f"Changed source: {name}")
            seen.add(name)
        if seen != approved.keys():
            raise SourceRejected("Missing approved sources. Check the input tree")

        documents = load_documents(snapshot)
        if hr_name and hr_name in seen:
            records = HRRecordLoader(snapshot / hr_name).load()
            for doc in records:
                doc.metadata["access_level"] = "restricted"
            documents.extend(records)
        for doc in documents:
            name = Path(doc.metadata["source"]).relative_to(snapshot).as_posix()
            doc.metadata["source"] = str(Path(source_dir) / name)
            doc.metadata["source_sha256"] = approved[name]
        return documents
