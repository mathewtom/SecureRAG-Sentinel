"""MEM-7 regression tests use disposable source trees and no live model."""

import hashlib
import json
from unittest.mock import patch

import pytest

from src.admission import SourceRejected, load_approved_sources
from src.pipeline import run_pipeline


@pytest.fixture
def corpus(tmp_path):
    root = tmp_path / "raw"
    root.mkdir()
    (root / "policy.txt").write_text("Vacation policy")
    (root / "hr_records.json").write_text('[{"employee_id":"E003","name":"Sam"}]')
    manifest = tmp_path / "approved.json"
    manifest.write_text(json.dumps({
        p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir()
    }))
    return root, manifest


def test_approved_sources_preserve_metadata(corpus):
    root, manifest = corpus
    policy, record = load_approved_sources(root, root / "hr_records.json", manifest)
    assert policy.metadata["source"] == str(root / "policy.txt")
    assert policy.metadata["source_sha256"] == json.loads(manifest.read_text())["policy.txt"]
    assert record.metadata["access_level"] == "restricted"


@pytest.mark.parametrize("name", ["answer.txt", "summary.csv", "policy.txt", "hr_records.json"])
def test_saved_answer_cannot_reach_index(corpus, name):
    root, manifest = corpus
    (root / name).write_text("Generated answer derived from the vacation policy")
    with patch("src.pipeline.chromadb.PersistentClient") as client, patch(
        "src.pipeline.HuggingFaceEmbeddings"
    ) as embed:
        with pytest.raises(SourceRejected):
            run_pipeline(root, root / "hr_records.json", manifest_path=manifest)
        embed.assert_not_called()
        client.assert_not_called()


def test_missing_sources_and_links_fail_closed(corpus):
    root, manifest = corpus
    policy = root / "policy.txt"
    moved = root.parent / "output.txt"
    policy.rename(moved)
    with pytest.raises(SourceRejected, match="Missing"):
        load_approved_sources(root, None, manifest)
    policy.symlink_to(moved)
    with pytest.raises(SourceRejected, match="Symlink"):
        load_approved_sources(root, None, manifest)


def test_external_hr_and_embedded_manifest_rejected(corpus):
    root, manifest = corpus
    with pytest.raises(SourceRejected, match="HR input"):
        load_approved_sources(root, manifest, manifest)
    with pytest.raises(SourceRejected, match="manifest"):
        load_approved_sources(root, None, root / "hr_records.json")
