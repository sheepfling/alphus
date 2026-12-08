"""Synthetic freeze/validation regression; no consumer code or data is involved."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import pytest
from pydantic import BaseModel, ConfigDict, StrictInt, StrictStr

_FIRST = b'{"limits": {"steps": [1, 2]}}'
_SECOND = b'{"limits": {"steps": [3, 4]}}'


@dataclass(frozen=True, slots=True)
class _ValidatedInput:
    steps: tuple[int, int]
    sha256: str


def _confined_file(root: Path, name: str) -> Path:
    # These are fixed fixture names, not user-provided paths. This check is
    # not a race-free sandbox for a directory that untrusted writers control.
    candidate = root / name
    if candidate.is_symlink() or candidate.resolve().parent != root.resolve():
        raise ValueError("fixture input must stay in its run directory")
    return candidate


def _digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


class _Limits(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    steps: tuple[StrictInt, StrictInt]


class _SnapshotInput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    limits: _Limits


class _IngressClaim(BaseModel):
    # An envelope can carry a caller's retained steps, but only its digest
    # participates in the check. The child interprets the snapshot itself.
    model_config = ConfigDict(extra="ignore")

    sha256: StrictStr


def _read_steps(snapshot: bytes) -> tuple[int, int]:
    first, second = _SnapshotInput.model_validate_json(snapshot).limits.steps
    if not 0 < first < second:
        raise ValueError("expected strictly increasing positive integer steps")
    return first, second


def _validate_snapshot(snapshot: bytes) -> _ValidatedInput:
    return _ValidatedInput(_read_steps(snapshot), _digest(snapshot))


def _freeze(root: Path) -> bytes:
    snapshot = _confined_file(root, "source.json").read_bytes()
    # One exclusive creation for this run; never overwrite earlier evidence.
    with _confined_file(root, "frozen.json").open("xb") as output:
        output.write(snapshot)
    return snapshot


def _checked_snapshot(root: Path, expected_sha256: str) -> bytes:
    snapshot = _confined_file(root, "frozen.json").read_bytes()
    if _digest(snapshot) != expected_sha256:
        raise ValueError("frozen input changed")
    return snapshot


def _read_child_ingress(root: Path, envelope: bytes) -> _ValidatedInput:
    # An external record is not accepted at this trust boundary. Revalidate
    # the exact bytes the child acquired, even if its parent validated already.
    claim = _IngressClaim.model_validate_json(envelope)
    return _validate_snapshot(_checked_snapshot(root, claim.sha256))


def test_late_copy_makes_current_hashes_match_but_retained_record_stale(
    tmp_path: Path,
) -> None:
    source = _confined_file(tmp_path, "source.json")
    source.write_bytes(_FIRST)
    retained = _validate_snapshot(source.read_bytes())

    source.write_bytes(_SECOND)
    _freeze(tmp_path)
    frozen = _confined_file(tmp_path, "frozen.json").read_bytes()

    assert _digest(source.read_bytes()) == _digest(frozen)
    assert retained.steps == (1, 2)
    assert _read_steps(frozen) == (3, 4)
    assert retained.sha256 != _digest(frozen)
    # A verified prevalidation protocol rejects this record instead of trusting
    # the matching current source/frozen hashes.
    with pytest.raises(ValueError, match="frozen input changed"):
        _checked_snapshot(tmp_path, retained.sha256)


@pytest.mark.parametrize("source_changes", [False, True])
def test_freeze_then_validate_binds_nested_data_and_exact_bytes(
    tmp_path: Path,
    source_changes: bool,
) -> None:
    source = _confined_file(tmp_path, "source.json")
    source.write_bytes(_FIRST)
    retained = _validate_snapshot(_freeze(tmp_path))
    if source_changes:
        source.write_bytes(_SECOND)

    observed = _checked_snapshot(tmp_path, retained.sha256)
    assert observed == _FIRST
    assert retained.steps == (1, 2)
    assert retained.sha256 == _digest(observed)


def test_changed_or_missing_frozen_input_is_not_replaced_by_current_source(
    tmp_path: Path,
) -> None:
    _confined_file(tmp_path, "source.json").write_bytes(_FIRST)
    retained = _validate_snapshot(_freeze(tmp_path))
    frozen = _confined_file(tmp_path, "frozen.json")
    frozen.write_bytes(_SECOND)

    with pytest.raises(ValueError, match="frozen input changed"):
        _checked_snapshot(tmp_path, retained.sha256)

    frozen.unlink()
    with pytest.raises(FileNotFoundError):
        _checked_snapshot(tmp_path, retained.sha256)


def test_serialized_ingress_does_not_trust_caller_record(tmp_path: Path) -> None:
    _confined_file(tmp_path, "source.json").write_bytes(_FIRST)
    frozen = _freeze(tmp_path)
    unbound_claim = json.dumps({"steps": [50, 60], "sha256": _digest(frozen)}).encode()

    assert _read_child_ingress(tmp_path, unbound_claim).steps == (1, 2)


def test_serialized_ingress_checks_constraints_even_when_hash_matches(
    tmp_path: Path,
) -> None:
    _confined_file(tmp_path, "source.json").write_bytes(
        b'{"limits": {"steps": [2, 1]}}'
    )
    frozen = _freeze(tmp_path)

    with pytest.raises(ValueError, match="strictly increasing"):
        _read_child_ingress(tmp_path, json.dumps({"sha256": _digest(frozen)}).encode())


def test_normalized_record_does_not_alias_mutable_nested_input() -> None:
    editable = {"limits": {"steps": [1, 2]}}
    record = _SnapshotInput.model_validate(editable)

    editable["limits"]["steps"][0] = 99

    assert record.limits.steps == (1, 2)


def test_freeze_does_not_overwrite_an_existing_snapshot(tmp_path: Path) -> None:
    _confined_file(tmp_path, "source.json").write_bytes(_FIRST)
    frozen = _confined_file(tmp_path, "frozen.json")
    frozen.write_bytes(_SECOND)

    with pytest.raises(FileExistsError):
        _freeze(tmp_path)

    assert frozen.read_bytes() == _SECOND


def test_serialized_ingress_rejects_a_mismatched_digest(tmp_path: Path) -> None:
    _confined_file(tmp_path, "source.json").write_bytes(_FIRST)
    retained = _validate_snapshot(_freeze(tmp_path))
    _confined_file(tmp_path, "frozen.json").write_bytes(_SECOND)
    envelope = json.dumps({"sha256": retained.sha256}).encode()

    with pytest.raises(ValueError, match="frozen input changed"):
        _read_child_ingress(tmp_path, envelope)
