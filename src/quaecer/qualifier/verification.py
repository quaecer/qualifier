# SPDX-License-Identifier: Apache-2.0
"""Recover verification inputs from the fixed, locally defined wire frames."""

from collections.abc import Callable
from pathlib import Path
from typing import Any

from quaecer.spec_qualification import context

from .syntax import BASE, canonical, parse


def _plain(value: Any) -> Any:
    if isinstance(value, list):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        if value.keys() == {"@id"} and value["@id"] in ("qual:Null", BASE + "terms/Null"):
            return None
        if any(key.startswith("@") for key in value):
            raise ValueError("unexpected JSON-LD directive")
        return {key: _plain(item) for key, item in value.items()}
    if value is None:
        raise ValueError("a framed null requires the explicit marker")
    return value


def _unframe(
    kind: str,
    frame: object,
    spec_dir: Path | None,
) -> dict[str, Any]:
    expected = (
        context(kind)
        if spec_dir is None
        else parse((spec_dir.parent / "context" / f"{kind}.jsonld").read_bytes())
    )
    root_type, member_key, member_type = (
        ("qual:Evidence", "reports", "qual:Observation")
        if kind == "evidence"
        else ("qual:Result", "findings", "earl:TestResult")
    )
    if (
        not isinstance(frame, dict)
        or frame.get("@type") != root_type
        or canonical(frame.get("@context")) != canonical(expected["@context"])
        or not isinstance(frame.get(member_key), list)
    ):
        raise ValueError("frame or context differs from the specification")
    raw = {key: value for key, value in frame.items() if key not in {"@type", "@context"}}
    members = []
    for item in raw[member_key]:
        if not isinstance(item, dict) or item.get("@type") != member_type:
            raise ValueError("unexpected framed member type")
        members.append({key: value for key, value in item.items() if key != "@type"})
    raw[member_key] = members
    return {key: _plain(value) for key, value in raw.items()}


def verification_inputs(
    message: dict[str, Any], validate: Callable[[Any], bool], spec_dir: Path | None
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Decode a validated envelope and apply the raw schema to recovered inputs."""
    request = message["request"]
    result = message["result"]
    if message["profile"] == BASE + "rdf-verification-request":
        if request.get("profile") == BASE + "transfer-request":
            request = dict(request)
            for name in ("source", "target"):
                side = request.get(name)
                if not isinstance(side, dict):
                    raise ValueError("missing framed transfer side")
                request[name] = dict(
                    side, evidence=_unframe("evidence", side.get("evidence"), spec_dir)
                )
        else:
            request = dict(
                request, evidence=_unframe("evidence", request.get("evidence"), spec_dir)
            )
        result = _unframe("result", result, spec_dir)
        if not validate(
            {"profile": BASE + "verification-request", "request": request, "result": result}
        ):
            raise ValueError("invalid reconstructed verification envelope")
    return request, result
