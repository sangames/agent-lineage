"""Compiles tests/grpc_fixtures/echo.proto once per test run (into a temp dir, never
committed) and returns its generated modules. Import `echo_pb2()` / `echo_pb2_grpc()` from
this module rather than `import echo_pb2` directly."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
from pathlib import Path

_PROTO_DIR = Path(__file__).resolve().parent / "grpc_fixtures"
_compiled: dict = {}


def _compile_once() -> Path:
    if "dir" in _compiled:
        return _compiled["dir"]
    from grpc_tools import protoc

    out_dir = Path(tempfile.mkdtemp(prefix="agent_lineage_grpc_test_"))
    args = [
        "protoc",
        f"-I{_PROTO_DIR}",
        f"--python_out={out_dir}",
        f"--grpc_python_out={out_dir}",
        str(_PROTO_DIR / "echo.proto"),
    ]
    rc = protoc.main(args)
    if rc != 0:
        raise RuntimeError(f"protoc failed compiling echo.proto (exit {rc})")
    sys.path.insert(0, str(out_dir))
    _compiled["dir"] = out_dir
    return out_dir


def echo_pb2():
    _compile_once()
    import echo_pb2 as mod

    return mod


def echo_pb2_grpc():
    _compile_once()
    import echo_pb2_grpc as mod

    return mod
