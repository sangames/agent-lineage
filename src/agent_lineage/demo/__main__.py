import argparse
import asyncio
import importlib.util
import logging
import os
import sys

# Must be set before grpc's native (C-core) logging ever initializes, not just before any of
# our own grpc calls -- the "demo" extra pulls in mcp, grpc and mcp-server-git, and a missing
# one here should be one clear line, not a raw ImportError/ModuleNotFoundError traceback.
os.environ.setdefault("GRPC_VERBOSITY", "NONE")

for _module in ("mcp", "grpc", "uvicorn"):
    if importlib.util.find_spec(_module) is None:
        print(f"this demo needs '{_module}', which is not installed here.")
        print("install it with: pip install -e '.[dev]'  (or '.[demo]' for scene (f) too)")
        sys.exit(2)

from . import say, summary
from .scenes import scene_a, scene_b, scene_c, scene_d
from .transports import scene_e_grpc, scene_e_mcp, scene_f_official_server


async def _run(require_all: bool):
    world = scene_a()
    await scene_b()
    scene_c(world)
    scene_d()
    await scene_e_mcp()
    scene_e_grpc()
    await scene_f_official_server(require_all)


def main() -> int:
    parser = argparse.ArgumentParser(description=__package__)
    parser.add_argument(
        "--require-all", action="store_true",
        help="fail instead of skipping scene (f) if the optional 'demo' extra "
             "(mcp-server-git) is not installed; for CI and the launch rehearsal, which "
             "install it first")
    args = parser.parse_args()

    # Quiet third-party request/server logging, and stop our own audit records from also
    # reaching the root logger's default handler -- scene (b) prints the one audit line that
    # matters deliberately; the rest would otherwise just be noise in this narration. A
    # NullHandler is required, not just propagate=False: with propagate off and no handler of
    # its own, a logger's records reach no handler at all, and Python's own logging.lastResort
    # then prints them to stderr anyway -- the NullHandler gives it a (silent) handler so that
    # fallback never triggers.
    logging.basicConfig(level=logging.WARNING)
    audit_logger = logging.getLogger("agent_lineage.audit")
    audit_logger.addHandler(logging.NullHandler())
    audit_logger.propagate = False
    for name in ("uvicorn", "uvicorn.error", "mcp", "httpx"):
        logging.getLogger(name).setLevel(logging.WARNING)

    say("agent-lineage demo -- deterministic, offline, no network beyond 127.0.0.1")
    asyncio.run(_run(args.require_all))
    return summary()


if __name__ == "__main__":
    sys.exit(main())
