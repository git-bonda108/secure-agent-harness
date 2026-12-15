"""Policy model and loader. A bad policy fails at load time, never at call time."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policies" / "default.toml"


class PolicyError(ValueError):
    pass


@dataclass(frozen=True)
class Settings:
    timeout_seconds: float
    max_denials: int
    denial_window_seconds: float
    lockout_seconds: float
    max_output_bytes: int
    egress_block_label: str


@dataclass(frozen=True)
class Role:
    tools: frozenset[str]
    # tool -> argument name -> allowed values
    constraints: dict[str, dict[str, frozenset]]


@dataclass(frozen=True)
class Agent:
    id: str
    tenant: str
    role: str
    clearance: str


@dataclass(frozen=True)
class Policy:
    levels: tuple[str, ...]
    settings: Settings
    roles: dict[str, Role]
    agents: dict[str, Agent]

    def level(self, label: str) -> int:
        """Rank of a classification label. Unknown labels raise, so callers fail closed."""
        return self.levels.index(label)

    @classmethod
    def load(cls, path: str | Path = DEFAULT_POLICY_PATH) -> "Policy":
        with open(path, "rb") as fh:
            raw = tomllib.load(fh)
        try:
            levels = tuple(raw["classification"])
            settings = Settings(**raw["settings"])
            roles = {
                name: Role(
                    tools=frozenset(body["tools"]),
                    constraints={
                        tool: {arg: frozenset(values) for arg, values in args.items()}
                        for tool, args in body.get("constraints", {}).items()
                    },
                )
                for name, body in raw["roles"].items()
            }
            agents = {name: Agent(id=name, **body) for name, body in raw["agents"].items()}
        except (KeyError, TypeError) as exc:
            raise PolicyError(f"malformed policy {path}: {exc!r}") from exc

        if settings.egress_block_label not in levels:
            raise PolicyError(f"unknown egress_block_label {settings.egress_block_label!r}")
        for agent in agents.values():
            if agent.role not in roles:
                raise PolicyError(f"agent {agent.id!r} has unknown role {agent.role!r}")
            if agent.clearance not in levels:
                raise PolicyError(f"agent {agent.id!r} has unknown clearance {agent.clearance!r}")
        for name, role in roles.items():
            extra = set(role.constraints) - role.tools
            if extra:
                raise PolicyError(f"role {name!r} constrains tools it does not grant: {sorted(extra)}")
        return cls(levels=levels, settings=settings, roles=roles, agents=agents)
