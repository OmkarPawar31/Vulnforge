from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Profile:
    name: str
    args: list[str]
    timeout_s: int


PROFILES: dict[str, Profile] = {
    "quick": Profile(
        name="quick",
        args=[
            "-sT",
            "-Pn",
            "--top-ports",
            "100",
            "-sV",
            "--version-intensity",
            "2",
            "-T3",
            "--max-rate",
            "100",
            "--host-timeout",
            "5m",
            "-oX",
            "-",
        ],
        timeout_s=420,
    ),
    "standard": Profile(
        name="standard",
        args=[
            "-sT",
            "-Pn",
            "--top-ports",
            "1000",
            "-sV",
            "--version-intensity",
            "5",
            "-T3",
            "--max-rate",
            "100",
            "--host-timeout",
            "10m",
            "-oX",
            "-",
        ],
        timeout_s=900,
    ),
}


def get_profile(name: str) -> Profile:
    try:
        return PROFILES[name]
    except KeyError as exc:
        raise ValueError(f"unknown profile: {name}") from exc
