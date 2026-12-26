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
            "-v",
            "-p",
            "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,2049,3000,3306,3389,5432,5900,6001,8000,8080,8443",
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
        timeout_s=330,
    ),
    "standard": Profile(
        name="standard",
        args=[
            "-sT",
            "-Pn",
            "-v",
            "-p",
            "1-1024,3000,8000,8080,8443,9000",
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
        timeout_s=660,
    ),
}


def get_profile(name: str) -> Profile:
    try:
        return PROFILES[name]
    except KeyError as exc:
        raise ValueError(f"unknown profile: {name}") from exc
