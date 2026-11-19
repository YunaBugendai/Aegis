from __future__ import annotations


class StaticResolver:
    """Hostname -> fixed IP list. Lets tests use names like ``site.test`` without real DNS."""

    def __init__(self, mapping: dict[str, list[str]]) -> None:
        self.mapping = mapping
        self.calls: list[str] = []

    async def resolve(self, host: str, port: int) -> list[str]:
        self.calls.append(host)
        if host not in self.mapping:
            raise OSError(f"NXDOMAIN {host}")
        return list(self.mapping[host])


class SequenceResolver:
    """Returns a different answer on each call for the same host: simulates DNS rebinding."""

    def __init__(self, host: str, answers: list[list[str]]) -> None:
        self.host, self.answers, self.calls = host, answers, 0

    async def resolve(self, host: str, port: int) -> list[str]:
        ans = self.answers[min(self.calls, len(self.answers) - 1)]
        self.calls += 1
        return list(ans)
