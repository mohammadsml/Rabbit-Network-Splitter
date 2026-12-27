"""GeoIP country IPv4 CIDR zone downloader and local cache."""

from __future__ import annotations

import urllib.request
from pathlib import Path

from . import __version__
from .models import IPValidator


def parse_valid_cidrs(text: str) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "/" not in line:
            continue
        norm = IPValidator.normalize_target(line)
        if norm and norm not in seen:
            seen.add(norm)
            result.append(norm)
    return result


class GeoIPManager:
    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def zone_path(self, code: str) -> Path:
        return self.cache_dir / f"{code.lower()}.zone"

    def load_cached(self, code: str) -> list[str]:
        path = self.zone_path(code)
        if not path.exists():
            return []
        try:
            return parse_valid_cidrs(path.read_text(encoding="utf-8"))
        except OSError:
            return []

    def download_zone(self, code: str, timeout: int = 15) -> list[str]:
        clean = code.strip().lower()
        if not IPValidator.is_valid_country_code(clean):
            raise ValueError(f"Invalid 2-letter ISO country code: {code}")

        url = f"https://www.ipdeny.com/ipblocks/data/aggregated/{clean}-aggregated.zone"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": f"RabbitNetworkSplitter-Windows/{__version__}"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise RuntimeError(f"HTTP {resp.status} while downloading {clean.upper()} zone")
            text = resp.read().decode("utf-8")

        cidrs = parse_valid_cidrs(text)
        if not cidrs:
            raise RuntimeError(f"No valid IPv4 CIDR ranges returned for {clean.upper()}")

        self.zone_path(clean).write_text("\n".join(cidrs) + "\n", encoding="utf-8")
        return cidrs
