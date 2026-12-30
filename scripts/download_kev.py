from __future__ import annotations

import asyncio

from vulnforge.analysis.kev import refresh_kev
from vulnforge.config import get_settings
from vulnforge.db.client import close_client, get_db


async def main() -> None:
    settings = get_settings()
    db = get_db(settings)
    status, meta = await refresh_kev(db, kev_url=settings.kev_url)
    await close_client()
    print(
        f"KEV refresh status={status} "
        f"catalog={meta.get('catalog_version') or meta.get('date_released')} "
        f"count={meta.get('count')}"
    )
    if status != "ok":
        raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
