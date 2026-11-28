"""运行期配置。仅使用本地 SQLite，不依赖任何外部服务。"""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    database_url: str = os.environ.get(
        "TIMELINE_DATABASE_URL", "sqlite:///./timeline.db"
    )


settings = Settings()
