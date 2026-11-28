"""死代码模块:引用了 ghostlib, 但入口永远不会触达。"""

import ghostlib


def unused() -> None:
    ghostlib.touch()
