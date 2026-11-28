"""通过动态分发间接调用, 静态分析无法确认目标。"""

import importlib


def dispatch(name: str):
    module = importlib.import_module(name)
    return module
