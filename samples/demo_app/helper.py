"""被入口直接调用的模块:漏洞函数在此被触发。"""

import vulnlib.danger


def process() -> None:
    vulnlib.danger.run()
