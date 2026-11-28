# 事故时间线 · 主机时钟偏移校准

一个可运行的多主机事故时间线应用。它用可信参考时间估计每台主机的时钟偏移，
支持手工校正、95% 置信区间、原始/校准视图切换，以及设备时钟再次跳变时的显式时间断点。

技术栈：Python 3.12、FastAPI、SQLite、原生 HTML/CSS/JavaScript、pytest。
不依赖 Redis、消息队列、外部数据库或账号服务。

## 功能

- **逐主机偏移估计**：以 `偏移 = 可信参考时间 - 主机原始时间` 计算采样偏移，
  使用中位数抵抗异常值，并用 MAD 生成 95% 置信区间。
- **自动时钟分段**：相邻采样的偏移变化超过阈值（默认 10 秒）时自动切成新时段；
  多段模型会保留每一次跳变，而不是用一个偏移覆盖整场事故。
- **显式时间断点**：所有检测到的跳变都会合并进时间线，显示原始记录时间、
  可信检测时间、跳变前后偏移以及各段置信区间。
- **手工校正**：按主机输入人工偏移和区间半宽；以最新时段为基准，
  同步平移该主机全部时段，保留跳变结构，可随时恢复自动估计。
- **双视图**：可在“原始主机时钟”和“校准后时间”之间切换；服务端分别排序，
  原始视图中可以直接看到被主机时钟打乱的步骤顺序。
- **自包含演示数据**：首次启动会创建一个三主机事故，包含 12 个事件、
  28 个校准采样和 `edge-gw` 的两次时钟跳变。

## 运行

需要 Python 3.12。仓库使用 `uv` 创建本地环境：

```bash
uv venv --python 3.12
uv pip install --python .venv/bin/python -e '.[dev]'
TIMELINE_DB_PATH=./data/timeline.db .venv/bin/uvicorn app.main:app --reload
```

打开 <http://127.0.0.1:8000>。FastAPI 文档在 <http://127.0.0.1:8000/docs>。

也可以使用普通虚拟环境：

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/uvicorn app.main:app --reload
```

SQLite 文件默认写入 `./data/timeline.db`，可通过 `TIMELINE_DB_PATH` 覆盖。
删除该文件后重启可重新生成演示事故。

## 测试

```bash
.venv/bin/pytest
```

测试覆盖偏移中位数与置信区间、跳变检测、单点异常合并、人工校正、
原始/校准排序差异、两次断点、输入校验和恢复自动估计。

## 数据与校准语义

`clock_samples` 保存每次时钟对照的原始主机时间和可信参考时间。每个采样贡献一个偏移。
服务端按参考时间排序，在偏移突变处切段，再分别对每段求稳健偏移。

校准后事件时间：

```text
corrected_at = raw_at + effective_offset
```

人工校正保存为“最新时段的绝对 offset”。应用时计算它与自动最新段偏移的差值，
再同步平移全部时段，因此不会抹掉已检测到的设备时钟跳变。

置信区间使用 95% 水平：

```text
center = median(offsets)
spread = 1.4826 * median(abs(offset - center))
margin = max(25ms, 1.96 * spread / sqrt(n))
```

单个采样使用 ±500 ms 的保守区间。事件校正误差区间由所属主机时段的偏移区间
平移到事件原始时间上。

## API

```text
GET    /api/health
GET    /api/incidents
GET    /api/incidents/{incident_id}/timeline?view=raw|corrected
PUT    /api/hosts/{host_id}/correction?view=raw|corrected
DELETE /api/hosts/{host_id}/correction?view=raw|corrected
```

手工校正请求：

```json
{
  "offset_ms": -30000,
  "confidence_ms": 500,
  "note": "NTP 复核，主机快 30 秒"
}
```

`offset_ms` 的参照是主机最新时钟时段。`confidence_ms` 是人工 95% 区间的半宽。
接口返回更新后的完整时间线，便于前端立即重绘。

## 目录

```text
app/clock.py       偏移估计、置信区间、跳变分段
app/db.py          SQLite 连接与结构
app/seed.py        演示事故数据
app/repository.py  时间线组装、人工校正
app/main.py        FastAPI 路由
app/static/        时间线与主机校正界面
tests/             时钟算法与 API 测试
```
