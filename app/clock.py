from __future__ import annotations

import math
import statistics
from dataclasses import dataclass

DEFAULT_JUMP_THRESHOLD_MS = 10_000
SINGLE_SAMPLE_UNCERTAINTY_MS = 500
MIN_CONFIDENCE_MARGIN_MS = 25
CONFIDENCE_Z = 1.96


@dataclass(frozen=True)
class ClockSample:
    id: int
    raw_at_ms: int
    reference_at_ms: int
    source: str

    @property
    def offset_ms(self) -> int:
        return self.reference_at_ms - self.raw_at_ms


@dataclass(frozen=True)
class ClockSegment:
    index: int
    offset_ms: int
    confidence_low_ms: int
    confidence_high_ms: int
    sample_count: int
    raw_from_ms: int
    raw_to_ms: int
    reference_from_ms: int
    reference_to_ms: int

    @property
    def margin_ms(self) -> int:
        return max(
            self.offset_ms - self.confidence_low_ms,
            self.confidence_high_ms - self.offset_ms,
        )


@dataclass(frozen=True)
class ClockJump:
    index: int
    at_ms: int
    raw_at_ms: int
    delta_ms: int
    from_offset_ms: int
    to_offset_ms: int
    from_confidence_low_ms: int
    from_confidence_high_ms: int
    to_confidence_low_ms: int
    to_confidence_high_ms: int


@dataclass(frozen=True)
class ClockEstimate:
    segments: tuple[ClockSegment, ...]
    jumps: tuple[ClockJump, ...]
    sample_count: int

    @property
    def latest_segment(self) -> ClockSegment:
        return self.segments[-1]


def estimate_clock(
    samples: list[ClockSample],
    jump_threshold_ms: int = DEFAULT_JUMP_THRESHOLD_MS,
) -> ClockEstimate:
    if not samples:
        fallback = ClockSegment(
            index=0,
            offset_ms=0,
            confidence_low_ms=-SINGLE_SAMPLE_UNCERTAINTY_MS,
            confidence_high_ms=SINGLE_SAMPLE_UNCERTAINTY_MS,
            sample_count=0,
            raw_from_ms=0,
            raw_to_ms=0,
            reference_from_ms=0,
            reference_to_ms=0,
        )
        return ClockEstimate(segments=(fallback,), jumps=(), sample_count=0)

    ordered = sorted(samples, key=lambda item: (item.reference_at_ms, item.id))
    groups = _partition_samples(ordered, jump_threshold_ms)
    segments = tuple(
        _segment_from_group(index, group) for index, group in enumerate(groups)
    )
    jumps = tuple(
        _jump_from_segments(index, segments[index - 1], segments[index])
        for index in range(1, len(segments))
    )
    return ClockEstimate(
        segments=segments,
        jumps=jumps,
        sample_count=len(ordered),
    )


def apply_manual_delta(
    segment: ClockSegment,
    delta_ms: int,
    confidence_ms: int,
) -> ClockSegment:
    offset = segment.offset_ms + delta_ms
    return ClockSegment(
        index=segment.index,
        offset_ms=offset,
        confidence_low_ms=offset - confidence_ms,
        confidence_high_ms=offset + confidence_ms,
        sample_count=segment.sample_count,
        raw_from_ms=segment.raw_from_ms,
        raw_to_ms=segment.raw_to_ms,
        reference_from_ms=segment.reference_from_ms,
        reference_to_ms=segment.reference_to_ms,
    )


def _partition_samples(
    samples: list[ClockSample],
    jump_threshold_ms: int,
) -> list[list[ClockSample]]:
    groups: list[list[ClockSample]] = []
    for sample in samples:
        if not groups:
            groups.append([sample])
            continue
        reference = statistics.median(item.offset_ms for item in groups[-1])
        if abs(sample.offset_ms - reference) > jump_threshold_ms:
            groups.append([sample])
        else:
            groups[-1].append(sample)

    changed = True
    while changed and len(groups) >= 2:
        changed = False
        for index in range(1, len(groups) - 1):
            if len(groups[index]) != 1:
                continue
            previous = statistics.median(item.offset_ms for item in groups[index - 1])
            following = statistics.median(item.offset_ms for item in groups[index + 1])
            if abs(previous - following) <= jump_threshold_ms:
                groups[index - 1].extend(groups[index])
                groups[index - 1].extend(groups[index + 1])
                del groups[index : index + 2]
                changed = True
                break
    return groups


def _segment_from_group(index: int, group: list[ClockSample]) -> ClockSegment:
    offsets = [item.offset_ms for item in group]
    center = round(statistics.median(offsets))
    margin = _confidence_margin(offsets)
    return ClockSegment(
        index=index,
        offset_ms=center,
        confidence_low_ms=center - margin,
        confidence_high_ms=center + margin,
        sample_count=len(group),
        raw_from_ms=group[0].raw_at_ms,
        raw_to_ms=group[-1].raw_at_ms,
        reference_from_ms=group[0].reference_at_ms,
        reference_to_ms=group[-1].reference_at_ms,
    )


def _confidence_margin(offsets: list[int]) -> int:
    if len(offsets) == 1:
        return SINGLE_SAMPLE_UNCERTAINTY_MS
    center = statistics.median(offsets)
    mad = statistics.median(abs(value - center) for value in offsets)
    spread = 1.4826 * mad
    if spread == 0:
        spread = max(float(MIN_CONFIDENCE_MARGIN_MS), (max(offsets) - min(offsets)) / 2)
    margin = CONFIDENCE_Z * spread / math.sqrt(len(offsets))
    return max(MIN_CONFIDENCE_MARGIN_MS, round(margin))


def _jump_from_segments(
    index: int,
    previous: ClockSegment,
    current: ClockSegment,
) -> ClockJump:
    return ClockJump(
        index=index,
        at_ms=current.reference_from_ms,
        raw_at_ms=current.raw_from_ms,
        delta_ms=current.offset_ms - previous.offset_ms,
        from_offset_ms=previous.offset_ms,
        to_offset_ms=current.offset_ms,
        from_confidence_low_ms=previous.confidence_low_ms,
        from_confidence_high_ms=previous.confidence_high_ms,
        to_confidence_low_ms=current.confidence_low_ms,
        to_confidence_high_ms=current.confidence_high_ms,
    )
