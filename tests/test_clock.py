from app.clock import (
    ClockSample,
    apply_manual_delta,
    estimate_clock,
)


def make_samples(offsets: list[int], start_ms: int = 1_000_000) -> list[ClockSample]:
    samples = []
    for index, offset in enumerate(offsets):
        raw_at = start_ms + index * 30_000
        samples.append(
            ClockSample(
                id=index + 1,
                raw_at_ms=raw_at,
                reference_at_ms=raw_at + offset,
                source="test",
            )
        )
    return samples


def test_estimates_median_offset_and_confidence_interval() -> None:
    estimate = estimate_clock(make_samples([1000, 1010, 1020, 1030, 1040]))

    assert len(estimate.segments) == 1
    segment = estimate.latest_segment
    assert segment.offset_ms == 1020
    assert segment.confidence_low_ms < segment.offset_ms
    assert segment.confidence_high_ms > segment.offset_ms
    assert segment.sample_count == 5


def test_detects_clock_jump_and_keeps_both_segments() -> None:
    offsets = [0, 20, -15, 10, 49_980, 50_020, 50_010, 49_990]
    estimate = estimate_clock(make_samples(offsets))

    assert len(estimate.segments) == 2
    assert len(estimate.jumps) == 1
    assert abs(estimate.segments[0].offset_ms) < 100
    assert abs(estimate.segments[1].offset_ms - 50_000) < 100
    assert abs(estimate.jumps[0].delta_ms - 50_000) < 200


def test_ignores_a_single_outlier_between_stable_groups() -> None:
    estimate = estimate_clock(make_samples([0, 10, -5, 50_000, 5, -10, 8]))

    assert len(estimate.segments) == 1
    assert not estimate.jumps


def test_trailing_jump_is_not_treated_as_an_outlier() -> None:
    estimate = estimate_clock(make_samples([0, 10, -5, 40_000, 40_020]))

    assert len(estimate.segments) == 2
    assert len(estimate.jumps) == 1


def test_manual_delta_changes_offset_and_confidence() -> None:
    segment = estimate_clock(make_samples([20_000, 20_050])).latest_segment
    adjusted = apply_manual_delta(segment, delta_ms=-500, confidence_ms=250)

    assert adjusted.offset_ms == segment.offset_ms - 500
    assert adjusted.confidence_low_ms == adjusted.offset_ms - 250
    assert adjusted.confidence_high_ms == adjusted.offset_ms + 250
    assert adjusted.sample_count == segment.sample_count


def test_empty_host_has_an_unknown_zero_offset() -> None:
    estimate = estimate_clock([])

    assert estimate.sample_count == 0
    assert len(estimate.segments) == 1
    assert estimate.latest_segment.offset_ms == 0
