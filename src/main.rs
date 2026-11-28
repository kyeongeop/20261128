use std::env;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

mod cli;

/// 基于 `SystemTime` 生成 UTC RFC3339 时间戳，避免引入额外依赖。
fn utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_utc(secs)
}

/// Unix 秒 -> `YYYY-MM-DDTHH:MM:SSZ`（Howard Hinnant civil-from-days 算法）。
fn format_unix_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let remainder = secs % 86_400;
    let hour = remainder / 3_600;
    let minute = remainder % 3_600 / 60;
    let second = remainder % 60;

    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted / 146_097
    } else {
        (shifted - 146_096) / 146_097
    };
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let adjusted_year = if month <= 2 { year + 1 } else { year };

    format!("{adjusted_year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn main() -> ExitCode {
    cli::run(env::args().skip(1).collect(), utc_now())
}

#[cfg(test)]
mod tests {
    use super::format_unix_utc;

    #[test]
    fn formats_known_unix_instant() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}
