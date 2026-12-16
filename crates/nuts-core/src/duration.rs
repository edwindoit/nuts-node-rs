//! Non-negative Go time.Duration values used by the pinned flags. Units are
//! case-sensitive. Each component is truncated to a whole nanosecond.
use std::time::Duration;

fn digits(input: &str) -> (&str, &str) {
    input.split_at(input.bytes().take_while(u8::is_ascii_digit).count())
}

pub(super) fn parse(text: &str) -> Option<Duration> {
    let mut rest = text.strip_prefix('+').unwrap_or(text);
    if rest == "0" || text == "-0" {
        return Some(Duration::ZERO);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total = 0u64;
    while !rest.is_empty() {
        let (whole, tail) = digits(rest);
        let (fraction, tail) = tail.strip_prefix('.').map_or(("", tail), digits);
        if whole.is_empty() && fraction.is_empty() {
            return None;
        }
        let end = tail
            .find(|c: char| c == '.' || c.is_ascii_digit())
            .unwrap_or(tail.len());
        let unit: u64 = match &tail[..end] {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        if !whole.is_empty() {
            total = total.checked_add(whole.parse::<u64>().ok()?.checked_mul(unit)?)?;
        }
        if !fraction.is_empty() {
            // Decimal point shifts use widened integers to preserve exact
            // boundaries for normal subsecond timeouts, including 1ns.
            let fraction = &fraction[..fraction.len().min(19)];
            let scale = 10u128.pow(fraction.len() as u32);
            let ns = fraction.parse::<u128>().ok()? * u128::from(unit) / scale;
            total = total.checked_add(u64::try_from(ns).ok()?)?;
        }
        rest = &tail[end..];
    }
    (total <= i64::MAX as u64).then(|| Duration::from_nanos(total))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_duration_syntax() {
        for (input, ns) in [
            ("0", 0),
            ("+0", 0),
            ("0s", 0),
            ("1h30m", 5_400_000_000_000),
            (".05s", 50_000_000),
            ("+1.5ms2us", 1_502_000),
            ("1.s", 1_000_000_000),
            ("0.0000000019s", 1),
            ("1us2µs3μs", 6_000),
            ("0.9ns0.9ns", 0),
        ] {
            assert_eq!(parse(input), Some(Duration::from_nanos(ns)), "{input}");
        }
        for input in [
            "",
            "+",
            ".",
            "s",
            "1",
            "1w",
            "1d",
            "1S",
            "-1s",
            "+-0",
            "1 second",
            "0. s",
            "1s 2m",
            "1s2",
            "0.5.2s",
            "9223372036854775808ns",
            "18446744073709551615h",
            "18446744073709551616s",
        ] {
            assert_eq!(parse(input), None, "{input}");
        }
    }
}
