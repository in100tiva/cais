//! Parser e avaliador de expressões cron de 5 campos (`min hour dom month dow`) em UTC.

/// Valida uma expressão cron padrão de 5 campos (`min hour dom month dow`).
pub fn validate_cron(expr: &str) -> Result<(), String> {
    parse_cron(expr).map(|_| ())
}

/// Verifica se o timestamp Unix (segundos em UTC) casa com a expressão cron de 5 campos.
pub fn matches_unix(expr: &str, unix_secs: i64) -> Result<bool, String> {
    let spec = parse_cron(expr)?;
    let (month, day, hour, minute, dow) = unix_to_utc_fields(unix_secs);
    let min_ok = spec.minutes.contains(minute);
    let hour_ok = spec.hours.contains(hour);
    let mon_ok = spec.months.contains(month);
    let day_ok = match (spec.dom.is_wildcard, spec.dow.is_wildcard) {
        (false, false) => spec.dom.contains(day) || spec.dow.contains(dow),
        _ => spec.dom.contains(day) && spec.dow.contains(dow),
    };
    Ok(min_ok && hour_ok && mon_ok && day_ok)
}

#[derive(Clone)]
struct FieldSet {
    mask: u64,
    is_wildcard: bool,
}

impl FieldSet {
    fn contains(&self, value: u8) -> bool {
        value < 64 && (self.mask & (1u64 << value)) != 0
    }
}

struct CronSpec {
    minutes: FieldSet,
    hours: FieldSet,
    dom: FieldSet,
    months: FieldSet,
    dow: FieldSet,
}

fn parse_cron(expr: &str) -> Result<CronSpec, String> {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return Err(format!("cron deve ter 5 campos (min hour dom month dow), recebido {}", parts.len()));
    }
    let minutes = parse_field(parts[0], 0, 59, false)?;
    let hours = parse_field(parts[1], 0, 23, false)?;
    let dom = parse_field(parts[2], 1, 31, false)?;
    let months = parse_field(parts[3], 1, 12, false)?;
    let dow = parse_field(parts[4], 0, 7, true)?;
    Ok(CronSpec { minutes, hours, dom, months, dow })
}

fn parse_field(raw: &str, min: u8, max: u8, wrap_sunday: bool) -> Result<FieldSet, String> {
    if raw == "*" {
        let mut mask = 0u64;
        for v in min..=max {
            let bit = if wrap_sunday && v == 7 { 0 } else { v };
            mask |= 1u64 << bit;
        }
        return Ok(FieldSet { mask, is_wildcard: true });
    }

    let mut mask = 0u64;
    for item in raw.split(',') {
        if item.is_empty() {
            return Err(format!("item vazio em campo cron '{raw}'"));
        }
        let (range_part, step) = match item.split_once('/') {
            Some((r, s)) => {
                let step = s.parse::<u8>().map_err(|_| format!("step inválido em '{item}'"))?;
                if step == 0 {
                    return Err(format!("step 0 inválido em '{item}'"));
                }
                (r, step)
            }
            None => (item, 1),
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let a = parse_bound(a, min, max)?;
            let b = parse_bound(b, min, max)?;
            if a > b {
                return Err(format!("intervalo invertido em '{item}'"));
            }
            (a, b)
        } else {
            let v = parse_bound(range_part, min, max)?;
            if item.contains('/') { (v, max) } else { (v, v) }
        };

        let mut v = start;
        while v <= end {
            let bit = if wrap_sunday && v == 7 { 0 } else { v };
            mask |= 1u64 << bit;
            v = match v.checked_add(step) {
                Some(next) => next,
                None => break,
            };
        }
    }

    Ok(FieldSet { mask, is_wildcard: false })
}

fn parse_bound(s: &str, min: u8, max: u8) -> Result<u8, String> {
    let v = s.parse::<u8>().map_err(|_| format!("valor cron inválido: '{s}'"))?;
    if v < min || v > max {
        return Err(format!("valor cron {v} fora da faixa {min}..={max}"));
    }
    Ok(v)
}

/// Algoritmo civil-from-days (Howard Hinnant) em UTC: retorna `(month, day, hour, minute, dow)`.
fn unix_to_utc_fields(unix_secs: i64) -> (u8, u8, u8, u8, u8) {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = (secs_of_day / 3_600) as u8;
    let minute = ((secs_of_day % 3_600) / 60) as u8;

    // 1970-01-01 foi quinta-feira (4).
    let dow = (days + 4).rem_euclid(7) as u8;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
    (month, day, hour, minute, dow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_syntax_and_rejects_bad_expressions() {
        for good in ["* * * * *", "*/5 * * * *", "0 3 * * 0", "0 3 * * 7", "15,45 9-17/2 1-15 1,6,12 1-5"] {
            validate_cron(good).unwrap();
        }
        for bad in [
            "",
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * 32 * *",
            "* * * 0 *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "10-5 * * * *",
            "1,,2 * * * *",
            "abc * * * *",
        ] {
            assert!(validate_cron(bad).is_err(), "deveria rejeitar {bad:?}");
        }
    }

    #[test]
    fn matches_leap_day_new_year_and_sunday_0_and_7() {
        // 2024-02-29 00:00:00 UTC (quinta-feira, dow = 4)
        let leap_day = 1_709_164_800;
        assert!(matches_unix("0 0 29 2 *", leap_day).unwrap());
        assert!(matches_unix("0 0 * * 4", leap_day).unwrap());
        assert!(!matches_unix("0 0 28 2 *", leap_day).unwrap());

        // 2025-12-31 23:59:00 UTC -> 2026-01-01 00:00:00 UTC
        let nye = 1_767_225_540;
        let nyd = 1_767_225_600;
        assert!(matches_unix("59 23 31 12 *", nye).unwrap());
        assert!(matches_unix("0 0 1 1 *", nyd).unwrap());
        assert!(!matches_unix("0 0 1 1 *", nye).unwrap());

        // 2026-01-04 12:30:00 UTC (domingo)
        let sunday = 1_767_529_800;
        assert!(matches_unix("30 12 * * 0", sunday).unwrap());
        assert!(matches_unix("30 12 * * 7", sunday).unwrap());
        assert!(!matches_unix("30 12 * * 1-5", sunday).unwrap());

        // Semântica Vixie: se DOM e DOW são ambos restritos, vale OR.
        // 2026-01-01 é quinta (dow 4), dia 1: casa dom=15 OR dow=4.
        assert!(matches_unix("0 0 15 * 4", nyd).unwrap());
        assert!(matches_unix("0 0 1 * 0", nyd).unwrap());
        assert!(!matches_unix("0 0 15 * 0", nyd).unwrap());
    }

    #[test]
    fn matches_steps_and_ranges() {
        // 2026-01-05 10:15:00 UTC (segunda = 1)
        let mon_10_15 = 1_767_608_100;
        assert!(matches_unix("*/15 8-18/2 * * 1-5", mon_10_15).unwrap());
        assert!(!matches_unix("*/15 9-17/2 * * 1-5", mon_10_15).unwrap());
    }
}
