//! Loop de agendamento (30s): cron backups, tasks em containers (auto-disable 10 falhas/24h),
//! uptime checks HTTP/TCP, coleta de métricas `/proc` e Docker cleanup automático.

use crate::cron::matches_unix;
use crate::db::{Db, ScheduledTask, UptimeCheck};
use crate::deploy::{Ctx, build_scrubber};
use crate::notify::{ChannelKind, NotifyEvent, NotifyThrottle, send_notification};
use serde::Serialize;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpStream;
use tokio::process::Command;

const TICK_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_CLEANUP_THRESHOLD_PCT: u8 = 85;

#[derive(Debug, Clone, Serialize)]
pub struct HostMetrics {
    pub cpu_pct: f64,
    pub memory_used_mb: u64,
    pub memory_total_mb: u64,
    pub disk_used_gb: f64,
    pub disk_total_gb: f64,
    pub uptime_secs: u64,
}

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

pub fn parse_channel_kind(kind: &str) -> Option<ChannelKind> {
    match kind {
        "telegram" => Some(ChannelKind::Telegram),
        "discord" => Some(ChannelKind::Discord),
        "slack" => Some(ChannelKind::Slack),
        "ntfy" => Some(ChannelKind::Ntfy),
        "resend" => Some(ChannelKind::Resend),
        "smtp" => Some(ChannelKind::Smtp),
        "webhook" => Some(ChannelKind::Webhook),
        _ => None,
    }
}

pub async fn dispatch_event(
    db: &Db,
    throttle: &NotifyThrottle,
    kind: &str,
    title: &str,
    body: &str,
    app: Option<&str>,
    severity: &str,
) {
    let Ok(channels) = db.notification_channels() else { return };
    let event = NotifyEvent {
        kind: kind.to_string(),
        title: title.to_string(),
        body: body.to_string(),
        app: app.map(str::to_string),
        severity: severity.to_string(),
        timestamp: now_unix().max(0) as u64,
    };
    for ch in channels {
        if !ch.enabled {
            continue;
        }
        if !ch.events.is_empty() && !ch.events.iter().any(|e| e == kind) {
            continue;
        }
        let Some(ck) = parse_channel_kind(&ch.kind) else { continue };
        let key = format!("{}:{kind}:{}", ch.id, app.unwrap_or(""));
        if !throttle.should_send(&key) {
            continue;
        }
        if let Err(e) = send_notification(ck, &ch.config_json, &event).await {
            log!("cais: falha enviando notificação para '{}': {e}", ch.name);
        }
    }
}

pub fn parse_proc_stat_totals(content: &str) -> Option<(u64, u64)> {
    let line = content.lines().next()?.strip_prefix("cpu ")?;
    let vals: Vec<u64> = line.split_whitespace().filter_map(|s| s.parse().ok()).collect();
    if vals.len() < 4 {
        return None;
    }
    let idle = vals[3] + vals.get(4).copied().unwrap_or(0);
    let total: u64 = vals.iter().sum();
    Some((idle, total))
}

pub fn parse_proc_meminfo(content: &str) -> (u64, u64) {
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    let mut free_kb = 0u64;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next().and_then(|s| s.parse::<u64>().ok()) else { continue };
        match key {
            "MemTotal:" => total_kb = val,
            "MemAvailable:" => avail_kb = val,
            "MemFree:" => free_kb = val,
            _ => {}
        }
    }
    let avail = if avail_kb > 0 { avail_kb } else { free_kb };
    let used_kb = total_kb.saturating_sub(avail);
    (used_kb / 1024, total_kb / 1024)
}

pub fn parse_proc_uptime(content: &str) -> u64 {
    content.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()).map(|f| f.max(0.0) as u64).unwrap_or(0)
}

pub fn parse_df_pk(output: &str) -> Option<(f64, f64)> {
    let line = output.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let total_kb: f64 = cols[1].parse().ok()?;
    let used_kb: f64 = cols[2].parse().ok()?;
    let gb = |kb: f64| ((kb / 1_048_576.0) * 100.0).round() / 100.0;
    Some((gb(used_kb), gb(total_kb)))
}

static PREV_CPU: OnceLock<Mutex<Option<(u64, u64)>>> = OnceLock::new();

pub async fn collect_host_metrics(data_dir: &Path) -> HostMetrics {
    let cpu_pct = tokio::task::spawn_blocking(|| {
        let cur = std::fs::read_to_string("/proc/stat").ok().and_then(|s| parse_proc_stat_totals(&s));
        let cache = PREV_CPU.get_or_init(|| Mutex::new(None));
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        let prev = match *guard {
            Some(p) => Some(p),
            None => {
                std::thread::sleep(Duration::from_millis(120));
                cur.and_then(|c| {
                    *guard = Some(c);
                    None
                })
            }
        };
        let fresh = std::fs::read_to_string("/proc/stat").ok().and_then(|s| parse_proc_stat_totals(&s));
        if let (Some((pi, pt)), Some((ni, nt))) = (prev.or(cur), fresh) {
            *guard = Some((ni, nt));
            let dt = nt.saturating_sub(pt);
            let di = ni.saturating_sub(pi);
            if dt > 0 {
                let pct = (dt.saturating_sub(di) as f64 / dt as f64) * 100.0;
                return (pct * 10.0).round() / 10.0;
            }
        }
        0.0
    })
    .await
    .unwrap_or(0.0);

    let (memory_used_mb, memory_total_mb) =
        tokio::fs::read_to_string("/proc/meminfo").await.ok().map(|s| parse_proc_meminfo(&s)).unwrap_or((0, 0));

    let uptime_secs = tokio::fs::read_to_string("/proc/uptime").await.ok().map(|s| parse_proc_uptime(&s)).unwrap_or(0);

    let (disk_used_gb, disk_total_gb) =
        match Command::new("df").args(["-Pk", &data_dir.to_string_lossy()]).stdin(Stdio::null()).output().await {
            Ok(out) if out.status.success() => parse_df_pk(&String::from_utf8_lossy(&out.stdout)).unwrap_or((0.0, 0.0)),
            _ => (0.0, 0.0),
        };

    HostMetrics { cpu_pct, memory_used_mb, memory_total_mb, disk_used_gb, disk_total_gb, uptime_secs }
}

async fn run_task_once(ctx: &Ctx, task: &ScheduledTask, now: i64, throttle: &NotifyThrottle) {
    let Ok(Some(app)) = ctx.db.app(task.app_id) else { return };
    let Some(ref container) = app.container else {
        let auto_off = ctx.db.record_task_run(task.id, now, false, "app sem container ativo").unwrap_or(false);
        if auto_off {
            dispatch_event(
                &ctx.db,
                throttle,
                "task_auto_disabled",
                &format!("Tarefa '{}' desativada automaticamente", task.name),
                "Desativada após 10 falhas seguidas em 24h.",
                Some(&app.name),
                "warning",
            )
            .await;
        }
        return;
    };

    let scrubber = build_scrubber(&app);
    let fut = Command::new(&ctx.docker)
        .args(["exec", container, "/bin/sh", "-c", &task.command])
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let (ok, output) = match tokio::time::timeout(Duration::from_secs(task.timeout_secs), fut).await {
        Ok(Ok(out)) => {
            let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            let scrubbed = scrubber.scrub(&combined);
            let trimmed: String = scrubbed.chars().take(4096).collect();
            (out.status.success(), trimmed)
        }
        Ok(Err(e)) => (false, format!("falha ao executar docker exec: {e}")),
        Err(_) => (false, format!("timeout após {} s", task.timeout_secs)),
    };

    let auto_disabled = ctx.db.record_task_run(task.id, now, ok, &output).unwrap_or(false);
    if auto_disabled {
        dispatch_event(
            &ctx.db,
            throttle,
            "task_auto_disabled",
            &format!("Tarefa '{}' desativada automaticamente", task.name),
            &format!("A tarefa atingiu 10 falhas consecutivas em 24h. Última saída: {output}"),
            Some(&app.name),
            "warning",
        )
        .await;
    }
}

async fn run_uptime_check(ctx: &Ctx, chk: &UptimeCheck, now: i64, throttle: &NotifyThrottle) {
    static HTTP_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    let timeout = Duration::from_secs(chk.timeout_secs.max(1));
    let t0 = Instant::now();
    let (ok, code, err) = match chk.kind.as_str() {
        "tcp" => match tokio::time::timeout(timeout, TcpStream::connect(&chk.target)).await {
            Ok(Ok(_)) => (true, None, None),
            Ok(Err(e)) => (false, None, Some(e.to_string())),
            Err(_) => (false, None, Some("timeout TCP".into())),
        },
        _ => {
            let client = HTTP_CLIENT.get_or_init(|| {
                reqwest::Client::builder().redirect(reqwest::redirect::Policy::limited(5)).build().unwrap_or_default()
            });
            match client.get(&chk.target).timeout(timeout).send().await {
                Ok(resp) => {
                    let st = resp.status().as_u16();
                    let ok =
                        if chk.expected_status == 0 { (200..400).contains(&st) } else { st == chk.expected_status };
                    let err = (!ok).then(|| format!("HTTP {st} (esperado {})", chk.expected_status));
                    (ok, Some(st), err)
                }
                Err(e) => (false, None, Some(e.to_string())),
            }
        }
    };
    let latency_ms = t0.elapsed().as_millis() as i64;
    if let Ok(Some((prev, next))) = ctx.db.record_uptime_sample(chk.id, ok, code, latency_ms, err.as_deref(), now)
        && prev != next
    {
        if next == "down" {
            dispatch_event(
                &ctx.db,
                throttle,
                "uptime_down",
                &format!("Monitor '{}' fora do ar", chk.name),
                err.as_deref().unwrap_or("falha de verificação"),
                None,
                "critical",
            )
            .await;
        } else if prev == "down" && next == "up" {
            dispatch_event(
                &ctx.db,
                throttle,
                "uptime_up",
                &format!("Monitor '{}' recuperado", chk.name),
                &format!("Latência atual: {latency_ms} ms"),
                None,
                "info",
            )
            .await;
        }
    }
}

pub async fn tick(ctx: &Ctx, throttle: &NotifyThrottle) {
    let now = now_unix();
    let cur_min = now.div_euclid(60);

    // 1. Backups agendados (sem duplicar no mesmo minuto).
    if let Ok(schedules) = ctx.db.backup_schedules() {
        for sched in schedules {
            if !sched.enabled {
                continue;
            }
            if sched.last_run_at.is_some_and(|t| t.div_euclid(60) == cur_min) {
                continue;
            }
            if matches_unix(&sched.cron_expr, now) == Ok(true) {
                let _ = ctx.db.mark_backup_schedule_ran(sched.id, now);
                if let Err(e) = crate::backups::run_schedule(ctx, sched.id).await {
                    dispatch_event(
                        &ctx.db,
                        throttle,
                        "backup_failed",
                        &format!("Backup '{}' falhou", sched.name),
                        &e,
                        None,
                        "critical",
                    )
                    .await;
                }
            }
        }
    }

    // 2. Tarefas cron em containers.
    if let Ok(tasks) = ctx.db.enabled_tasks() {
        for task in tasks {
            if task.last_run_at.is_some_and(|t| t.div_euclid(60) == cur_min) {
                continue;
            }
            if matches_unix(&task.cron_expr, now) == Ok(true) {
                run_task_once(ctx, &task, now, throttle).await;
            }
        }
    }

    // 3. Uptime checks.
    if let Ok(checks) = ctx.db.uptime_checks() {
        for chk in checks {
            if !chk.enabled {
                continue;
            }
            let due = chk.last_checked_at.is_none_or(|last| now.saturating_sub(last) >= chk.interval_secs as i64);
            if due {
                run_uptime_check(ctx, &chk, now, throttle).await;
            }
        }
    }

    // 4. Docker cleanup automático quando disco >= threshold.
    let threshold = std::env::var("CAIS_CLEANUP_THRESHOLD_PCT")
        .ok()
        .and_then(|v| v.parse::<u8>().ok())
        .unwrap_or(DEFAULT_CLEANUP_THRESHOLD_PCT);
    if let Ok(rep) = crate::deploy::docker_cleanup(ctx, Some(threshold), false).await
        && rep.ran
    {
        dispatch_event(
            &ctx.db,
            throttle,
            "disk_high",
            "Limpeza automática Docker executada",
            &format!("Uso de disco em {:?}% (limite {}%)", rep.disk_used_pct, threshold),
            None,
            "warning",
        )
        .await;
    }
}

pub async fn run(ctx: Ctx, throttle: NotifyThrottle) {
    let mut interval = tokio::time::interval(TICK_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shutdown = ctx.shutdown.clone();
    loop {
        tokio::select! {
            _ = interval.tick() => {
                if *shutdown.borrow() {
                    return;
                }
                tick(&ctx, &throttle).await;
            }
            _ = crate::deploy::wait_true(&mut shutdown) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_metrics_and_df_outputs() {
        let (idle, total) = parse_proc_stat_totals("cpu  100 10 30 800 20 0 5 0 0 0\n").unwrap();
        assert_eq!((idle, total), (820, 965));

        let mem = "MemTotal:       16384000 kB\nMemFree:         2048000 kB\nMemAvailable:    8192000 kB\n";
        assert_eq!(parse_proc_meminfo(mem), (8000, 16000));

        assert_eq!(parse_proc_uptime("12345.67 98765.43\n"), 12345);

        let df =
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 104857600 52428800 52428800 50% /\n";
        assert_eq!(parse_df_pk(df), Some((50.0, 100.0)));
    }
}
