import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../../api";
import { Icon } from "../Icon";
import { StatusBadge } from "../StatusBadge";
import { pushToast } from "../Toast";
import { useI18n } from "../../i18n";
import type { ScheduledTask } from "../../types";

export function TabTasks({
  appId,
  canEdit = true,
}: {
  appId: number;
  canEdit?: boolean;
}): JSX.Element {
  const { t } = useI18n();
  const [tasks, setTasks] = useState<ScheduledTask[]>([]);
  const [name, setName] = useState("");
  const [schedule, setSchedule] = useState("*/15 * * * *");
  const [command, setCommand] = useState("");
  const [timeoutSecs, setTimeoutSecs] = useState("60");

  const load = useCallback(async () => {
    try {
      const res = await apiFetch<unknown>(`/api/apps/${appId}/tasks`);
      setTasks(extractArray<ScheduledTask>(res, ["tasks"]));
    } catch {
      // ignore
    }
  }, [appId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleAdd = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", `/api/apps/${appId}/tasks`, {
        name: name.trim(),
        cron_expr: schedule.trim(),
        command: command.trim(),
        timeout_secs: Number(timeoutSecs) || 60,
      });
      pushToast("success", t("common.created"));
      setName("");
      setCommand("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDelete = async (taskId: number) => {
    try {
      await apiJson("DELETE", `/api/apps/${appId}/tasks/${taskId}`);
      pushToast("success", t("common.deleted"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  return (
    <div class="stack tab-panel">
      <div class="card stack">
        <div>
          <div class="kicker">CRON · UTC</div>
          <h3 class="card-title" style={{ marginBottom: 0 }}>
            {t("appTasks.title")}
          </h3>
        </div>
        {canEdit && (
        <form class="stack" onSubmit={handleAdd}>
          <div class="grid-3">
            <div class="field">
              <label class="field-label">{t("appTasks.taskName")}</label>
              <input
                class="input"
                required
                value={name}
                onInput={(e) => setName((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("appTasks.cronExpr")}</label>
              <input
                class="input mono tabular-nums"
                required
                value={schedule}
                onInput={(e) => setSchedule((e.target as HTMLInputElement).value)}
              />
              <span class="field-hint">{t("appTasks.cronHint")}</span>
            </div>
            <div class="field">
              <label class="field-label">{t("appTasks.timeout")}</label>
              <input
                class="input mono tabular-nums"
                type="number"
                min={5}
                value={timeoutSecs}
                onInput={(e) => setTimeoutSecs((e.target as HTMLInputElement).value)}
              />
            </div>
          </div>

          <div class="row">
            <input
              class="input mono"
              style={{ flex: 1 }}
              required
              placeholder={t("appTasks.command")}
              value={command}
              onInput={(e) => setCommand((e.target as HTMLInputElement).value)}
            />
            <button type="submit" class="btn btn-primary btn-sm">
              <Icon name="plus" size={14} />
              <span>{t("appTasks.addTask")}</span>
            </button>
          </div>
        </form>
        )}

        {tasks.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("appTasks.noTasks")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <thead>
                <tr>
                  <th>{t("common.name")}</th>
                  <th>{t("appTasks.cronExpr")}</th>
                  <th>{t("appTasks.command")}</th>
                  <th>{t("common.status")}</th>
                  <th>{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {tasks.map((task) => {
                  const failures = task.consecutive_failures || 0;
                  const autoDisabled = !task.enabled && failures >= 10;
                  return (
                    <tr key={task.id}>
                      <td style={{ fontWeight: 600 }}>{task.name}</td>
                      <td class="mono tabular-nums">{task.cron_expr || task.schedule}</td>
                      <td class="mono">{task.command}</td>
                      <td>
                        {autoDisabled ? (
                          <StatusBadge tone="err" label={t("appTasks.autoDisabled")} />
                        ) : (
                          <StatusBadge
                            tone={task.enabled ? "ok" : "neutral"}
                            label={task.enabled ? t("common.enabled") : t("common.disabled")}
                          />
                        )}
                        {failures > 0 && (
                          <div class="muted tabular-nums" style={{ fontSize: "11.5px", marginTop: "3px" }}>
                            {t("appTasks.failures", { count: failures })}
                          </div>
                        )}
                      </td>
                      <td>
                        {canEdit && (
                          <button
                            type="button"
                            class="btn btn-ghost btn-icon btn-sm"
                            aria-label={t("common.delete")}
                            onClick={() => void handleDelete(task.id)}
                          >
                            <Icon name="trash" size={14} />
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
