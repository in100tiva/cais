import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { SelectMenu, type SelectOption } from "../components/dropdown";
import { Icon } from "../components/Icon";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { Toggle } from "../components/Toggle";
import { useI18n } from "../i18n";
import { hasPerm, isReadOnlyRole } from "../lib/rbac";
import type { AppView, NotificationChannel, NotificationKind, UptimeCheck, UserInfo } from "../types";

export function AlertsPage({ user }: { user: UserInfo | null }): JSX.Element {
  const { t } = useI18n();
  const canCreate = hasPerm(user, "alerts", "create");
  const canUpdate = hasPerm(user, "alerts", "update");
  const canDelete = hasPerm(user, "alerts", "delete");
  const readOnly = isReadOnlyRole(user);
  const [channels, setChannels] = useState<NotificationChannel[]>([]);
  const [monitors, setMonitors] = useState<UptimeCheck[]>([]);
  const [apps, setApps] = useState<AppView[]>([]);

  // Channel form
  const [chName, setChName] = useState("");
  const [chKind, setChKind] = useState<NotificationKind>("discord");
  const [webhookUrl, setWebhookUrl] = useState("");
  const [botToken, setBotToken] = useState("");
  const [chatId, setChatId] = useState("");
  const [topicUrl, setTopicUrl] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [fromEmail, setFromEmail] = useState("");
  const [toEmail, setToEmail] = useState("");
  const [hmacSecret, setHmacSecret] = useState("");
  const [smtpHost, setSmtpHost] = useState("");
  const [smtpPort, setSmtpPort] = useState("587");
  const [smtpUser, setSmtpUser] = useState("");
  const [smtpPass, setSmtpPass] = useState("");
  const [chEnabled, setChEnabled] = useState(true);

  // Uptime form
  const [mName, setMName] = useState("");
  const [mKind, setMKind] = useState<"http" | "tcp">("http");
  const [mTarget, setMTarget] = useState("");
  const [mInterval, setMInterval] = useState("60");
  const [mAppId, setMAppId] = useState("");

  const load = useCallback(async () => {
    const [cRes, uRes, aRes] = await Promise.allSettled([
      apiFetch<unknown>("/api/notifications"),
      apiFetch<unknown>("/api/uptime"),
      apiFetch<unknown>("/api/apps"),
    ]);
    if (cRes.status === "fulfilled") setChannels(extractArray<NotificationChannel>(cRes.value, ["channels", "notifications"]));
    if (uRes.status === "fulfilled") setMonitors(extractArray<UptimeCheck>(uRes.value, ["checks", "uptime"]));
    if (aRes.status === "fulfilled") setApps(extractArray<AppView>(aRes.value, ["apps"]));
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const buildChannelConfig = (): Record<string, unknown> => {
    switch (chKind) {
      case "telegram":
        return { bot_token: botToken.trim(), chat_id: chatId.trim() };
      case "discord":
      case "slack":
        return { webhook_url: webhookUrl.trim() };
      case "ntfy":
        return { url: topicUrl.trim() };
      case "resend":
        return { api_key: apiKey.trim(), from: fromEmail.trim(), to: toEmail.trim() };
      case "smtp":
        return {
          host: smtpHost.trim(),
          port: Number(smtpPort) || 587,
          username: smtpUser.trim(),
          password: smtpPass,
          from: fromEmail.trim(),
          to: toEmail.trim(),
        };
      case "webhook":
        return { url: webhookUrl.trim(), secret: hmacSecret.trim() || undefined };
    }
  };

  const handleAddChannel = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", "/api/notifications", {
        name: chName.trim(),
        kind: chKind,
        config: buildChannelConfig(),
        enabled: chEnabled,
      });
      pushToast("success", t("common.created"));
      setChName("");
      setWebhookUrl("");
      setBotToken("");
      setChatId("");
      setTopicUrl("");
      setApiKey("");
      setHmacSecret("");
      setSmtpPass("");
      setChEnabled(true);
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleTestChannel = async (id: number) => {
    try {
      await apiJson("POST", `/api/notifications/${id}/test`);
      pushToast("success", t("alerts.testSent"));
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteChannel = async (id: number) => {
    try {
      await apiJson("DELETE", `/api/notifications/${id}`);
      pushToast("success", t("common.deleted"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleAddMonitor = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", "/api/uptime", {
        name: mName.trim(),
        kind: mKind,
        target: mTarget.trim(),
        interval_secs: Number(mInterval) || 60,
        app_id: mAppId ? Number(mAppId) : null,
      });
      pushToast("success", t("common.created"));
      setMName("");
      setMTarget("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteMonitor = async (id: number) => {
    try {
      await apiJson("DELETE", `/api/uptime/${id}`);
      pushToast("success", t("common.deleted"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const channelKindOptions: SelectOption[] = [
    { value: "discord", label: "Discord" },
    { value: "slack", label: "Slack" },
    { value: "telegram", label: "Telegram" },
    { value: "ntfy", label: "ntfy" },
    { value: "resend", label: "Resend" },
    { value: "smtp", label: "SMTP" },
    { value: "webhook", label: "Webhook" },
  ];

  const monitorKindOptions: SelectOption[] = [
    { value: "http", label: "HTTP / HTTPS" },
    { value: "tcp", label: "TCP" },
  ];

  const appOptions: SelectOption[] = [
    { value: "", label: t("alerts.linkedApp") },
    ...apps.map((a) => ({ value: String(a.id), label: a.name })),
  ];

  return (
    <div class="stack screen-in">
      <div class="page-header">
        <div>
          <div class="kicker">UPTIME · NOTIFY</div>
          <h1 class="page-title serif-title">{t("alerts.title")}</h1>
          <p class="page-subtitle">{t("alerts.subtitle")}</p>
        </div>
        <div class="header-actions">
          {readOnly && (
            <span class="badge badge-readonly">
              <Icon name="eye" size={12} />
              <span>{t("rbac.readOnlyInternPill")}</span>
            </span>
          )}
          <a href="/status" target="_blank" rel="noopener noreferrer" class="btn btn-sm">
            <Icon name="external" size={14} />
            <span>{t("alerts.openStatusPage")}</span>
          </a>
        </div>
      </div>

      <div class="card stack">
        <div>
          <div class="kicker">01 · CHANNELS</div>
          <h2 class="card-title" style={{ marginBottom: 0 }}>
            {t("alerts.channelsTitle")}
          </h2>
        </div>
        {canCreate && (
        <form class="stack" onSubmit={handleAddChannel}>
          <div class="grid-2">
            <div class="field">
              <label class="field-label">{t("common.name")}</label>
              <input
                class="input"
                required
                value={chName}
                onInput={(e) => setChName((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("alerts.channelKind")}</label>
              <SelectMenu
                value={chKind}
                options={channelKindOptions}
                onChange={(v) => setChKind(v as NotificationKind)}
                ariaLabel={t("alerts.channelKind")}
              />
            </div>
          </div>

          {(chKind === "discord" || chKind === "slack" || chKind === "webhook") && (
            <div class="grid-2">
              <div class="field">
                <label class="field-label">{t("alerts.fieldWebhookUrl")}</label>
                <input
                  class="input mono"
                  type="url"
                  required
                  value={webhookUrl}
                  onInput={(e) => setWebhookUrl((e.target as HTMLInputElement).value)}
                />
              </div>
              {chKind === "webhook" && (
                <div class="field">
                  <label class="field-label">{t("alerts.fieldSecret")}</label>
                  <input
                    class="input mono"
                    type="password"
                    value={hmacSecret}
                    onInput={(e) => setHmacSecret((e.target as HTMLInputElement).value)}
                  />
                </div>
              )}
            </div>
          )}

          {chKind === "telegram" && (
            <div class="grid-2">
              <div class="field">
                <label class="field-label">{t("alerts.fieldBotToken")}</label>
                <input
                  class="input mono"
                  type="password"
                  required
                  value={botToken}
                  onInput={(e) => setBotToken((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="field">
                <label class="field-label">{t("alerts.fieldChatId")}</label>
                <input
                  class="input mono"
                  required
                  value={chatId}
                  onInput={(e) => setChatId((e.target as HTMLInputElement).value)}
                />
              </div>
            </div>
          )}

          {chKind === "ntfy" && (
            <div class="field">
              <label class="field-label">{t("alerts.fieldTopicUrl")}</label>
              <input
                class="input mono"
                type="url"
                required
                placeholder="https://ntfy.sh/cais-alerts"
                value={topicUrl}
                onInput={(e) => setTopicUrl((e.target as HTMLInputElement).value)}
              />
            </div>
          )}

          {chKind === "resend" && (
            <div class="grid-3">
              <div class="field">
                <label class="field-label">{t("alerts.fieldApiKey")}</label>
                <input
                  class="input mono"
                  type="password"
                  required
                  value={apiKey}
                  onInput={(e) => setApiKey((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="field">
                <label class="field-label">{t("alerts.fieldFromEmail")}</label>
                <input
                  class="input"
                  type="email"
                  required
                  value={fromEmail}
                  onInput={(e) => setFromEmail((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="field">
                <label class="field-label">{t("alerts.fieldToEmail")}</label>
                <input
                  class="input"
                  type="email"
                  required
                  value={toEmail}
                  onInput={(e) => setToEmail((e.target as HTMLInputElement).value)}
                />
              </div>
            </div>
          )}

          {chKind === "smtp" && (
            <div class="grid-3">
              <div class="field">
                <label class="field-label">{t("alerts.fieldSmtpHost")}</label>
                <input
                  class="input mono"
                  required
                  value={smtpHost}
                  onInput={(e) => setSmtpHost((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="field">
                <label class="field-label">{t("alerts.fieldSmtpPort")}</label>
                <input
                  class="input mono"
                  type="number"
                  required
                  value={smtpPort}
                  onInput={(e) => setSmtpPort((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="field">
                <label class="field-label">{t("alerts.fieldSmtpUser")}</label>
                <input
                  class="input"
                  value={smtpUser}
                  onInput={(e) => setSmtpUser((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="field">
                <label class="field-label">{t("alerts.fieldSmtpPass")}</label>
                <input
                  class="input"
                  type="password"
                  value={smtpPass}
                  onInput={(e) => setSmtpPass((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="field">
                <label class="field-label">{t("alerts.fieldFromEmail")}</label>
                <input
                  class="input"
                  type="email"
                  required
                  value={fromEmail}
                  onInput={(e) => setFromEmail((e.target as HTMLInputElement).value)}
                />
              </div>
              <div class="field">
                <label class="field-label">{t("alerts.fieldToEmail")}</label>
                <input
                  class="input"
                  type="email"
                  required
                  value={toEmail}
                  onInput={(e) => setToEmail((e.target as HTMLInputElement).value)}
                />
              </div>
            </div>
          )}

          <div class="row-between">
            <Toggle
              checked={chEnabled}
              onChange={setChEnabled}
              label={t("common.enabled")}
            />
            <button type="submit" class="btn btn-primary btn-sm">
              <Icon name="plus" size={14} />
              <span>{t("alerts.addChannel")}</span>
            </button>
          </div>
        </form>
        )}

        {channels.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("alerts.noChannels")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <tbody>
                {channels.map((ch) => (
                  <tr key={ch.id}>
                    <td style={{ fontWeight: 650 }}>{ch.name}</td>
                    <td>
                      <span class="badge mono">{ch.kind}</span>
                    </td>
                    <td>
                      <StatusBadge
                        tone={ch.enabled ? "ok" : "neutral"}
                        label={ch.enabled ? t("common.enabled") : t("common.disabled")}
                      />
                    </td>
                    <td style={{ textAlign: "right" }}>
                      <div class="row" style={{ justifyContent: "flex-end", gap: "6px" }}>
                        {canUpdate && (
                          <button
                            type="button"
                            class="btn btn-sm"
                            onClick={() => void handleTestChannel(ch.id)}
                          >
                            {t("common.test")}
                          </button>
                        )}
                        {canDelete && (
                          <button
                            type="button"
                            class="btn btn-ghost btn-icon btn-sm"
                            aria-label={t("common.delete")}
                            onClick={() => void handleDeleteChannel(ch.id)}
                          >
                            <Icon name="trash" size={14} />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div class="card stack">
        <div>
          <div class="kicker">02 · HEALTH MONITORS</div>
          <h2 class="card-title" style={{ marginBottom: 0 }}>
            {t("alerts.uptimeTitle")}
          </h2>
        </div>
        {canCreate && (
        <form class="stack" onSubmit={handleAddMonitor}>
          <div class="grid-4">
            <div class="field">
              <label class="field-label">{t("common.name")}</label>
              <input
                class="input"
                required
                value={mName}
                onInput={(e) => setMName((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("alerts.monitorKind")}</label>
              <SelectMenu
                value={mKind}
                options={monitorKindOptions}
                onChange={(v) => setMKind(v as "http" | "tcp")}
                ariaLabel={t("alerts.monitorKind")}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("alerts.monitorTarget")}</label>
              <input
                class="input mono"
                required
                placeholder="https://app.example.com/healthz"
                value={mTarget}
                onInput={(e) => setMTarget((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("alerts.intervalSecs")}</label>
              <input
                class="input mono tabular-nums"
                type="number"
                min={15}
                value={mInterval}
                onInput={(e) => setMInterval((e.target as HTMLInputElement).value)}
              />
            </div>
          </div>

          <div class="row-between">
            {apps.length > 0 ? (
              <div style={{ flex: 1, maxWidth: "300px" }}>
                <SelectMenu
                  value={mAppId}
                  options={appOptions}
                  onChange={setMAppId}
                  searchable={appOptions.length >= 8}
                  ariaLabel={t("alerts.linkedApp")}
                />
              </div>
            ) : (
              <span />
            )}
            <button type="submit" class="btn btn-primary btn-sm">
              <Icon name="plus" size={14} />
              <span>{t("alerts.addMonitor")}</span>
            </button>
          </div>
        </form>
        )}

        {monitors.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("alerts.noMonitors")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <thead>
                <tr>
                  <th>{t("common.name")}</th>
                  <th>{t("alerts.monitorTarget")}</th>
                  <th>{t("common.status")}</th>
                  <th>{t("common.actions")}</th>
                </tr>
              </thead>
              <tbody>
                {monitors.map((mon) => {
                  const st = mon.status || mon.last_status || "unknown";
                  const tone = st === "up" ? "ok" : st === "down" ? "err" : "neutral";
                  const label =
                    st === "up"
                      ? t("alerts.statusUp")
                      : st === "down"
                        ? t("alerts.statusDown")
                        : t("alerts.statusUnknown");
                  return (
                    <tr key={mon.id}>
                      <td style={{ fontWeight: 650 }}>
                        {mon.name}
                        <span class="badge mono" style={{ marginLeft: "8px" }}>
                          {mon.kind}
                        </span>
                      </td>
                      <td class="mono" style={{ fontSize: "12.5px" }}>
                        {mon.target}
                      </td>
                      <td>
                        <div class="row" style={{ gap: "8px" }}>
                          <StatusBadge tone={tone} label={label} />
                          {mon.last_latency_ms != null && (
                            <span class="mono tabular-nums muted" style={{ fontSize: "12px" }}>
                              {t("alerts.latency", { ms: mon.last_latency_ms })}
                            </span>
                          )}
                        </div>
                      </td>
                      <td>
                        {canDelete && (
                          <button
                            type="button"
                            class="btn btn-ghost btn-icon btn-sm"
                            aria-label={t("common.delete")}
                            onClick={() => void handleDeleteMonitor(mon.id)}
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
