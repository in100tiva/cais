import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../api";
import { Icon } from "../components/Icon";
import { StatusBadge } from "../components/StatusBadge";
import { pushToast } from "../components/Toast";
import { useI18n } from "../i18n";
import type { AppView, NotificationChannel, NotificationKind, UptimeCheck } from "../types";

export function AlertsPage(): JSX.Element {
  const { t } = useI18n();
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
        enabled: true,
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

  return (
    <div class="stack">
      <div class="page-header">
        <div>
          <h1 class="page-title">{t("alerts.title")}</h1>
          <p class="page-subtitle">{t("alerts.subtitle")}</p>
        </div>
        <div class="header-actions">
          <a href="/status" target="_blank" rel="noopener noreferrer" class="btn btn-sm">
            <Icon name="external" size={14} />
            <span>{t("alerts.openStatusPage")}</span>
          </a>
        </div>
      </div>

      <div class="card stack">
        <h2 class="card-title">{t("alerts.channelsTitle")}</h2>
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
              <select
                class="select"
                value={chKind}
                onChange={(e) => setChKind((e.target as HTMLSelectElement).value as NotificationKind)}
              >
                <option value="discord">Discord</option>
                <option value="slack">Slack</option>
                <option value="telegram">Telegram</option>
                <option value="ntfy">ntfy</option>
                <option value="resend">Resend</option>
                <option value="smtp">SMTP</option>
                <option value="webhook">Webhook</option>
              </select>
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

          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button type="submit" class="btn btn-primary btn-sm">
              <Icon name="plus" size={14} />
              <span>{t("alerts.addChannel")}</span>
            </button>
          </div>
        </form>

        {channels.length === 0 ? (
          <p class="muted" style={{ margin: 0 }}>
            {t("alerts.noChannels")}
          </p>
        ) : (
          <div class="table-wrap">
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
                        <button
                          type="button"
                          class="btn btn-sm"
                          onClick={() => void handleTestChannel(ch.id)}
                        >
                          {t("common.test")}
                        </button>
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon btn-sm"
                          aria-label={t("common.delete")}
                          onClick={() => void handleDeleteChannel(ch.id)}
                        >
                          <Icon name="trash" size={14} />
                        </button>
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
        <h2 class="card-title">{t("alerts.uptimeTitle")}</h2>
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
              <select
                class="select"
                value={mKind}
                onChange={(e) => setMKind((e.target as HTMLSelectElement).value as "http" | "tcp")}
              >
                <option value="http">HTTP / HTTPS</option>
                <option value="tcp">TCP</option>
              </select>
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
                class="input mono"
                type="number"
                min={15}
                value={mInterval}
                onInput={(e) => setMInterval((e.target as HTMLInputElement).value)}
              />
            </div>
          </div>

          <div class="row-between">
            {apps.length > 0 ? (
              <div class="row" style={{ flex: 1 }}>
                <select
                  class="select"
                  style={{ maxWidth: "280px" }}
                  aria-label={t("alerts.linkedApp")}
                  value={mAppId}
                  onChange={(e) => setMAppId((e.target as HTMLSelectElement).value)}
                >
                  <option value="">{t("alerts.linkedApp")}</option>
                  {apps.map((a) => (
                    <option key={a.id} value={String(a.id)}>
                      {a.name}
                    </option>
                  ))}
                </select>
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

        {monitors.length === 0 ? (
          <p class="muted" style={{ margin: 0 }}>
            {t("alerts.noMonitors")}
          </p>
        ) : (
          <div class="table-wrap">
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
                            <span class="mono muted" style={{ fontSize: "12px" }}>
                              {t("alerts.latency", { ms: mon.last_latency_ms })}
                            </span>
                          )}
                        </div>
                      </td>
                      <td>
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon btn-sm"
                          aria-label={t("common.delete")}
                          onClick={() => void handleDeleteMonitor(mon.id)}
                        >
                          <Icon name="trash" size={14} />
                        </button>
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
