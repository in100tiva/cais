import { useCallback, useEffect, useState } from "preact/hooks";
import type { JSX } from "preact";
import { apiFetch, apiJson, extractArray } from "../../api";
import { Icon } from "../Icon";
import { pushToast } from "../Toast";
import { Toggle } from "../Toggle";
import { useI18n } from "../../i18n";
import type { AppVolume, InlineFile } from "../../types";

export function TabVolumesFiles({
  appId,
  canEdit = true,
}: {
  appId: number;
  canEdit?: boolean;
}): JSX.Element {
  const { t } = useI18n();
  const [volumes, setVolumes] = useState<AppVolume[]>([]);
  const [files, setFiles] = useState<InlineFile[]>([]);

  const [volName, setVolName] = useState("");
  const [containerPath, setContainerPath] = useState("");
  const [readOnly, setReadOnly] = useState(false);

  const [filePath, setFilePath] = useState("");
  const [fileMode, setFileMode] = useState("0644");
  const [fileContent, setFileContent] = useState("");

  const load = useCallback(async () => {
    const [vRes, fRes] = await Promise.allSettled([
      apiFetch<unknown>(`/api/apps/${appId}/volumes`),
      apiFetch<unknown>(`/api/apps/${appId}/files`),
    ]);
    if (vRes.status === "fulfilled") setVolumes(extractArray<AppVolume>(vRes.value, ["volumes"]));
    if (fRes.status === "fulfilled") setFiles(extractArray<InlineFile>(fRes.value, ["files"]));
  }, [appId]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleAddVolume = async (e: Event) => {
    e.preventDefault();
    try {
      await apiJson("POST", `/api/apps/${appId}/volumes`, {
        name: volName.trim(),
        container_path: containerPath.trim(),
        read_only: readOnly,
      });
      pushToast("success", t("common.created"));
      setVolName("");
      setContainerPath("");
      setReadOnly(false);
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteVolume = async (volId: number) => {
    try {
      await apiJson("DELETE", `/api/apps/${appId}/volumes/${volId}`);
      pushToast("success", t("common.deleted"));
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleAddFile = async (e: Event) => {
    e.preventDefault();
    const parsedMode = parseInt(fileMode.trim() || "644", 8);
    try {
      await apiJson("POST", `/api/apps/${appId}/files`, {
        container_path: filePath.trim(),
        content: fileContent,
        mode: Number.isNaN(parsedMode) ? 0o644 : parsedMode,
      });
      pushToast("success", t("common.saved"));
      setFilePath("");
      setFileContent("");
      void load();
    } catch (err) {
      pushToast("error", (err as Error).message);
    }
  };

  const handleDeleteFile = async (fileId: number) => {
    try {
      await apiJson("DELETE", `/api/apps/${appId}/files/${fileId}`);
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
          <div class="kicker">01 · VOLUMES</div>
          <h3 class="card-title" style={{ marginBottom: 0 }}>
            {t("appStorage.volumesTitle")}
          </h3>
        </div>
        {canEdit && (
        <form class="stack" onSubmit={handleAddVolume}>
          <div class="grid-2">
            <input
              class="input mono"
              required
              placeholder={t("appStorage.volName")}
              value={volName}
              onInput={(e) => setVolName((e.target as HTMLInputElement).value)}
            />
            <input
              class="input mono"
              required
              placeholder={t("appStorage.containerPath")}
              value={containerPath}
              onInput={(e) => setContainerPath((e.target as HTMLInputElement).value)}
            />
          </div>
          <div class="row-between">
            <Toggle
              checked={readOnly}
              onChange={setReadOnly}
              label={t("appStorage.readOnly")}
            />
            <button type="submit" class="btn btn-primary btn-sm">
              <Icon name="plus" size={14} />
              <span>{t("appStorage.addVolume")}</span>
            </button>
          </div>
        </form>
        )}

        {volumes.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("appStorage.noVolumes")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <tbody>
                {volumes.map((v) => (
                  <tr key={v.id}>
                    <td class="mono" style={{ fontWeight: 600 }}>
                      {v.name}
                    </td>
                    <td class="mono">{v.container_path}</td>
                    <td>
                      <span class="badge">
                        {v.read_only ? t("appStorage.readOnlyBadge") : t("appStorage.readWriteBadge")}
                      </span>
                    </td>
                    <td style={{ textAlign: "right" }}>
                      {canEdit && (
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon btn-sm"
                          aria-label={t("common.delete")}
                          onClick={() => void handleDeleteVolume(v.id)}
                        >
                          <Icon name="trash" size={14} />
                        </button>
                      )}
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
          <div class="kicker">02 · INLINE MOUNT</div>
          <h3 class="card-title" style={{ marginBottom: 0 }}>
            {t("appStorage.filesTitle")}
          </h3>
        </div>
        {canEdit && (
        <form class="stack" onSubmit={handleAddFile}>
          <div class="grid-2">
            <div class="field">
              <label class="field-label">{t("appStorage.filePath")}</label>
              <input
                class="input mono"
                required
                placeholder="/app/config.json"
                value={filePath}
                onInput={(e) => setFilePath((e.target as HTMLInputElement).value)}
              />
            </div>
            <div class="field">
              <label class="field-label">{t("appStorage.fileMode")}</label>
              <input
                class="input mono tabular-nums"
                value={fileMode}
                onInput={(e) => setFileMode((e.target as HTMLInputElement).value)}
              />
            </div>
          </div>
          <div class="field">
            <label class="field-label">{t("appStorage.fileContent")}</label>
            <textarea
              class="textarea mono"
              required
              value={fileContent}
              onInput={(e) => setFileContent((e.target as HTMLTextAreaElement).value)}
            />
          </div>
          <div class="row" style={{ justifyContent: "flex-end" }}>
            <button type="submit" class="btn btn-primary btn-sm">
              <Icon name="plus" size={14} />
              <span>{t("appStorage.addFile")}</span>
            </button>
          </div>
        </form>
        )}

        {files.length === 0 ? (
          <p class="muted" style={{ margin: 0, paddingTop: "12px", borderTop: "1px solid var(--border)" }}>
            {t("appStorage.noFiles")}
          </p>
        ) : (
          <div style={{ overflowX: "auto", borderTop: "1px solid var(--border)" }}>
            <table class="table">
              <tbody>
                {files.map((f) => (
                  <tr key={f.id}>
                    <td class="mono" style={{ fontWeight: 600 }}>
                      {f.container_path}
                    </td>
                    <td class="mono tabular-nums muted">
                      {typeof f.mode === "number" ? `0${f.mode.toString(8)}` : "0644"}
                    </td>
                    <td style={{ textAlign: "right" }}>
                      {canEdit && (
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon btn-sm"
                          aria-label={t("common.delete")}
                          onClick={() => void handleDeleteFile(f.id)}
                        >
                          <Icon name="trash" size={14} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
