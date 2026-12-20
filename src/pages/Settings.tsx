import { useEffect, useRef, useState } from "react";
import { AlertTriangle, ArrowUpCircle, Bell, Bot, Check, Clock, Compass, Cpu, Database, Download, Eye, FolderOpen, HardDrive, KeyRound, Languages, Monitor, Moon, Palette, PlugZap, Power, RefreshCw, Server, Sparkles, Sun, SunMoon, Terminal } from "lucide-react";
import { api, isShell, shell, type AiTestResult } from "../lib/api";
import { aiEndpointNeedsWarning } from "../lib/ai";
import { useI18n, type Lang, type MessageKey } from "../lib/i18n";
import { cls } from "../lib/format";
import { dataDirDisplay, outdatedCheckEnabled } from "../lib/settingsState";
import { useQueryState } from "../lib/router";
import { useAsync, useStore } from "../lib/store";
import { Button, CodeLine, ErrorState, PageHead, PageLoading, Switch, Tabs } from "../components/ui";
import { replayOnboarding } from "../components/Onboarding";
import { DEFAULT_UPDATE_URL, UPDATE_AUTO_EVENT, UPDATE_AUTO_KEY, UPDATE_CHECK_EVENT, autoChecksEnabled, checkForUpdates, getAppVersion, type UpdateCheckResult } from "../components/UpdateNotice";
import { isValidUpdateManifestUrl } from "../lib/updateUrl";
import { CLI_HELP_COMMAND, LICENSE_ID, PRODUCT_NAME, RELEASE_CHANNEL } from "../lib/product";

const TABS = [{ value: "general", label: "set.tab.general" }, { value: "notifications", label: "set.tab.notifications" }, { value: "background", label: "set.tab.background" }, { value: "data", label: "set.tab.data" }, { value: "ai", label: "set.tab.ai" }, { value: "about", label: "set.tab.about" }] as const;

const THEME_LABEL: Record<"system" | "light" | "dark", MessageKey> = { system: "set.themeSystem", light: "set.themeLight", dark: "set.themeDark" };

export function SettingsPage() {
  const [q, setQ] = useQueryState();
  const tab = (TABS.find((t) => t.value === q.tab)?.value ?? "general") as typeof TABS[number]["value"];
  const { theme, setTheme, toast, boot } = useStore();
  const { lang, setLang, t } = useI18n();
  const { data: settings, loading, error, reload } = useAsync(() => api.settingsGet(), []);
  const [saving, setSaving] = useState(false);
  // Real app version (Tauri shell → Vite define from package.json), never a fabricated fallback.
  const [appVersion, setAppVersion] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    getAppVersion().then((version) => { if (alive) setAppVersion(version); }).catch(() => { /* keep placeholder */ });
    return () => { alive = false; };
  }, []);
  const versionLabel = appVersion ? `v${appVersion}` : "—";

  const set = async (patch: Record<string, unknown>): Promise<boolean> => {
    setSaving(true);
    try {
      await api.settingsPatch(patch);
      reload();
      return true;
    } catch (e: any) {
      toast(e?.message ?? t("sys.actionFailed"), "error");
      return false;
    } finally {
      setSaving(false);
    }
  };
  const s = settings ?? {};

  if (error) {
    return <div className="page narrow"><PageHead title={t("set.title")} sub={t("set.sub")} /><ErrorState message={error} onRetry={reload} /></div>;
  }
  if (loading && !settings) {
    return <div className="page narrow"><PageHead title={t("set.title")} sub={t("set.sub")} /><PageLoading /></div>;
  }

  return (
    <div className="page narrow">
      <PageHead title={t("set.title")} sub={t("set.sub")} />
      <Tabs value={tab} onChange={(v) => setQ({ tab: v === "general" ? undefined : v })} tabs={TABS.map((tb) => ({ value: tb.value, label: t(tb.label as MessageKey) }))} />

      {tab === "general" ? (
        <>
          <div className="paper panel-pad">
            <SettingRow icon={<Palette size={15} />} title={t("set.appearance")} desc={t("set.appearanceDesc")}>
              <div className="seg" role="group" aria-label={t("set.appearance")}>{(numberOr(["system", "light", "dark"] as const)).map((v) => (<button key={v} type="button" className={cls(theme === v && "on")} aria-pressed={theme === v} onClick={() => setTheme(v as any)}>{v === "system" ? <SunMoon size={13} /> : v === "light" ? <Sun size={13} /> : <Moon size={13} />}{t(THEME_LABEL[v])}</button>))}</div>
            </SettingRow>
            <SettingRow icon={<Languages size={15} />} title={t("set.language")} desc={t("set.languageDesc")}>
              <select
                className="select"
                value={lang}
                onChange={(e) => setLang(e.target.value as Lang)}
                aria-label={t("set.languageAria")}
                style={{ width: 160 }}
              >
                <option value="en">{t("set.langEn")}</option>
                <option value="de">{t("set.langDe")}</option>
                <option value="ja">{t("set.langJa")}</option>
              </select>
            </SettingRow>
            <SettingRow icon={<Eye size={15} />} title={t("set.themePlatform")} desc={t("set.themePlatformDesc")}><span /></SettingRow>
            <SettingRow icon={<Compass size={15} />} title={t("set.replayTour")} desc={t("set.replayTourDesc")}>
              <Button size="sm" onClick={replayOnboarding}>{t("set.replayTourBtn")}</Button>
            </SettingRow>
            <SettingRow icon={<Terminal size={15} />} title={t("set.version")} desc={t("set.versionDesc")}><span className="mono" style={{ fontSize: 12.5 }}>{versionLabel}</span></SettingRow>
          </div>
          <UpdatesSection settings={s} onSaved={reload} />
        </>
      ) : null}

      {tab === "notifications" ? (
        <div className="paper panel-pad">
          <div className="banner info" style={{ marginTop: 0 }}><Bell size={15} /><span>{t("set.n.banner")}</span></div>
          <SettingRow icon={<Bell size={15} />} title={t("set.n.newVulns")} desc={t("set.n.newVulnsDesc")}>
            <Switch checked={boolOr(s.notify_new_feed_items, true)} onChange={(v) => set({ notify_new_feed_items: v })} label={t("set.n.switchAssetHits")} />
          </SettingRow>
          <SettingRow icon={<Power size={15} />} title={t("set.n.assetAlerts")} desc={t("set.n.assetAlertsDesc")}>
            <Switch checked={s.notify_asset_hits !== undefined ? boolOr(s.notify_asset_hits, true) : boolOr(s.notify_critical_asset_hits, true)} onChange={(v) => set({ notify_asset_hits: v })} label={t("set.n.assetAlerts")} />
          </SettingRow>
          <SettingRow icon={<Clock size={15} />} title={t("set.n.minEpss")} desc={t("set.n.minEpssDesc")}>
            <EpssThresholdField value={numberOrNum(s.notify_min_epss, 0.1)} onSave={(v) => set({ notify_min_epss: v })} />
          </SettingRow>
          <SettingRow icon={<Clock size={15} />} title={t("set.n.scanDone")} desc={t("set.n.scanDoneDesc")}>
            <Switch checked={boolOr(s.notify_scan_complete, false)} onChange={(v) => set({ notify_scan_complete: v })} label={t("set.n.switchScans")} />
          </SettingRow>
          <SettingRow icon={<SunMoon size={15} />} title={t("set.n.testTitle")} desc={t("set.n.testDesc")}>
            <TestNotificationButton />
          </SettingRow>
        </div>
      ) : null}

      {tab === "background" ? <BackgroundTab /> : null}

      {tab === "data" ? (
        <div className="paper panel-pad">
          <SettingRow icon={<Clock size={15} />} title={t("set.d.autoScans")} desc={t("set.d.autoScansDesc")}>
            <Switch checked={boolOr(s.auto_scans, false)} onChange={(v) => set({ auto_scans: v })} label={t("set.d.switchAuto")} />
          </SettingRow>
          <SettingRow icon={<KeyRound size={15} />} title={t("set.d.nvd")} desc={t("set.d.nvdDesc")}>
            <NvdKeyField value={str(s.nvd_api_key)} onSave={(v) => set({ nvd_api_key: v || null })} />
          </SettingRow>
          <SettingRow icon={<KeyRound size={15} />} title={t("set.d.gh")} desc={t("set.d.ghDesc")}>
            <GhKeyField value={str(s.github_token)} onSave={(v) => set({ github_token: v || null })} />
          </SettingRow>
          <SettingRow icon={<Clock size={15} />} title={t("set.d.outdated")} desc={t("set.d.outdatedDesc")}>
            <Switch checked={outdatedCheckEnabled(s.outdated_check_enabled)} onChange={(v) => set({ outdated_check_enabled: v })} label={t("set.d.switchOutdated")} />
          </SettingRow>
          <SettingRow icon={<HardDrive size={15} />} title={t("set.d.grype")} desc={t("set.d.grypeDesc")}>
            <Switch checked={boolOr(s.grype_auto_update, true)} onChange={(v) => set({ grype_auto_update: v })} label={t("set.d.switchGrype")} />
          </SettingRow>
          <SettingRow icon={<Database size={15} />} title={t("set.d.osvOffline")} desc={t("set.d.osvOfflineDesc")}>
            <Switch checked={boolOr(s.osv_offline, false)} onChange={(v) => set({ osv_offline: v })} label={t("set.d.switchOsv")} />
          </SettingRow>
          <SettingRow icon={<FolderOpen size={15} />} title={t("set.d.dataFolder")} desc={t("set.d.dataFolderDesc")}>
            <span className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>{dataDirDisplay(boot?.data_dir, s.data_dir) || "—"}</span>
          </SettingRow>
          <SettingRow icon={<Terminal size={15} />} title={t("set.d.cli")} desc={t("set.d.cliDesc")}>
            <CodeLine command={CLI_HELP_COMMAND} />
          </SettingRow>
        </div>
      ) : null}

      {tab === "ai" ? <AiTab s={s} set={set} /> : null}

      {tab === "about" ? (
        <div className="paper panel-pad">
          <div className="row gap-12" style={{ marginBottom: 10 }}>
            <span className="brand-mark" style={{ width: 34, height: 34, fontSize: 19 }}><span>O</span><i /></span>
            <div><div style={{ fontSize: 17, fontWeight: 700, letterSpacing: "-0.01em" }}>{PRODUCT_NAME} <span className="muted" style={{ fontWeight: 400 }}>{versionLabel} {RELEASE_CHANNEL}</span></div><div className="muted" style={{ fontSize: 12.5 }}>{t("set.about.tagline")}</div></div>
          </div>
          <p className="prose" style={{ maxWidth: "68ch" }}>
            {t("set.about.p1")}
          </p>
          <p className="prose" style={{ maxWidth: "68ch" }}>{t("set.about.p2")}</p>
          <div className="row gap-8" style={{ marginTop: 12 }}>
            <span className="chip outline mono">{LICENSE_ID}</span><span className="chip outline mono">SQLite</span><span className="chip outline mono">Tauri 2 + Rust</span><span className="chip outline mono">React</span>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function numberOr<T extends readonly string[]>(arr: T): T[number][] { return arr as any; }
function boolOr(v: unknown, d: boolean) { return typeof v === "boolean" ? v : d; }
function str(v: unknown) { return typeof v === "string" ? v : ""; }
function numberOrNum(v: unknown, d: number) { return typeof v === "number" && Number.isFinite(v) ? v : d; }
function normUrl(v: string) { return v.trim().toLowerCase().replace(/\/+$/, ""); }

/** Small section label, same style as the "Updates" label on the general tab. */
function MiniLabel({ children }: { children: React.ReactNode }) {
  return <div className="faint" style={{ fontSize: 11, fontWeight: 650, letterSpacing: "0.06em", textTransform: "uppercase", marginBottom: 8 }}>{children}</div>;
}

/**
 * Field state that follows the stored settings while the local value is untouched.
 * This closes two races at once: a tab mount before the settings GET resolves (fields
 * would stay empty) and a settings reload landing between a blur-commit and a preset
 * click (would clobber the freshly prefilled field with the stale server value).
 */
function useSyncedField(serverValue: string): [string, (v: string) => void] {
  const [local, setLocal] = useState(serverValue);
  const prevRef = useRef(serverValue);
  useEffect(() => {
    if (local === prevRef.current) setLocal(serverValue);
    prevRef.current = serverValue;
    // `local` is read on purpose: only an untouched local value follows the server.
  }, [serverValue]); // eslint-disable-line react-hooks/exhaustive-deps
  return [local, setLocal];
}

/** Provider presets for the AI tab: a click prefills the Base URL field (editable afterwards); cloud presets also highlight the API key block. */
const AI_PRESETS: { key: string; label: MessageKey; base: string; cloud: boolean }[] = [
  { key: "ollama", label: "set.ai.presetOllama", base: "http://127.0.0.1:11434/v1", cloud: false },
  { key: "lmstudio", label: "set.ai.presetLmStudio", base: "http://127.0.0.1:1234/v1", cloud: false },
  { key: "llamacpp", label: "set.ai.presetLlamaCpp", base: "http://host:8000/v1", cloud: false },
  { key: "openai", label: "set.ai.presetOpenai", base: "https://api.openai.com/v1", cloud: true },
  { key: "custom", label: "set.ai.presetCustom", base: "", cloud: false },
];

const MODEL_CUSTOM = "__custom__";

/**
 * The dedicated AI assistant tab (moved out of "Data & sources"). Order: what happens
 * here (banner) → provider presets → fields → connection test → enable switch →
 * MCP note → what-is-sent note. The fields are local until blur/Enter (same pattern
 * as the other settings inputs); presets only prefill, the test never writes settings.
 */
function AiTab({ s, set }: { s: Record<string, unknown>; set: (patch: Record<string, unknown>) => Promise<boolean> }) {
  const { t } = useI18n();
  const [baseUrl, setBaseUrl] = useSyncedField(str(s.ai_base_url));
  const [model, setModel] = useSyncedField(str(s.ai_model));
  const [pickedPreset, setPickedPreset] = useState<string | null>(null); // last preset clicked; null → derive from the field value
  const [customModel, setCustomModel] = useState(false); // "+ type custom model name" picked in the dropdown
  const [serverModels, setServerModels] = useState<string[]>([]); // models reported by the last successful test
  const [testing, setTesting] = useState(false);
  const [result, setResult] = useState<AiTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null); // transport-level failure (thrown request error)
  const [typedApiKey, setTypedApiKey] = useState(""); // the key currently entered in the key field (sent to /ai/test)
  const [keyHot, setKeyHot] = useState(false); // a cloud preset was clicked → highlight the API key block
  const [enableHint, setEnableHint] = useState(false); // enable pressed with nothing configured
  const baseUrlRef = useRef<HTMLInputElement>(null);
  const keyRef = useRef<HTMLInputElement>(null);

  const derivedPreset = AI_PRESETS.find((p) => p.base && normUrl(p.base) === normUrl(baseUrl))?.key ?? "custom";
  const activePreset = pickedPreset ?? derivedPreset;

  const applyPreset = (p: (typeof AI_PRESETS)[number]) => {
    if (p.base) setBaseUrl(p.base); // "Custom" keeps whatever is typed — it only marks the mode
    setPickedPreset(p.key);
    setCustomModel(false);
    setServerModels([]);
    setResult(null);
    setTestError(null);
    setKeyHot(p.cloud);
    setEnableHint(false);
    requestAnimationFrame(() => baseUrlRef.current?.focus());
  };

  const commitBaseUrl = (v: string) => {
    if (v === str(s.ai_base_url)) return;
    setPickedPreset(null); // hand-edited value → the active chip follows the field again
    set({ ai_base_url: v || null }); // empty clears the stored value (engine falls back to its default)
  };

  const commitModel = (v: string) => {
    if (v.trim() === str(s.ai_model)) return;
    set({ ai_model: v.trim() || null });
  };

  const runTest = async () => {
    setTesting(true); setTestError(null); setResult(null); setEnableHint(false);
    try {
      // M-03: the connection test may only use a key the user typed for this
      // test — the stored ai_api_key is never sent anywhere from this endpoint.
      const r = await api.aiTest({ base_url: baseUrl, model, api_key: typedApiKey || keyRef.current?.value || undefined });
      setResult(r);
      if (r.ok && r.models.length) { setServerModels(r.models); setCustomModel(false); }
    } catch (e: any) {
      setTestError(e?.message ?? String(e));
    } finally {
      setTesting(false);
    }
  };

  // "Test first, then switch on": with nothing configured, enabling is refused with a hint at the test button.
  const onEnable = (v: boolean) => {
    if (v && !baseUrl.trim() && !model.trim()) { setEnableHint(true); return; }
    // P3.23: prompts, finding details and the API key go to the base URL.
    // A plain-http address that is not this machine sends them unencrypted
    // across the network — enabling needs one explicit confirmation.
    if (v && aiEndpointNeedsWarning(baseUrl) && !window.confirm(t("set.ai.insecureConfirm"))) return;
    setEnableHint(false);
    set({ ai_enabled: v });
  };

  // The dropdown only appears once a test reported models; the current model is kept
  // visible as an extra option when it is not in the server's list.
  const dropdownModels = serverModels.length ? (model && !serverModels.includes(model) ? [model, ...serverModels] : serverModels) : [];

  return (
    <div className="paper panel-pad">
      <div className="banner info" style={{ marginTop: 0 }}>
        <Sparkles size={15} />
        <span><strong>{t("set.ai.bannerLead")}</strong> {t("set.ai.bannerBody")}</span>
      </div>

      <div className="set-ai-presets" role="group" aria-label={t("set.ai.presetsAria")}>
        <MiniLabel>{t("set.ai.presetsLabel")}</MiniLabel>
        <div className="chips">
          {AI_PRESETS.map((p) => (
            <button
              key={p.key}
              type="button"
              className={cls("chip", "outline", "set-ai-chip", activePreset === p.key && "on")}
              aria-pressed={activePreset === p.key}
              onClick={() => applyPreset(p)}
            >
              {t(p.label)}
            </button>
          ))}
        </div>
      </div>

      <SettingRow icon={<Server size={15} />} title={t("set.ai.baseUrl")} desc={t("set.ai.baseUrlDesc")}>
        <AiTextField inputRef={baseUrlRef} value={baseUrl} placeholder="http://127.0.0.1:11434/v1" label={t("set.ai.baseUrlAria")} onSave={(v) => { setBaseUrl(v); commitBaseUrl(v); }} />
      </SettingRow>

      <SettingRow icon={<Cpu size={15} />} title={t("set.ai.model")} desc={t("set.ai.modelDesc")}>
        {dropdownModels.length && !customModel ? (
          <select
            className="select"
            style={{ width: 280 }}
            value={model}
            aria-label={t("set.ai.modelAria")}
            onChange={(e) => {
              const v = e.target.value;
              if (v === MODEL_CUSTOM) { setCustomModel(true); return; }
              setModel(v);
              commitModel(v);
            }}
          >
            {!model ? <option value="">{t("set.ai.modelDefault")}</option> : null}
            {dropdownModels.map((m) => <option key={m} value={m}>{m}</option>)}
            <option value={MODEL_CUSTOM}>+ {t("set.ai.modelCustom")}</option>
          </select>
        ) : (
          <div className="row gap-6">
            <AiTextField value={model} placeholder="llama3.2" label={t("set.ai.modelAria")} onSave={(v) => { setModel(v); commitModel(v); }} />
            {dropdownModels.length ? (
              <Button size="sm" onClick={() => setCustomModel(false)} aria-label={t("set.ai.modelBackToList")}>{t("set.ai.modelBackToList")}</Button>
            ) : null}
          </div>
        )}
      </SettingRow>

      <SettingRow icon={<KeyRound size={15} />} title={t("set.ai.apiKey")} desc={t("set.ai.apiKeyDesc")} className={keyHot ? "set-ai-key-hot" : undefined}>
        <AiKeyField inputRef={keyRef} hasKey={!!str(s.ai_api_key)} onValueChange={setTypedApiKey} onSave={(v) => { set({ ai_api_key: v }); setKeyHot(false); }} />
      </SettingRow>

      <SettingRow icon={<PlugZap size={15} />} title={t("set.ai.test")} desc={t("set.ai.testDesc")}>
        <Button size="sm" busy={testing} onClick={runTest} aria-label={t("set.ai.testAria")} icon={testing ? undefined : <PlugZap size={14} />}>
          {testing ? t("set.ai.testing") : t("set.ai.test")}
        </Button>
      </SettingRow>

      {testing ? null : testError ? (
        <div className="set-ai-result" role="alert">
          <div className="banner err" style={{ marginBottom: 0 }}><AlertTriangle size={15} /><span>{testError}</span></div>
        </div>
      ) : result && !result.ok ? (
        <div className="set-ai-result" role="alert">
          <div className="banner err" style={{ marginBottom: 0 }}><AlertTriangle size={15} /><span>{result.error || t("set.ai.failed")}</span></div>
        </div>
      ) : result?.ok ? (
        <div className="set-ai-result" role="status" aria-live="polite">
          <div className="banner ok" style={{ marginBottom: 0 }}>
            <Check size={15} />
            <span>{t("set.ai.ok", { ms: result.latency_ms })} · {result.models.length === 1 ? t("set.ai.modelFound") : t("set.ai.modelsFound", { n: result.models.length })}</span>
          </div>
          {model.trim() && result.model_known === false ? (
            <div className="banner warn" style={{ marginBottom: 0 }}><AlertTriangle size={15} /><span>{t("set.ai.modelUnknown", { name: model.trim() })}</span></div>
          ) : null}
        </div>
      ) : null}

      <SettingRow icon={<Power size={15} />} title={t("set.ai.enable")} desc={t("set.ai.enableDesc")}>
        <Switch checked={boolOr(s.ai_enabled, false)} onChange={onEnable} label={t("set.ai.enableAria")} />
      </SettingRow>

      {enableHint ? (
        <div className="banner warn" style={{ marginBottom: 0 }} role="alert"><AlertTriangle size={15} /><span>{t("set.ai.enableBlocked")}</span></div>
      ) : null}

      <div className="set-ai-mini">
        <MiniLabel>{t("set.ai.mcpTitle")}</MiniLabel>
        <p className="prose set-ai-prose">{t("set.ai.mcpBody")}</p>
        <CodeLine command="trace mcp" />
      </div>

      <div className="set-ai-mini">
        <MiniLabel>{t("set.ai.sentTitle")}</MiniLabel>
        <p className="prose set-ai-prose">{t("set.ai.sentNote")}</p>
      </div>
    </div>
  );
}

function SettingRow({ icon, title, desc, children, className }: { icon?: React.ReactNode; title: string; desc: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cls("setting-row", className)}>
      <div><div className="row gap-6"><span className="faint" style={{ display: "inline-flex" }}>{icon}</span><span className="sr-t">{title}</span></div><div className="sr-d">{desc}</div></div>
      <div className="sr-c">{children}</div>
    </div>
  );
}

/** Updates section (general tab): automatic checks, a manual check and the manifest URL override. */
function UpdatesSection({ settings, onSaved }: { settings: Record<string, unknown>; onSaved: () => void }) {
  const { toast } = useStore();
  const { t } = useI18n();
  const [auto, setAuto] = useState(autoChecksEnabled());
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    const onAuto = () => setAuto(autoChecksEnabled());
    window.addEventListener(UPDATE_AUTO_EVENT, onAuto);
    return () => window.removeEventListener(UPDATE_AUTO_EVENT, onAuto);
  }, []);

  const checkNow = async () => {
    setBusy(true);
    try {
      const cur = await getAppVersion();
      const r = await checkForUpdates(cur);
      // Tell the UpdateNotice (mounted outside the store) so the card appears immediately.
      window.dispatchEvent(new CustomEvent<UpdateCheckResult>(UPDATE_CHECK_EVENT, { detail: r }));
      if (r.state === "update") toast(t("set.up.toastAvailable", { v: r.manifest!.version }), "info");
      else if (r.state === "current") toast(t("set.up.toastCurrent"), "ok");
      else toast(t("set.up.toastFail"), "error");
    } catch (e: any) {
      toast(e?.message ?? t("set.up.toastFail"), "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="paper panel-pad" style={{ marginTop: 14 }}>
      <div className="faint" style={{ fontSize: 11, fontWeight: 650, letterSpacing: "0.06em", textTransform: "uppercase", marginBottom: 8 }}>{t("set.up.label")}</div>
      <SettingRow icon={<RefreshCw size={15} />} title={t("set.up.auto")} desc={t("set.up.autoDesc")}>
        <Switch checked={auto} onChange={(v) => {
          try { localStorage.setItem(UPDATE_AUTO_KEY, v ? "1" : "0"); setAuto(v); }
          catch { toast(t("set.up.storageError"), "error"); }
        }} label={t("set.up.switchAuto")} />
      </SettingRow>
      <SettingRow icon={<ArrowUpCircle size={15} />} title={t("set.up.checkNow")} desc={t("set.up.checkNowDesc")}>
        <Button size="sm" busy={busy} onClick={checkNow}>{t("set.up.checkNow")}</Button>
      </SettingRow>
      <SettingRow icon={<Download size={15} />} title={t("set.up.source")} desc={t("set.up.sourceDesc", { url: DEFAULT_UPDATE_URL })}>
        <UpdateUrlField settings={settings} onSaved={onSaved} />
      </SettingRow>
    </div>
  );
}

/** Manifest URL field: writes the backend DB setting used by /update-check. */
function UpdateUrlField({ settings, onSaved }: { settings: Record<string, unknown>; onSaved: () => void }) {
  const { t } = useI18n();
  const { toast } = useStore();
  const stored = typeof settings.update_manifest_url === "string" ? settings.update_manifest_url.trim() : "";
  const displayed = stored || DEFAULT_UPDATE_URL;
  const [v, setV] = useState(displayed);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => { setV(displayed); }, [displayed]);
  const commit = async () => {
    const val = v.trim();
    if (val === displayed || busy) return;
    const reset = val === "" || val === DEFAULT_UPDATE_URL;
    if (!reset && !isValidUpdateManifestUrl(val)) {
      toast(t("set.up.invalidUrl"), "error");
      return;
    }
    const expected = reset ? null : val;
    setBusy(true);
    try {
      const saved = await api.settingsPatch({ update_manifest_url: expected });
      if (!("update_manifest_url" in saved) || saved.update_manifest_url !== expected) {
        throw new Error("Update URL was not saved");
      }
      onSaved();
      setDone(true);
      window.setTimeout(() => setDone(false), 1500);
    } catch (e: any) {
      setDone(false);
      toast(e?.message ?? t("set.up.saveError"), "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="row gap-6">
      <input
        className="input mono"
        style={{ width: 240, fontSize: 12 }}
        value={v}
        placeholder={DEFAULT_UPDATE_URL}
        aria-label={t("set.up.manifestAria")}
        autoComplete="off"
        spellCheck={false}
        onChange={(e) => setV(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }}
      />
      <Button size="sm" icon={done ? <Check /> : undefined} busy={busy} disabled={v.trim() === displayed || busy} onClick={commit}>{t("set.save")}</Button>
    </div>
  );
}

function TestNotificationButton() {
  const { toast } = useStore();
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const send = async () => {
    setBusy(true);
    try {
      if (isShell()) {
        await shell("shell_notify_test");
        toast(t("set.n.testSent"), "ok");
      } else if ("Notification" in window) {
        new Notification(PRODUCT_NAME, { body: t("set.n.testNativeBody") });
        toast(t("set.n.testSent"), "ok");
      } else {
        toast(t("set.n.errHere"), "error");
      }
    } catch (e: any) {
      toast(e?.message ?? t("set.n.errBrowser"), "error");
    } finally { setBusy(false); }
  };
  return <Button size="sm" busy={busy} onClick={send} icon={<Bell />}>{t("set.n.sendTest")}</Button>;
}

function NvdKeyField({ value, onSave }: { value: string; onSave: (v: string) => Promise<boolean> | void }) {
  const { t } = useI18n();
  return <KeyField value={value} onSave={onSave} placeholder={t("set.n.nvdPh")} aria={t("set.n.nvdAria")} />;
}

function GhKeyField({ value, onSave }: { value: string; onSave: (v: string) => Promise<boolean> | void }) {
  const { t } = useI18n();
  return <KeyField value={value} onSave={onSave} placeholder={t("set.n.ghPh")} aria={t("set.n.ghAria")} />;
}

function KeyField({ value, onSave, placeholder, aria }: { value: string; onSave: (v: string) => Promise<boolean> | void; placeholder: string; aria: string }) {
  const { t } = useI18n();
  const [v, setV] = useState(value);
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => { setV(value); }, [value]);
  const save = async () => {
    setBusy(true);
    try {
      const ok = await onSave(v.trim());
      if (ok !== false) {
        setDone(true);
        window.setTimeout(() => setDone(false), 1500);
      }
    } finally { setBusy(false); }
  };
  return (
    <div className="row gap-6">
      <input className="input mono" style={{ width: 240, fontSize: 12 }} value={v} onChange={(e) => setV(e.target.value)} placeholder={placeholder} aria-label={aria} type="password" autoComplete="off" />
      <Button size="sm" busy={busy} icon={done ? <Check /> : undefined} disabled={v === value} onClick={save}>{t("set.save")}</Button>
    </div>
  );
}

/** Plain settings text field (AI base URL / model): commits on blur or Enter, writes only when the value changed. */
function AiTextField({ value, placeholder, label, onSave, inputRef }: { value: string; placeholder: string; label: string; onSave: (v: string) => void; inputRef?: React.Ref<HTMLInputElement> }) {
  const [v, setV] = useState(value);
  useEffect(() => { setV(value); }, [value]);
  const commit = () => {
    const t = v.trim();
    if (t === value) return;
    onSave(t); // empty string clears the key (backend falls back to its default)
  };
  return (
    <input
      ref={inputRef}
      className="input mono"
      style={{ width: 240, fontSize: 12 }}
      value={v}
      placeholder={placeholder}
      aria-label={label}
      autoComplete="off"
      spellCheck={false}
      onChange={(e) => setV(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }}
    />
  );
}

/** Masked AI API key: the stored key is never shown (the API returns it masked); a write only happens when the user types one. The live value is reported via `onValueChange` so the connection test can send exactly the typed key. */
function AiKeyField({ hasKey, onSave, inputRef, onValueChange }: { hasKey: boolean; onSave: (v: string) => void; inputRef?: React.Ref<HTMLInputElement>; onValueChange?: (v: string) => void }) {
  const { t } = useI18n();
  const [v, setV] = useState("");
  const commit = () => {
    const val = v.trim();
    setV("");
    if (val) onSave(val);
  };
  return (
    <input
      ref={inputRef}
      className="input mono"
      style={{ width: 240, fontSize: 12 }}
      type="password"
      value={v}
      placeholder={hasKey ? t("set.ai.keyStored") : t("set.ai.keyOptional")}
      aria-label={t("set.ai.keyAria")}
      autoComplete="new-password"
      onChange={(e) => { setV(e.target.value); onValueChange?.(e.target.value); }}
      onBlur={commit}
      onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }}
    />
  );
}

function EpssThresholdField({ value, onSave }: { value: number; onSave: (v: number) => void }) {
  const { t } = useI18n();
  const [v, setV] = useState(String(value));
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { setV(String(value)); setErr(null); }, [value]);
  const commit = () => {
    const raw = v.trim();
    if (raw === "" || !Number.isFinite(Number(raw))) { setErr(t("set.n.errNumber")); return; }
    const n = Number(raw);
    if (n < 0) { setErr(t("set.n.errBelow")); return; }
    if (n > 1) { setErr(t("set.n.errAbove")); return; }
    const rounded = Math.round(n * 100) / 100;
    setV(String(rounded));
    setErr(null);
    if (rounded !== value) onSave(rounded);
  };
  return (
    <div className="col gap-4">
      <input
        className="input mono"
        style={{ width: 96, fontSize: 12, textAlign: "right" }}
        type="number"
        min={0}
        max={1}
        step={0.05}
        value={v}
        onChange={(e) => { setV(e.target.value); if (err) setErr(null); }}
        onBlur={commit}
        onKeyDown={(e) => { if (e.key === "Enter") (e.target as HTMLInputElement).blur(); }}
        aria-label={t("set.n.minEpss")}
        aria-invalid={err ? true : undefined}
      />
      {err ? <div className="field-error" role="alert">{err}</div> : null}
    </div>
  );
}

function BackgroundTab() {
  const { boot, toast, refreshStatus, status } = useStore();
  const { t } = useI18n();
  const [info, setInfo] = useState<any>(null);
  const inShell = isShell();
  const { data: meta, error: metaError, reload: reloadMeta } = useAsync(async () => inShell ? await shell("shell_meta") : null, [inShell], { tick: false });
  useEffect(() => {
    if (!inShell) return;
    shell("shell_background_get").then((b) => setInfo(b)).catch((e: any) => toast(e?.message ?? t("sys.actionFailed"), "error"));
  }, [inShell]);

  const toggleKeepRunning = async (v: boolean) => {
    setInfo((prev: any) => ({ ...(prev ?? {}), keep_running_on_close: v }));
    try {
      await shell("shell_keep_running_set", { enabled: v });
      toast(v ? t("set.bg.toastKeepOn") : t("set.bg.toastKeepOff"), "ok");
    } catch (e: any) {
      setInfo((prev: any) => ({ ...(prev ?? {}), keep_running_on_close: !v }));
      toast(e?.message ?? t("set.bg.toastKeepFail"), "error");
    }
  };
  const togglePause = async () => { try { await api.settingsPatch({ service_paused: !status?.paused }); await refreshStatus(); toast(status?.paused ? t("set.bg.toastResumed") : t("set.bg.toastPaused"), "ok"); } catch (e: any) { toast(e.message, "error"); } };

  return (
    <div className="paper panel-pad">
      {!inShell ? <div className="banner info" style={{ marginTop: 0 }}><Terminal size={15} /><span>{t("set.bg.browserBanner", { cmd: "trace serve" })}</span></div> : null}
      {metaError ? <div className="banner err" role="alert">{metaError}<Button size="sm" variant="ghost" onClick={reloadMeta}>{t("ui.tryAgain")}</Button></div> : null}
      <SettingRow icon={<Power size={15} />} title={t("set.bg.keepRunning")} desc={t("set.bg.keepRunningDesc")}>
        <Switch checked={info?.keep_running_on_close !== false} disabled={!inShell} onChange={toggleKeepRunning} label={t("set.bg.switchKeep")} />
      </SettingRow>
      <SettingRow icon={<Clock size={15} />} title={t("set.bg.pause")} desc={t("set.bg.pauseDesc")}>
        <Switch checked={!!status?.paused} onChange={togglePause} label={t("set.bg.switchPause")} />
      </SettingRow>
      <SettingRow icon={<Database size={15} />} title={t("set.bg.engine")} desc={t("set.bg.engineDesc")}>
        <span className="mono" style={{ fontSize: 12.5, textAlign: "right" }}>{status ? `PID ${status.pid} · up ${Math.round(status.uptime_seconds / 60)} min` : t("set.bg.offline")}</span>
      </SettingRow>
      {meta ? (
        <SettingRow icon={<FolderOpen size={15} />} title={t("set.bg.installation")} desc={t("set.bg.installationDesc")}>
          <span className="mono" style={{ fontSize: 11.5, wordBreak: "break-all", maxWidth: 320, textAlign: "right" }}>{dataDirDisplay(boot?.data_dir, meta?.data_dir) || "—"}</span>
        </SettingRow>
      ) : null}
    </div>
  );
}
