import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import {
  ArrowRight, Check, ClipboardCopy, Cpu, FolderKanban, HardDrive, Plug, Plus,
  Power, Radio, RefreshCw, Settings2, ShieldCheck, Sparkles, X,
  type LucideIcon,
} from "lucide-react";
import { cls } from "../lib/format";
import { navigate, useRoute } from "../lib/router";
import { pickTourLang, shouldAutoOpenTour } from "../lib/tour";
import { authRequiredHint, isShell, shellOrNull } from "../lib/api";
import { useStore } from "../lib/store";
import { Button } from "./ui";

/**
 * Guided first-run introduction (6 steps). Auto-opens on the first start, can be
 * replayed from Settings → General. Lives on top of the app as a centred modal,
 * never gates startup: when the auth hint is showing (no API token), it stays closed.
 *
 * i18n pilot: the copy is a small dictionary (TEXTS); the tour language is chosen
 * in the tour corner ("EN | DE"), defaults to the browser language and is kept in
 * localStorage "ephemora.lang" — same pattern as "ephemora.theme" in store.tsx.
 *
 * Layout: each step is a card — icon in a redline circle, strong title, one short
 * paragraph, then checklist bullets (✓ + mono path chips like "Assets → Add project").
 * Step 2 shows the loop as a pill stepper, step 5 shows the three AI routes as
 * mini-rows. Styling: existing app classes + inline styles only (design tokens from
 * app.css). Step content re-mounts per step (key={step}) and enters with a plain
 * CSS opacity/transform transition (StepIn) — reduced-motion users get the global
 * 0.001ms override from app.css.
 */

export const ONBOARDING_KEY = "ephemora.onboarding";
export const LANG_KEY = "ephemora.lang";
const REPLAY_EVENT = "ephemora:onboarding-replay";

type Lang = "en" | "de" | "ja";

/** Replay the introduction (Settings button): reset the done-flag and open the tour now. */
export function replayOnboarding() {
  try { localStorage.removeItem(ONBOARDING_KEY); } catch { /* private mode */ }
  window.dispatchEvent(new CustomEvent(REPLAY_EVENT));
}

interface Bullet { text: string; path?: string[] }
interface AiRow { icon: "clipboard" | "cpu" | "plug"; title: string; desc: string; tag?: string; path?: string[]; code?: string }
interface StepCopy { title: string; body: string; bullets: Bullet[] }
/** The background-service step: yes / no / decide later, written straight to the shell. */
interface BgCopy { yes: string; no: string; later: string; laterNote: string; savedOn: string; savedOff: string; failed: string; browserHint: string }
interface TourCopy {
  kicker: string;
  steps: StepCopy[];
  loop: string[];
  aiRows: AiRow[];
  aiNote: string;
  bg: BgCopy;
  againHint: string;
  stepOf: string;
  back: string;
  next: string;
  skip: string;
  later: string;
  addFirst: string;
  close: string;
  langAria: string;
}

const TEXTS: Record<Lang, TourCopy> = {
  en: {
    kicker: "Welcome tour",
    steps: [
      {
        title: "Welcome",
        body: "EPHEMORA TRACE checks your projects against vulnerability databases — entirely on your machine.",
        bullets: [
          { text: "No account, no cloud, no telemetry." },
          { text: "Nothing scans on its own — every scan is started by you, explicitly." },
          { text: "Switch the tour language anytime — top right of this window." },
        ],
      },
      {
        title: "How it works",
        body: "One loop per project — you decide when a scan runs.",
        bullets: [
          { text: "A scan reads manifests and lockfiles in place — nothing is built or executed." },
          { text: "Also scan software installed on this computer:", path: ["Assets", "Add project", "This computer"] },
        ],
      },
      {
        title: "Always current intelligence",
        body: "Vulnerability feeds update in the background, on your schedule.",
        bullets: [
          { text: "Sources: NVD, CISA KEV, EPSS, OSV, GitHub Advisories." },
          { text: "Get notified when something you care about shows up:", path: ["Watchlists"] },
          { text: "Feeds fetch data — scanning stays manual." },
        ],
      },
      {
        title: "Keep watching in the background?",
        body: "With the background service, feeds and watchlists keep running while the window is closed — the engine lives in the menu bar / system tray. Your choice, changeable anytime.",
        bullets: [],
      },
      {
        title: "Everything stays local",
        body: "Your database lives in your home folder; reports are generated locally.",
        bullets: [
          { text: "The only network traffic is intelligence you enable: feeds, registry metadata for outdated checks, scanner databases." },
          { text: "Details in the security documentation on the project website." },
        ],
      },
      {
        title: "Optional: AI assistant",
        body: "Want a second opinion on a finding? Three ways:",
        bullets: [],
      },
      {
        title: "Ready",
        body: "Add your first project and run your first scan when you're ready.",
        bullets: [
          { text: "The first scan takes a minute or two — you'll see every step live on the project page." },
          { text: "Scans stay manual: you start every one." },
        ],
      },
    ],
    loop: ["Add", "Scan", "Review", "Fix", "Verified"],
    aiRows: [
      { icon: "clipboard", title: "Copy for AI", desc: "A complete briefing on your clipboard — works with any chat assistant.", tag: "Always available" },
      { icon: "cpu", title: "Ask AI · local model", desc: "Ollama, LM Studio, llama.cpp or vLLM — a GPU server on your network works too.", path: ["Settings", "AI assistant", "Test connection"] },
      { icon: "plug", title: "MCP · read-only", desc: "Connect external AI assistants with read-only access.", code: "trace mcp" },
    ],
    aiNote: "Nothing is sent until you enable it and press Send.",
    bg: {
      yes: "Yes, keep it running",
      no: "No, only when I open it",
      later: "Decide later",
      laterNote: "Nothing changed — you can enable the background service anytime in Settings → Background.",
      savedOn: "Saved — when you close the window, the engine keeps running in the menu bar. Change it anytime in Settings → Background.",
      savedOff: "Saved — closing the window stops the engine. You can enable the background service anytime in Settings → Background.",
      failed: "Could not save — you can set this later in Settings → Background.",
      browserHint: "Available in the desktop app — set it later in Settings → Background.",
    },
    againHint: "Show again anytime · Settings → General",
    stepOf: "Step {n} of {total}",
    back: "Back",
    next: "Next",
    skip: "Skip tour",
    later: "Later",
    addFirst: "Add your first project",
    close: "Close",
    langAria: "Language",
  },
  de: {
    kicker: "Einführung",
    steps: [
      {
        title: "Willkommen",
        body: "EPHEMORA TRACE prüft deine Projekte gegen Schwachstellen-Datenbanken — vollständig auf deinem Rechner.",
        bullets: [
          { text: "Kein Konto, keine Cloud, keine Telemetrie." },
          { text: "Nichts scannt von selbst — jeder Scan wird von dir bewusst gestartet." },
          { text: "Tour-Sprache jederzeit umschalten — oben rechts in diesem Fenster." },
        ],
      },
      {
        title: "So funktioniert es",
        body: "Ein Kreislauf pro Projekt — du entscheidest, wann ein Scan läuft.",
        bullets: [
          { text: "Ein Scan liest Manifeste und Lockfiles direkt an ihrem Ort — nichts wird gebaut oder ausgeführt." },
          { text: "Installierte Software dieses Rechners zusätzlich scannen:", path: ["Assets", "Projekt hinzufügen", "Dieser Rechner"] },
        ],
      },
      {
        title: "Immer aktuelle Feeds",
        body: "Vulnerability-Feeds aktualisieren sich im Hintergrund — nach deinem Zeitplan.",
        bullets: [
          { text: "Quellen: NVD, CISA KEV, EPSS, OSV, GitHub Advisories." },
          { text: "Benachrichtigung, wenn dich etwas betrifft:", path: ["Watchlists"] },
          { text: "Feeds holen Daten — das Scannen bleibt manuell." },
        ],
      },
      {
        title: "Im Hintergrund weiter überwachen?",
        body: "Mit dem Hintergrunddienst laufen Feeds und Watchlists weiter, auch wenn das Fenster geschlossen ist — die Engine lebt in der Menüleiste / im Tray. Deine Entscheidung, jederzeit änderbar.",
        bullets: [],
      },
      {
        title: "Alles bleibt lokal",
        body: "Deine Datenbank liegt in deinem Home-Ordner; Reports werden lokal erzeugt.",
        bullets: [
          { text: "Einziger Netzverkehr: die Quellen, die du aktivierst — Feeds, Registry-Metadaten für den Outdated-Check, Scanner-Datenbanken." },
          { text: "Details in der Sicherheitsdokumentation auf der Projekt-Website." },
        ],
      },
      {
        title: "Optional: KI-Assistent",
        body: "Du willst eine zweite Meinung zu einem Finding? Drei Wege:",
        bullets: [],
      },
      {
        title: "Bereit",
        body: "Füge dein erstes Projekt hinzu und starte deinen ersten Scan, wenn du bereit bist.",
        bullets: [
          { text: "Der erste Scan dauert ein bis zwei Minuten — jeden Schritt siehst du live auf der Projektseite." },
          { text: "Scans bleiben manuell: du startest jeden einzelnen." },
        ],
      },
    ],
    loop: ["Hinzufügen", "Scan", "Prüfen", "Beheben", "Verifiziert"],
    aiRows: [
      { icon: "clipboard", title: "Copy for AI", desc: "Vollständiges Briefing auf der Zwischenablage — funktioniert mit jedem Chat-Assistenten.", tag: "Immer verfügbar" },
      { icon: "cpu", title: "Ask AI · lokales Modell", desc: "Ollama, LM Studio, llama.cpp oder vLLM — auch ein GPU-Server im Netzwerk.", path: ["Einstellungen", "KI-Assistent", "Verbindung testen"] },
      { icon: "plug", title: "MCP · read-only", desc: "Externe KI-Assistenten mit Lesezugriff anbinden.", code: "trace mcp" },
    ],
    aiNote: "Nichts wird gesendet, bis du es aktivierst und Send drückst.",
    bg: {
      yes: "Ja, im Hintergrund behalten",
      no: "Nein, nur wenn ich es öffne",
      later: "Später entscheiden",
      laterNote: "Nichts geändert — du kannst den Hintergrunddienst jederzeit unter Einstellungen → Hintergrund aktivieren.",
      savedOn: "Gespeichert — beim Schließen des Fensters läuft die Engine in der Menüleiste weiter. Jederzeit änderbar unter Einstellungen → Hintergrund.",
      savedOff: "Gespeichert — beim Schließen des Fensters wird alles beendet. Du kannst den Hintergrunddienst jederzeit unter Einstellungen → Hintergrund aktivieren.",
      failed: "Konnte nicht gespeichert werden — du kannst das später unter Einstellungen → Hintergrund einstellen.",
      browserHint: "Verfügbar in der Desktop-App — später einstellbar unter Einstellungen → Hintergrund.",
    },
    againHint: "Jederzeit wieder anzeigen · Einstellungen → Allgemein",
    stepOf: "Schritt {n} von {total}",
    back: "Zurück",
    next: "Weiter",
    skip: "Tour überspringen",
    later: "Später",
    addFirst: "Erstes Projekt hinzufügen",
    close: "Schließen",
    langAria: "Sprache",
  },
  ja: {
    kicker: "ようこそツアー",
    steps: [
      {
        title: "ようこそ",
        body: "EPHEMORA TRACEはプロジェクトを脆弱性データベースと照合します — すべてマシン上で。",
        bullets: [
          { text: "アカウント不要、クラウド不要、テレメトリなし。" },
          { text: "自動でスキャンされることはありません — すべてのスキャンは自分が明示的に開始します。" },
          { text: "ツアーの言語はいつでも切り替えられます — このウィンドウの右上。" },
        ],
      },
      {
        title: "仕組み",
        body: "プロジェクトごとに1つのループ — スキャンの実行タイミングは自分で決めます。",
        bullets: [
          { text: "スキャンはマニフェストとロックファイルをその場で読み取ります — ビルドも実行も行いません。" },
          { text: "このコンピュータにインストールされたソフトウェアもスキャン:", path: ["アセット", "プロジェクトを追加", "このコンピュータ"] },
        ],
      },
      {
        title: "常に最新の脅威情報",
        body: "脆弱性フィードはバックグラウンドで、自分のスケジュールに従って更新されます。",
        bullets: [
          { text: "ソース: NVD、CISA KEV、EPSS、OSV、GitHub Advisories。" },
          { text: "関心のあるものが出現したら通知を受け取る:", path: ["ウォッチリスト"] },
          { text: "フィードはデータを取得します — スキャンは手動のままです。" },
        ],
      },
      {
        title: "バックグラウンドで監視を続けますか?",
        body: "バックグラウンドサービスがあれば、ウィンドウを閉じてもフィードとウォッチリストが動き続けます — エンジンはメニューバー/トレイに常駐します。自分で決めて、いつでも変更できます。",
        bullets: [],
      },
      {
        title: "すべてローカルに留まります",
        body: "データベースはホームフォルダに保存され、レポートもローカルで生成されます。",
        bullets: [
          { text: "ネットワーク通信は有効にした情報源のみ: フィード、古いバージョン確認のためのレジストリメタデータ、スキャナーデータベース。" },
          { text: "詳細はプロジェクトウェブサイトのセキュリティドキュメントを参照してください。" },
        ],
      },
      {
        title: "オプション: AIアシスタント",
        body: "検出結果についてセカンドオピニオンが欲しいですか? 3つの方法があります:",
        bullets: [],
      },
      {
        title: "準備完了",
        body: "準備ができたら、最初のプロジェクトを追加して最初のスキャンを実行してください。",
        bullets: [
          { text: "初回スキャンには1〜2分かかります — 各ステップがプロジェクトページでリアルタイムに見えます。" },
          { text: "スキャンは手動のまま: すべて自分が開始します。" },
        ],
      },
    ],
    loop: ["追加", "スキャン", "確認", "修正", "検証済み"],
    aiRows: [
      { icon: "clipboard", title: "AI用にコピー", desc: "完全なブリーフィングをクリップボードに — どのチャットアシスタントでも使えます。", tag: "常時利用可能" },
      { icon: "cpu", title: "AIに質問 · ローカルモデル", desc: "Ollama、LM Studio、llama.cpp、vLLM — ネットワーク上のGPUサーバーも利用できます。", path: ["設定", "AIアシスタント", "接続テスト"] },
      { icon: "plug", title: "MCP · 読み取り専用", desc: "外部のAIアシスタントを読み取り専用で接続します。", code: "trace mcp" },
    ],
    aiNote: "有効化して「送信」を押すまで、何も送信されません。",
    bg: {
      yes: "はい、バックグラウンドで継続",
      no: "いいえ、開いたときだけ",
      later: "後で決める",
      laterNote: "変更はありません — バックグラウンドサービスは設定 → バックグラウンドでいつでも有効化できます。",
      savedOn: "保存しました — ウィンドウを閉じてもエンジンはメニューバーで動き続けます。設定 → バックグラウンドでいつでも変更できます。",
      savedOff: "保存しました — ウィンドウを閉じるとすべて停止します。設定 → バックグラウンドでいつでも有効化できます。",
      failed: "保存できませんでした — 後で設定 → バックグラウンドで設定できます。",
      browserHint: "デスクトップアプリで利用できます — 後で設定 → バックグラウンドで設定してください。",
    },
    againHint: "いつでも再表示 · 設定 → 全般",
    stepOf: "ステップ {n} / {total}",
    back: "戻る",
    next: "次へ",
    skip: "ツアーをスキップ",
    later: "後で",
    addFirst: "最初のプロジェクトを追加",
    close: "閉じる",
    langAria: "言語",
  },
};

const STEP_ICONS = [ShieldCheck, RefreshCw, Radio, Power, HardDrive, Sparkles, FolderKanban];
const AI_ICONS: Record<AiRow["icon"], LucideIcon> = { clipboard: ClipboardCopy, cpu: Cpu, plug: Plug };

/* ---------- inline-styled building blocks (design tokens from app.css) ---------- */

const iconCircle: CSSProperties = {
  width: 46, height: 46, borderRadius: "50%", flex: "none",
  display: "grid", placeItems: "center",
  background: "var(--red-wash)", color: "var(--red-ink)",
  border: "1px solid color-mix(in srgb, var(--red) 30%, transparent)",
};
const checkMark: CSSProperties = {
  width: 18, height: 18, borderRadius: "50%", flex: "none", marginTop: 1,
  display: "grid", placeItems: "center",
  background: "var(--green-wash)", color: "var(--green)",
};
const pathChip: CSSProperties = {
  fontSize: 11, fontFamily: "var(--font-mono)",
  background: "var(--paper-3)", border: "1px solid var(--rule)", borderRadius: 3,
  padding: "1.5px 6px", color: "var(--ink-2)", whiteSpace: "nowrap",
};

/** Path chips joined by → : where to find something in the UI. */
function PathChips({ path }: { path: string[] }) {
  return (
    <span style={{ display: "inline-flex", alignItems: "center", flexWrap: "wrap", gap: 4, marginLeft: 6, verticalAlign: "baseline" }}>
      {path.map((seg, i) => (
        <span key={seg} style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
          {i > 0 ? <span aria-hidden style={{ color: "var(--ink-4)", fontSize: 10 }}>→</span> : null}
          <span className="mono" style={pathChip}>{seg}</span>
        </span>
      ))}
    </span>
  );
}

/** The Add → Scan → Review → Fix → Verified loop as a small pill stepper. */
function LoopStepper({ labels }: { labels: string[] }) {
  return (
    <div style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 5, marginTop: 14 }}>
      {labels.map((label, i) => {
        const lastOne = i === labels.length - 1;
        return (
          <span key={label} style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
            {i > 0 ? <ArrowRight size={12} strokeWidth={2} aria-hidden style={{ color: "var(--ink-4)", flex: "none" }} /> : null}
            <span style={{
              display: "inline-flex", alignItems: "center", gap: 6, padding: "4px 9px", borderRadius: 3, whiteSpace: "nowrap",
              fontSize: 12, fontWeight: lastOne ? 600 : 500,
              border: "1px solid " + (lastOne ? "color-mix(in srgb, var(--green) 45%, transparent)" : "var(--rule-2)"),
              background: lastOne ? "var(--green-wash)" : "var(--paper-2)",
              color: lastOne ? "var(--green)" : "var(--ink-2)",
            }}>
              <span className="mono" aria-hidden style={{ fontSize: 10, color: lastOne ? "var(--green)" : "var(--ink-4)" }}>{i + 1}</span>
              {label}
            </span>
          </span>
        );
      })}
    </div>
  );
}

/** The three AI routes as mini-rows, plus the "nothing is sent" note. */
function AiRows({ rows, note }: { rows: AiRow[]; note: string }) {
  return (
    <div style={{ marginTop: 14, display: "flex", flexDirection: "column", gap: 8 }}>
      {rows.map((r) => {
        const RowIcon = AI_ICONS[r.icon];
        return (
          <div key={r.title} style={{ display: "flex", alignItems: "flex-start", gap: 11, padding: "10px 12px", border: "1px solid var(--rule)", borderRadius: 4, background: "var(--surface)" }}>
            <span aria-hidden style={{ width: 28, height: 28, borderRadius: "50%", background: "var(--paper-3)", color: "var(--ink-2)", display: "grid", placeItems: "center", flex: "none" }}>
              <RowIcon size={14} strokeWidth={1.8} />
            </span>
            <span style={{ minWidth: 0 }}>
              <span style={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                <b style={{ fontSize: 13, fontWeight: 620, color: "var(--ink)" }}>{r.title}</b>
                {r.tag ? <span className="chip green" style={{ height: 17, fontSize: 10.5 }}>{r.tag}</span> : null}
              </span>
              <span style={{ display: "block", fontSize: 12.5, lineHeight: 1.45, color: "var(--ink-3)", marginTop: 2 }}>
                {r.desc}
                {r.code ? <> <code className="mono" style={{ fontSize: 11, background: "var(--paper-2)", border: "1px solid var(--rule)", borderRadius: 3, padding: "1px 6px", color: "var(--ink)", whiteSpace: "nowrap" }}>{r.code}</code></> : null}
                {r.path ? <PathChips path={r.path} /> : null}
              </span>
            </span>
          </div>
        );
      })}
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 2, padding: "8px 11px", borderRadius: 4, background: "var(--green-wash)", border: "1px solid color-mix(in srgb, var(--green) 30%, transparent)", color: "var(--ink-2)" }}>
        <ShieldCheck size={15} strokeWidth={1.9} aria-hidden style={{ color: "var(--green)", flex: "none" }} />
        <span style={{ fontSize: 12.5, lineHeight: 1.4 }}>{note}</span>
      </div>
    </div>
  );
}

/** Feedback line under the background-service choices: neutral by default, ok (green) or error (red). */
function BgNote({ children, tone }: { children: ReactNode; tone?: "ok" | "error" }) {
  const palette = tone === "ok"
    ? { bg: "var(--green-wash)", border: "color-mix(in srgb, var(--green) 30%, transparent)", color: "var(--ink-2)", icon: <Check size={14} strokeWidth={2.2} aria-hidden style={{ color: "var(--green)", flex: "none" }} /> }
    : tone === "error"
      ? { bg: "var(--red-wash)", border: "color-mix(in srgb, var(--red) 30%, transparent)", color: "var(--red-ink)", icon: <X size={14} strokeWidth={2.2} aria-hidden style={{ color: "var(--red)", flex: "none" }} /> }
      : { bg: "var(--paper-2)", border: "var(--rule)", color: "var(--ink-3)", icon: <Settings2 size={14} aria-hidden style={{ color: "var(--ink-3)", flex: "none" }} /> };
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 11px", borderRadius: 4, background: palette.bg, border: "1px solid " + palette.border, color: palette.color, fontSize: 12.5, lineHeight: 1.4 }}>
      {palette.icon}
      <span>{children}</span>
    </div>
  );
}

/** Subtle step entrance: plain CSS transition, re-triggered by the key={step} remount. */
function StepIn({ children }: { children: ReactNode }) {  const [on, setOn] = useState(false);
  useEffect(() => {
    const id = window.setTimeout(() => setOn(true), 15);
    return () => window.clearTimeout(id);
  }, []);
  return (
    <div style={{ opacity: on ? 1 : 0, transform: on ? "none" : "translateY(8px)", transition: "opacity 0.3s var(--ease), transform 0.3s var(--ease)" }}>
      {children}
    </div>
  );
}

/** Initial tour language: stored app language (ephemora.lang) first, then the browser — pure helper in lib/tour.ts. */
function detectLang(): Lang {
  let stored: string | null = null;
  try { stored = localStorage.getItem(LANG_KEY); } catch { /* private mode */ }
  let nav: string | undefined;
  try { nav = navigator.language; } catch { /* no navigator */ }
  return pickTourLang(stored, nav);
}

export function Onboarding() {
  const { boot, connected } = useStore();
  const route = useRoute();
  const [lang, setLangState] = useState<Lang>(detectLang);
  const [open, setOpen] = useState(false);
  const [step, setStep] = useState(0);
  const settled = useRef(false);
  const dlgRef = useRef<HTMLDivElement | null>(null);
  // Background-service step: which answer the user picked (pre-set from the
  // stored preference on replay), and whether writing it to the shell worked.
  const [bgChoice, setBgChoice] = useState<"unset" | "yes" | "no" | "later">("unset");
  const [bgBusy, setBgBusy] = useState(false);
  const [bgError, setBgError] = useState(false);
  const inShell = isShell();

  const t = TEXTS[lang];
  const total = t.steps.length;
  const last = step === total - 1;
  const BG_STEP = 3; // index of the background-service step in `steps`
  const AI_STEP = 5; // index of the AI-assistant step (rendered as AiRows)

  const setLang = (l: Lang) => {
    setLangState(l);
    try { localStorage.setItem(LANG_KEY, l); } catch { /* private mode */ }
  };

  /** Every way out of the tour marks it as seen. */
  const finish = () => {
    try { localStorage.setItem(ONBOARDING_KEY, "done"); } catch { /* private mode */ }
    setOpen(false);
  };

  const openAt = (i: number) => { setStep(i); setOpen(true); };

  // First start: open automatically once the first bootstrap attempt has settled.
  // The auth hint wins: with a token-protected API and no token, the tour stays closed.
  // Lena#7/8: the tour never auto-opens over a deep link (project/finding/CVE link
  // in a fresh tab) — it only opens on the root route, and only while the
  // localStorage "seen" flag (once per installation) is unset.
  useEffect(() => {
    if (settled.current) return;
    if (connected && !boot) return; // first bootstrap still in flight
    if (!connected && authRequiredHint()) return; // auth hint has priority
    settled.current = true;
    let seen = false;
    try { seen = localStorage.getItem(ONBOARDING_KEY) === "done"; } catch { /* private mode: treat as unseen */ }
    if (shouldAutoOpenTour(seen, route.path)) openAt(0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [connected, boot]);

  // Replay from Settings → General.
  useEffect(() => {
    const on = () => { settled.current = true; openAt(0); };
    window.addEventListener(REPLAY_EVENT, on);
    return () => window.removeEventListener(REPLAY_EVENT, on);
  }, []);

  // Background step entered: pre-set the answer from the stored preference so
  // a replay shows the current state instead of a blank question.
  useEffect(() => {
    if (!open || step !== BG_STEP || bgChoice !== "unset" || bgBusy) return;
    if (!inShell) return;
    shellOrNull("shell_background_get").then((b) => {
      if (b?.keep_running_on_close === false) setBgChoice("no");
    }).catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, step]);

  /** Write the background-service answer straight to the shell (same command the Settings toggle uses). */
  const setBackground = async (enabled: boolean) => {
    setBgBusy(true);
    setBgError(false);
    const r = await shellOrNull("shell_keep_running_set", { enabled });
    setBgBusy(false);
    if (r === null) { setBgError(true); return; }
    setBgChoice(enabled ? "yes" : "no");
  };

  // Keyboard: Escape closes (flag = done), arrow keys step, Tab stays in the dialog.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.stopPropagation(); finish(); }
      else if (e.key === "ArrowRight" && step < total - 1) { e.preventDefault(); setStep(step + 1); }
      else if (e.key === "ArrowLeft" && step > 0) { e.preventDefault(); setStep(step - 1); }
      else if (e.key === "Tab") {
        const dlg = dlgRef.current;
        if (!dlg) return;
        const els = Array.from(dlg.querySelectorAll<HTMLElement>("button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])")).filter((el) => !el.hasAttribute("disabled"));
        if (!els.length) return;
        const first = els[0];
        const lastEl = els[els.length - 1];
        const active = document.activeElement as HTMLElement | null;
        if (e.shiftKey && (active === first || !active || !dlg.contains(active))) { e.preventDefault(); lastEl.focus(); }
        else if (!e.shiftKey && (active === lastEl || !active || !dlg.contains(active))) { e.preventDefault(); first.focus(); }
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, step, total]);

  const goAssetsAdd = () => { finish(); navigate("/assets?add=1"); };

  if (!open) return null;
  const s = t.steps[step];
  const Icon = STEP_ICONS[step];
  const stepLabel = t.stepOf.replace("{n}", String(step + 1)).replace("{total}", String(total));

  return (
    <div className="modal-scrim" onMouseDown={(e) => { if (e.target === e.currentTarget) finish(); }}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={s.title} ref={dlgRef} style={{ width: "min(660px, 100%)" }}>
        <div className="modal-head">
          <span className="mono" style={{ fontSize: 10.5, letterSpacing: "0.14em", textTransform: "uppercase", color: "var(--ink-4)" }}>{t.kicker}</span>
          <div className="grow" />
          <div className="ob-lang" role="group" aria-label={t.langAria}>
            <button type="button" className={cls("ob-lang-btn", lang === "en" && "on")} aria-pressed={lang === "en"} onClick={() => setLang("en")}>EN</button>
            <span className="ob-lang-sep" aria-hidden>/</span>
            <button type="button" className={cls("ob-lang-btn", lang === "de" && "on")} aria-pressed={lang === "de"} onClick={() => setLang("de")}>DE</button>
            <button type="button" className={cls("ob-lang-btn", lang === "ja" && "on")} aria-pressed={lang === "ja"} onClick={() => setLang("ja")}>JA</button>
          </div>
          <button type="button" className="icon-btn" onClick={finish} aria-label={t.close}><X /></button>
        </div>

        <div className="modal-body" style={{ padding: "20px 22px 18px" }}>
          <StepIn key={step}>
            <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
              <span aria-hidden style={iconCircle}><Icon size={22} strokeWidth={1.8} /></span>
              <h2 style={{ margin: 0, fontSize: 20, fontWeight: 680, letterSpacing: "-0.02em", lineHeight: 1.2, color: "var(--ink)" }}>{s.title}</h2>
            </div>

            <p style={{ margin: "12px 0 0", fontSize: 13.5, lineHeight: 1.55, color: "var(--ink-2)", maxWidth: "58ch" }}>{s.body}</p>

            {step === 1 ? <LoopStepper labels={t.loop} /> : null}
            {step === AI_STEP ? <AiRows rows={t.aiRows} note={t.aiNote} /> : null}

            {step === BG_STEP ? (
              <div style={{ marginTop: 14, display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                  <Button autoFocus variant="primary" icon={<Power />} disabled={bgBusy || !inShell} onClick={() => setBackground(true)}>{t.bg.yes}</Button>
                  <Button disabled={bgBusy || !inShell} onClick={() => setBackground(false)}>{t.bg.no}</Button>
                  <Button variant="ghost" disabled={bgBusy} onClick={() => setBgChoice("later")}>{t.bg.later}</Button>
                </div>
                {bgChoice === "yes" ? <BgNote tone="ok">{t.bg.savedOn}</BgNote> : null}
                {bgChoice === "no" ? <BgNote tone="ok">{t.bg.savedOff}</BgNote> : null}
                {bgChoice === "later" ? <BgNote>{t.bg.laterNote}</BgNote> : null}
                {bgError ? <BgNote tone="error">{t.bg.failed}</BgNote> : null}
                {!inShell ? <BgNote>{t.bg.browserHint}</BgNote> : null}
              </div>
            ) : null}

            {s.bullets.length ? (
              <ul style={{ listStyle: "none", margin: "14px 0 0", padding: 0, display: "flex", flexDirection: "column", gap: 9 }}>
                {s.bullets.map((b, i) => (
                  <li key={i} style={{ display: "flex", alignItems: "flex-start", gap: 9 }}>
                    <span aria-hidden style={checkMark}><Check size={11} strokeWidth={2.5} /></span>
                    <span style={{ fontSize: 13, lineHeight: 1.5, color: "var(--ink-2)" }}>
                      {b.text}
                      {b.path ? <PathChips path={b.path} /> : null}
                    </span>
                  </li>
                ))}
              </ul>
            ) : null}

            {last ? (
              <div style={{ marginTop: 14, display: "flex", alignItems: "center", gap: 7, color: "var(--ink-3)" }}>
                <Settings2 size={14} aria-hidden style={{ flex: "none" }} />
                <span style={{ fontSize: 12.5 }}>{t.againHint}</span>
              </div>
            ) : null}
          </StepIn>
        </div>

        <div style={{ flex: "none", display: "flex", alignItems: "center", gap: 12, padding: "10px 22px 11px", borderTop: "1px solid var(--rule)" }}>
          <span className="ob-dots" aria-hidden style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            {t.steps.map((_, i) => (
              <i key={i} className={cls("ob-dot", i === step && "on")} style={{
                display: "block", width: i === step ? 22 : 7, height: 7, borderRadius: 4,
                background: i === step ? "var(--ink)" : i < step ? "var(--ink-4)" : "var(--rule-2)",
                transition: "all 0.22s var(--ease)",
              }} />
            ))}
          </span>
          <span className="mono" style={{ fontSize: 11, letterSpacing: "0.05em", color: "var(--ink-3)" }}>{stepLabel}</span>
        </div>

        <div className="modal-foot ob-foot" style={{ padding: "12px 20px", gap: 8 }}>
          <Button onClick={() => setStep((v) => Math.max(0, v - 1))} disabled={step === 0}>{t.back}</Button>
          <div className="grow" />
          <Button variant="ghost" onClick={finish}>{last ? t.later : t.skip}</Button>
          {last ? (
            <Button key={step} autoFocus variant="primary" icon={<Plus />} onClick={goAssetsAdd}>{t.addFirst}</Button>
          ) : (
            // On the background step the choice buttons take the focus instead —
            // the decision is the step's purpose, not "keep clicking Next".
            <Button key={step} autoFocus={step !== BG_STEP} variant="primary" onClick={() => setStep(step + 1)}>{t.next}</Button>
          )}
        </div>
      </div>
    </div>
  );
}
