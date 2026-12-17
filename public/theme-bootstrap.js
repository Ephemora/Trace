// Theme bootstrap — sets data-theme BEFORE first paint so the dark theme never flashes
// white (UX-09). Logic mirrors applyTheme() in src/lib/store.tsx: localStorage key
// "ephemora.theme" = "dark" | "light" | "system" (default resolves via prefers-color-scheme).
//
// Deliberately an external file, not an inline <script>: the packaged Tauri shell's CSP
// is `default-src 'self'` (no script-src fallback for inline code), so an inline bootstrap
// would be silently blocked exactly where the flash is worst. Same-origin <script src> is
// allowed by 'self' in both the browser preview and the packaged shell.
(function () {
  var theme = "system";
  try { theme = localStorage.getItem("ephemora.theme") || "system"; } catch (e) { /* private mode */ }
  var dark =
    theme === "dark" ||
    (theme !== "light" && !!window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
})();
