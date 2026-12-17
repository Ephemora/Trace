import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { UpdateNotice } from "./components/UpdateNotice";
import "./styles/app.css";
import { initShellBridge, initTokenFromShell, shellOrNull } from "./lib/api";

initShellBridge().then(() => initTokenFromShell((c) => shellOrNull<string>(c).then((t) => t ?? ""))).finally(() => {
  ReactDOM.createRoot(document.getElementById("root")!).render(
    <React.StrictMode>
      <App />
      <UpdateNotice />
    </React.StrictMode>,
  );
});
