import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { UpdateNotice } from "./components/UpdateNotice";
import "./styles/app.css";
import { initShellBridge } from "./lib/api";

initShellBridge().finally(() => {
  ReactDOM.createRoot(document.getElementById("root")!).render(
    <React.StrictMode>
      <App />
      <UpdateNotice />
    </React.StrictMode>,
  );
});
