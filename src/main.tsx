import React from "react";
import ReactDOM from "react-dom/client";
import { App } from "./App";
import { AlertPopup } from "./AlertPopup";
import "./styles.css";

const params = new URLSearchParams(window.location.search);
const isAlertWindow = params.get("window") === "alert";

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>{isAlertWindow ? <AlertPopup /> : <App />}</React.StrictMode>
);
