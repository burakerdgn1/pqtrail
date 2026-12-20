import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { StateProvider } from "./state";
import "./app.css";

const root = document.getElementById("root");
if (!root) {
  throw new Error("root missing");
}
createRoot(root).render(
  <StrictMode>
    <StateProvider>
      <App />
    </StateProvider>
  </StrictMode>,
);
