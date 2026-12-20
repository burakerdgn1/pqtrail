import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { beginLogin, finishLogin, memoryToken } from "./auth";
import { t, type Lang } from "./i18n";
import { StateProvider } from "./state";
import "./app.css";

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
});

function Gate() {
  const [lang] = useState<Lang>("en");
  const [ready, setReady] = useState(false);
  const [authed, setAuthed] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    finishLogin(window.location.search)
      .then((done) => {
        if (cancelled) return;
        if (done) {
          window.history.replaceState(null, "", "/");
        }
        setAuthed(Boolean(memoryToken()));
        setReady(true);
      })
      .catch(() => {
        if (cancelled) return;
        setError(t(lang, "loginFailed"));
        setReady(true);
      });
    return () => {
      cancelled = true;
    };
  }, [lang]);

  if (!ready) {
    return <p className="boot">{t(lang, "signingIn")}</p>;
  }
  if (!authed) {
    return (
      <main className="boot">
        <h1>pqtrail</h1>
        {error ? <p>{error}</p> : null}
        <button
          type="button"
          className="btn"
          onClick={() => {
            void beginLogin().catch(() => setError(t(lang, "loginFailed")));
          }}
        >
          {t(lang, "signIn")}
        </button>
      </main>
    );
  }
  return (
    <QueryClientProvider client={queryClient}>
      <StateProvider>
        <App />
      </StateProvider>
    </QueryClientProvider>
  );
}

const root = document.getElementById("root");
if (!root) {
  throw new Error("root missing");
}
createRoot(root).render(
  <StrictMode>
    <Gate />
  </StrictMode>,
);
