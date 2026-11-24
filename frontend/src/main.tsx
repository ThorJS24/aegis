import { applyPrefs } from "./lib/prefs";
applyPrefs();
import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { toast as sonner } from "sonner";
import { ApiError, setSessionLostHandler } from "./lib/api";
import { explain } from "./lib/errors";
import { setNonce } from "get-nonce";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
import App from "./App";
import { AskHost } from "./components/AskConfirm";
import { ToastProvider } from "./components/ui";
import { PresentationProvider, ThemeProvider } from "./lib/state";
import "./index.css";

// CSP nonce injected by the server into index.html: lets the dialog scroll-lock library add its <style> without allowing inline styles generally
const nonce = document.querySelector<HTMLMetaElement>('meta[name="csp-nonce"]')?.content;
if (nonce && !nonce.startsWith("__")) {
  setNonce(nonce);
  // Safari/WebKit only honours a nonce set through the element's `nonce` property; the library sets the attribute. Mirror it for <style> elements.
  const setAttr = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (name: string, value: string) {
    setAttr.call(this, name, value);
    if (name === "nonce" && this instanceof HTMLStyleElement) this.nonce = value;
  };
}

let lastLoadError = 0;
let lastSessionNote = 0;
const client: QueryClient = new QueryClient({
  queryCache: new QueryCache({
    onError: (err) => {  // sign-in problems and "not found" have their own screens; anything else is worth one calm message, not one per widget
      if (err instanceof ApiError && [401, 403, 404, 409, 422].includes(err.status)) return;
      if (Date.now() - lastLoadError < 15_000) return;
      lastLoadError = Date.now();
      sonner.error(err instanceof ApiError && err.status === 0 ? err.message : "Some information could not be loaded. It will retry on its own; reload the page if it does not.", { duration: 6000 });
    },
  }),
  // An action that fails and has no handler of its own still says so. Before this, a save or a delete that was refused could do nothing visible at all.
  mutationCache: new MutationCache({
    onError: (err, _vars, _ctx, mutation) => {
      if (mutation.options.onError) return;  // the screen that started it says it in its own words
      const x = explain(err);
      if (x.kind === "session") return;  // the sign-in screen takes over, with its own note
      sonner.error(x.text, { duration: x.kind === "limit" ? 8000 : 6000 });
    },
  }),
  defaultOptions: { queries: { staleTime: 5_000, refetchOnWindowFocus: false, retry: (n, e) => n < 1 && !(e instanceof ApiError && e.status >= 400 && e.status < 500) }, mutations: { retry: false } },
});

// The server says there is no sign-in any more: forget everything that was loaded for that person, return to the sign-in screen at the same
// address, and say why once. After signing in again they are back on the same page.
setSessionLostHandler(() => {
  if (!client.getQueryData(["me"])) return;  // not signed in yet (the first check answering 401 is normal), so there is nothing to end
  client.getQueryCache().clear();
  client.setQueryData(["me"], null);
  if (Date.now() - lastSessionNote > 5000) { lastSessionNote = Date.now(); sonner.warning("Your sign-in ended, so you are back at the sign-in screen. Anything you had not saved was not sent.", { duration: 9000 }); }
});

// An error nobody caught is logged and, for a rejected promise from a request, shown once instead of vanishing.
window.addEventListener("unhandledrejection", (ev) => {
  console.error("unhandled", ev.reason);
  if (ev.reason instanceof ApiError && ev.reason.status !== 401) { const x = explain(ev.reason); sonner.error(x.text, { duration: 6000 }); ev.preventDefault(); }
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ThemeProvider><PresentationProvider>
      <QueryClientProvider client={client}>
        <ToastProvider>
          <BrowserRouter>
            <App />
          </BrowserRouter>
          <AskHost />
        </ToastProvider>
      </QueryClientProvider>
    </PresentationProvider></ThemeProvider>
  </StrictMode>,
);
