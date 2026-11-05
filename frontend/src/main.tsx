import { applyPrefs } from "./lib/prefs";
applyPrefs();
import { QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { toast as sonner } from "sonner";
import { ApiError } from "./lib/api";
import { setNonce } from "get-nonce";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
import App from "./App";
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
const client = new QueryClient({
  queryCache: new QueryCache({
    onError: (err) => {  // sign-in problems and "not found" have their own screens; anything else is worth one calm message, not one per widget
      if (err instanceof ApiError && [401, 403, 404, 409, 422].includes(err.status)) return;
      if (Date.now() - lastLoadError < 15_000) return;
      lastLoadError = Date.now();
      sonner.error("Some information could not be loaded. It will retry on its own; reload the page if it does not.", { duration: 6000 });
    },
  }),
  defaultOptions: { queries: { staleTime: 5_000, refetchOnWindowFocus: false, retry: 1 } },
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ThemeProvider><PresentationProvider>
      <QueryClientProvider client={client}>
        <ToastProvider>
          <BrowserRouter>
            <App />
          </BrowserRouter>
        </ToastProvider>
      </QueryClientProvider>
    </PresentationProvider></ThemeProvider>
  </StrictMode>,
);
