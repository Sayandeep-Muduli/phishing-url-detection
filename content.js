// Floating alert tooltip element
const tooltip = document.createElement("div");
tooltip.id = "ad-malware-interceptor-tooltip";
tooltip.style.position = "fixed";
tooltip.style.top = "20px";
tooltip.style.right = "20px";
tooltip.style.zIndex = "2147483647";
tooltip.style.pointerEvents = "none";
tooltip.style.padding = "12px 18px";
tooltip.style.borderRadius = "8px";
tooltip.style.fontFamily = "system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif";
tooltip.style.fontSize = "14px";
tooltip.style.fontWeight = "bold";
tooltip.style.boxShadow = "0px 6px 16px rgba(0, 0, 0, 0.4)";
tooltip.style.display = "none";
tooltip.style.transition = "background-color 0.2s ease, opacity 0.2s ease";
tooltip.style.maxWidth = "450px";
tooltip.style.wordBreak = "break-word";
tooltip.style.lineHeight = "1.4";

function attachTooltip() {
  if (!document.getElementById("ad-malware-interceptor-tooltip")) {
    (document.body || document.documentElement).appendChild(tooltip);
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", attachTooltip);
} else {
  attachTooltip();
}

// In-memory cache for fast repeated hovers (capped at 100 entries)
const resultCache = new Map();

// Track active hover state to prevent race conditions & flickering
let activeHoverUrl = null;
let hoverTimer = null;

function requestPrediction(url) {
  // Check cache first
  if (resultCache.has(url)) {
    return Promise.resolve(resultCache.get(url));
  }

  return new Promise((resolve, reject) => {
    // 1. Try background service worker first (avoids Mixed Content and CSP blocks on HTTPS pages)
    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
      chrome.runtime.sendMessage({ action: "predict", url }, (response) => {
        if (chrome.runtime.lastError) {
          // Service worker not responding, fallback to direct fetch
          fallbackDirectFetch(url).then(resolve).catch(reject);
        } else if (response && response.success) {
          cacheResult(url, response.data);
          resolve(response.data);
        } else {
          fallbackDirectFetch(url).then(resolve).catch(reject);
        }
      });
    } else {
      fallbackDirectFetch(url).then(resolve).catch(reject);
    }
  });
}

function fallbackDirectFetch(url) {
  return fetch("http://127.0.0.1:5000/predict", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url })
  })
    .then((r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json();
    })
    .then((data) => {
      cacheResult(url, data);
      return data;
    });
}

function cacheResult(url, data) {
  if (resultCache.size > 100) {
    const oldestKey = resultCache.keys().next().value;
    resultCache.delete(oldestKey);
  }
  resultCache.set(url, data);
}

function renderVerdict(data) {
  tooltip.style.display = "block";
  if (data.verdict === "MALICIOUS") {
    tooltip.style.backgroundColor = "#ef4444"; // Red alert
    tooltip.style.color = "#ffffff";
    tooltip.innerHTML = `⚠️ <b>MALICIOUS AD LINK DETECTED</b> (${data.latency_ms})`;
  } else {
    tooltip.style.backgroundColor = "#0284c7"; // Sky Blue
    tooltip.style.color = "#ffffff";
    tooltip.innerHTML = `✅ <b>SAFE LINK</b> (${data.latency_ms})`;
  }
}

// Intercept hyperlink hovers
document.addEventListener("mouseover", (e) => {
  const link = e.target.closest("a[href]");
  if (!link || !link.href) return;

  const url = link.href.trim();
  // Only evaluate web URLs
  if (!url.startsWith("http://") && !url.startsWith("https://")) return;

  activeHoverUrl = url;
  attachTooltip();

  // If already cached, show instantly
  if (resultCache.has(url)) {
    renderVerdict(resultCache.get(url));
    return;
  }

  // Clear previous pending timers
  if (hoverTimer) clearTimeout(hoverTimer);

  // Slight debounce (60ms) to prevent rapid cursor sweeping spam
  hoverTimer = setTimeout(() => {
    if (activeHoverUrl !== url) return;

    // Show lightweight checking state
    tooltip.style.display = "block";
    tooltip.style.backgroundColor = "#475569";
    tooltip.style.color = "#f8fafc";
    tooltip.innerHTML = `🔍 <b>Checking link security...</b>`;

    requestPrediction(url)
      .then((data) => {
        // Only update if user is still hovering over this exact link
        if (activeHoverUrl === url) {
          renderVerdict(data);
        }
      })
      .catch((err) => {
        if (activeHoverUrl === url) {
          tooltip.style.display = "block";
          tooltip.style.backgroundColor = "#d97706";
          tooltip.style.color = "#ffffff";
          tooltip.innerHTML = `⚠️ <b>Server offline</b> (run python server.py)`;
        }
      });
  }, 60);
});

document.addEventListener("mouseout", (e) => {
  const link = e.target.closest("a[href]");
  // If moving within children of the same link, don't hide
  if (link && (!e.relatedTarget || !link.contains(e.relatedTarget))) {
    activeHoverUrl = null;
    if (hoverTimer) clearTimeout(hoverTimer);
    tooltip.style.display = "none";
  }
});
``