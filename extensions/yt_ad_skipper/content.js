(() => {
  "use strict";

  const DEFAULT_CONFIG = {
    player_root: "#movie_player",
    skip_button_selectors: [
      "button.ytp-skip-ad-button",
      "button.ytp-ad-skip-button-modern",
      "button.ytp-ad-skip-button"
    ],
    overlay_close_selectors: ["button.ytp-ad-overlay-close-button"],
    click_cooldown_ms: 600,
    debounce_ms: 150
  };
  const BOOT_OBSERVER_TIMEOUT_MS = 15000;

  let enabled = true;
  let config = DEFAULT_CONFIG;
  let lastClickTs = 0;
  let playerObserver = null;
  let observedPlayer = null;
  let bootObserver = null;
  let bootTimerId = null;
  let pendingTimerId = null;

  async function loadSelectors() {
    try {
      const url = chrome.runtime.getURL("selectors.json");
      const resp = await fetch(url);
      if (resp.ok) {
        const parsed = await resp.json();
        config = { ...DEFAULT_CONFIG, ...parsed };
      }
    } catch (_) {
      config = DEFAULT_CONFIG;
    }
  }

  function isClickable(el) {
    if (!el || el.disabled) return false;
    if (el.getAttribute("aria-hidden") === "true") return false;
    const style = window.getComputedStyle(el);
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.opacity === "0" ||
      style.pointerEvents === "none"
    ) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function trySkip(root) {
    if (!enabled || !root) return;
    if (!root.isConnected) {
      attachObserver();
      return;
    }
    const now = Date.now();
    if (now - lastClickTs < config.click_cooldown_ms) return;

    const allSelectors = [
      ...config.skip_button_selectors,
      ...config.overlay_close_selectors
    ];

    for (const selector of allSelectors) {
      const btn = root.querySelector(selector);
      if (isClickable(btn)) {
        lastClickTs = now;
        btn.click();
        return;
      }
    }
  }

  function scheduleTrySkip(root) {
    if (pendingTimerId !== null) return;
    const delay = Number.isFinite(config.debounce_ms) ? config.debounce_ms : 150;
    pendingTimerId = window.setTimeout(() => {
      pendingTimerId = null;
      trySkip(root);
    }, delay);
  }

  function stopBootObserver() {
    if (bootObserver) {
      bootObserver.disconnect();
      bootObserver = null;
    }
    if (bootTimerId !== null) {
      window.clearTimeout(bootTimerId);
      bootTimerId = null;
    }
  }

  function attachObserver() {
    const player = document.querySelector(config.player_root);
    if (!player) return false;

    if (observedPlayer === player && player.isConnected && playerObserver) {
      scheduleTrySkip(player);
      return true;
    }

    if (playerObserver) {
      playerObserver.disconnect();
      playerObserver = null;
    }
    if (pendingTimerId !== null) {
      window.clearTimeout(pendingTimerId);
      pendingTimerId = null;
    }

    observedPlayer = player;
    stopBootObserver();
    trySkip(player);

    playerObserver = new MutationObserver(() => scheduleTrySkip(player));
    playerObserver.observe(player, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["class", "style", "hidden", "aria-hidden"]
    });
    return true;
  }

  function startBootObserver() {
    stopBootObserver();
    if (attachObserver()) return;

    bootObserver = new MutationObserver(() => {
      if (attachObserver()) {
        stopBootObserver();
      }
    });
    bootObserver.observe(document.documentElement, { childList: true, subtree: true });
    bootTimerId = window.setTimeout(stopBootObserver, BOOT_OBSERVER_TIMEOUT_MS);
  }

  async function init() {
    await loadSelectors();

    if (chrome.storage && chrome.storage.local) {
      chrome.storage.local.get({ ytAdSkipperEnabled: true }, (res) => {
        enabled = Boolean(res.ytAdSkipperEnabled);
      });
      chrome.storage.onChanged.addListener((changes, area) => {
        if (area === "local" && changes.ytAdSkipperEnabled) {
          enabled = Boolean(changes.ytAdSkipperEnabled.newValue);
        }
      });
    }

    startBootObserver();
    window.addEventListener("yt-navigate-finish", () => {
      startBootObserver();
    });
  }

  init();
})();
