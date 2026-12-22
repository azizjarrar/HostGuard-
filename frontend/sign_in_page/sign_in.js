(() => {
  "use strict";

  const viewSignIn = document.getElementById("viewSignIn");
  const viewChangeCreds = document.getElementById("viewChangeCreds");
  const viewSignedIn = document.getElementById("viewSignedIn");

  const loginForm = document.getElementById("loginForm");
  const loginError = document.getElementById("loginError");
  const loginBtn = document.getElementById("loginBtn");

  const credsForm = document.getElementById("credsForm");
  const credsError = document.getElementById("credsError");
  const credsSuccess = document.getElementById("credsSuccess");
  const credsKicker = document.getElementById("credsKicker");
  const credsTitle = document.getElementById("credsTitle");
  const credsSubtitle = document.getElementById("credsSubtitle");
  const saveCredsBtn = document.getElementById("saveCredsBtn");
  const skipCredsBtn = document.getElementById("skipCredsBtn");

  const signedBanner = document.getElementById("signedBanner");
  const editAccountBtn = document.getElementById("editAccountBtn");
  const logoutBtn = document.getElementById("logoutBtn");

  let currentUser = null;

  function showAlert(el, message) {
    if (!el) return;
    if (!message) {
      el.hidden = true;
      el.textContent = "";
      return;
    }
    el.textContent = message;
    el.hidden = false;
  }

  function showView(target) {
    viewSignIn.hidden = target !== "signin";
    viewChangeCreds.hidden = target !== "creds";
    viewSignedIn.hidden = target !== "signedin";
  }

  function renderSignedIn(user, bannerText = "") {
    currentUser = user;
    document.getElementById("signedUsername").textContent = user.username;
    document.getElementById("summaryUsername").textContent = user.username;
    document.getElementById("summaryEmail").textContent = user.email;
    const statusEl = document.getElementById("summaryStatus");
    if (user.is_default_account) {
      statusEl.textContent = "Initial password";
      statusEl.className = "status-warn";
    } else {
      statusEl.textContent = "Personalized";
      statusEl.className = "status-ok";
    }
    showAlert(signedBanner, bannerText);
    showView("signedin");
  }

  function openCredentialsForm(user, isFirstTimeSuggestion) {
    currentUser = user;
    document.getElementById("newEmail").value = user.email || "";
    document.getElementById("newUsername").value = user.username || "";
    document.getElementById("currentPassword").value = "";
    document.getElementById("newPassword").value = "";
    document.getElementById("confirmPassword").value = "";
    showAlert(credsError, "");
    showAlert(credsSuccess, "");

    if (isFirstTimeSuggestion) {
      credsKicker.textContent = "SECURITY SETUP";
      credsKicker.className = "kicker kicker-warn mono";
      credsTitle.textContent = "Set your own password";
      credsSubtitle.textContent =
        "You signed in with the initial password. Set your own password (at least 12 characters) to continue.";
      skipCredsBtn.textContent = "Sign out";
    } else {
      credsKicker.textContent = "ACCOUNT SETTINGS";
      credsKicker.className = "kicker mono";
      credsTitle.textContent = "Update your credentials";
      credsSubtitle.textContent =
        "Update your email, username, or password. Enter your current password to confirm changes.";
      skipCredsBtn.textContent = "Cancel";
    }

    showView("creds");
  }

  async function apiJson(url, options = {}) {
    const res = await fetch(url, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(options.headers || {}) },
      ...options,
    });
    const data = await res.json().catch(() => ({}));
    return { status: res.status, ok: res.ok, data };
  }

  // Toggle password visibility
  document.querySelectorAll(".pw-toggle").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.target);
      if (!input) return;
      const reveal = input.type === "password";
      input.type = reveal ? "text" : "password";
      btn.textContent = reveal ? "Hide" : "Show";
    });
  });

  const DASHBOARD_URL = "../dashboard/";
  const wantsEditMode = new URLSearchParams(window.location.search).get("edit") === "1";

  // Restore session on page load
  async function checkSession() {
    try {
      const res = await apiJson("/api/auth/me", { method: "GET" });
      if (res.ok && res.data.authenticated && res.data.user) {
        if (wantsEditMode) {
          openCredentialsForm(res.data.user, Boolean(res.data.suggest_credential_change));
        } else if (res.data.suggest_credential_change) {
          openCredentialsForm(res.data.user, true);
        } else {
          window.location.href = DASHBOARD_URL;
        }
        return;
      }
    } catch {
      // Static file mode or server offline — keep Sign In visible
    }
    showView("signin");
  }

  // Sign In submit
  loginForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    showAlert(loginError, "");
    const identifier = document.getElementById("loginIdentifier").value.trim();
    const password = document.getElementById("loginPassword").value;

    if (!identifier || !password) {
      showAlert(loginError, "Please enter your email/username and password.");
      return;
    }

    loginBtn.disabled = true;
    loginBtn.textContent = "Signing in...";
    try {
      const res = await apiJson("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ identifier, password }),
      });

      if (!res.ok) {
        showAlert(loginError, res.data.error || "Sign in failed. Please try again.");
        return;
      }

      if (res.data.suggest_credential_change) {
        openCredentialsForm(res.data.user, true);
      } else {
        window.location.href = DASHBOARD_URL;
      }
    } catch {
      showAlert(loginError, "Cannot reach auth server. Run `python -m backend` to start HostGuard Web.");
    } finally {
      loginBtn.disabled = false;
      loginBtn.textContent = "Sign in";
    }
  });

  // Save updated credentials
  credsForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    showAlert(credsError, "");
    showAlert(credsSuccess, "");

    const email = document.getElementById("newEmail").value.trim();
    const username = document.getElementById("newUsername").value.trim();
    const currentPassword = document.getElementById("currentPassword").value;
    const newPassword = document.getElementById("newPassword").value;
    const confirmPassword = document.getElementById("confirmPassword").value;

    if (!currentPassword) {
      showAlert(credsError, "Enter your current password to verify changes.");
      return;
    }
    if (currentUser && currentUser.is_default_account && !newPassword) {
      showAlert(credsError, "Choose a new password to continue.");
      return;
    }
    if (newPassword && newPassword !== confirmPassword) {
      showAlert(credsError, "New password and confirm password do not match.");
      return;
    }

    saveCredsBtn.disabled = true;
    saveCredsBtn.textContent = "Saving...";
    try {
      const res = await apiJson("/api/auth/update-credentials", {
        method: "POST",
        body: JSON.stringify({
          email,
          username,
          current_password: currentPassword,
          new_password: newPassword || undefined,
        }),
      });
      if (!res.ok) {
        showAlert(credsError, res.data.error || "Could not update account details.");
        return;
      }
      window.location.href = DASHBOARD_URL;
    } catch {
      showAlert(credsError, "Network error while saving changes.");
    } finally {
      saveCredsBtn.disabled = false;
      saveCredsBtn.textContent = "Save changes";
    }
  });

  // Cancel edit, or sign out when the initial password still has to be changed
  skipCredsBtn.addEventListener("click", async () => {
    if (!currentUser) {
      showView("signin");
      return;
    }
    if (currentUser.is_default_account) {
      logoutBtn.click();
      return;
    }
    window.location.href = DASHBOARD_URL;
  });

  editAccountBtn.addEventListener("click", () => {
    if (currentUser) {
      openCredentialsForm(currentUser, false);
    }
  });

  logoutBtn.addEventListener("click", async () => {
    try {
      await apiJson("/api/auth/logout", { method: "POST" });
    } catch {
      // Ignore network errors on sign out
    }
    currentUser = null;
    loginForm.reset();
    showAlert(loginError, "");
    showView("signin");
  });

  checkSession();
})();
