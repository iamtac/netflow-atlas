/* NetFlow Atlas — Session Auth Gate, Login Screen, Logout & Change Password */

(function () {
  const overlay = document.getElementById("loginOverlay");
  const form = document.getElementById("loginForm");
  const errBox = document.getElementById("loginError");
  const userMenu = document.getElementById("userMenu");
  const userBadgeText = document.getElementById("userBadgeText");
  const pwInput = document.getElementById("loginPass");

  function showLogin(message = "") {
    overlay.classList.remove("hidden");
    userMenu.classList.add("hidden");
    if (typeof stopLiveEventStream === "function") stopLiveEventStream();
    if (message) {
      errBox.textContent = message;
      errBox.classList.remove("hidden");
    } else {
      errBox.classList.add("hidden");
    }
  }

  async function onAuthenticated(user) {
    overlay.classList.add("hidden");
    errBox.classList.add("hidden");
    userBadgeText.textContent = `${user.username} (${String(user.role).toUpperCase()})`;
    userMenu.classList.remove("hidden");
    if (typeof init === "function") await init();
    if (typeof initLiveEventStream === "function") initLiveEventStream();
  }

  // Toggle password visibility
  document.getElementById("btnTogglePw").onclick = () => {
    pwInput.type = pwInput.type === "password" ? "text" : "password";
  };

  // Sign In submit
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("btnLoginSubmit");
    btn.disabled = true;
    btn.textContent = "Signing in…";
    errBox.classList.add("hidden");
    try {
      const resp = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: document.getElementById("loginUser").value.trim(),
          password: pwInput.value,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "Invalid username or password.");
      pwInput.value = "";
      toast(`Welcome back, ${data.username}!`, "success");
      await onAuthenticated(data);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btn.textContent = "Sign In to Console";
    }
  });

  // Logout
  document.getElementById("btnLogout").onclick = async () => {
    await fetch("/api/auth/logout", { method: "POST" });
    toast("Signed out securely", "info");
    showLogin();
  };

  // Change password modal
  document.getElementById("btnOpenChangePw").onclick = () => {
    document.getElementById("changePwModal").classList.remove("hidden");
  };
  document.getElementById("changePwForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({
          old_password: document.getElementById("cpOld").value,
          new_password: document.getElementById("cpNew").value,
        }),
      });
      document.getElementById("changePwModal").classList.add("hidden");
      e.target.reset();
      toast("Password updated successfully!", "success");
    } catch (err) {
      toast(`Failed: ${err.message}`, "error");
    }
  });

  // Check existing session on page load
  (async function checkSession() {
    try {
      const resp = await fetch("/api/auth/me");
      if (resp.ok) {
        const user = await resp.json();
        await onAuthenticated(user);
      } else {
        showLogin();
      }
    } catch {
      showLogin();
    }
  })();
})();
