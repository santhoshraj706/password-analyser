// ===================================================================
// Password Analyser — Frontend Logic
// ===================================================================

(function () {
    "use strict";

    // DOM refs
    const passwordInput  = document.getElementById("password-input");
    const toggleBtn      = document.getElementById("toggle-visibility");
    const iconEye        = document.getElementById("icon-eye");
    const iconEyeOff     = document.getElementById("icon-eye-off");
    const analyseBtn     = document.getElementById("analyse-btn");
    const btnText        = document.querySelector(".analyse-btn__text");
    const loader         = document.getElementById("loader");
    const errorToast     = document.getElementById("error-toast");
    const resultsSection = document.getElementById("results");

    // Result elements
    const scoreFill      = document.getElementById("score-fill");
    const scoreNumber    = document.getElementById("score-number");
    const scoreLabel     = document.getElementById("score-label");
    const criteriaList   = document.getElementById("criteria-list");
    const statEntropy    = document.getElementById("stat-entropy");
    const statCrack      = document.getElementById("stat-crack");
    const breachCard     = document.getElementById("breach-card");
    const breachStatus   = document.getElementById("breach-status");
    const breachSub      = document.getElementById("breach-sub");
    const suggestionsList = document.getElementById("suggestions-list");

    // SVG circle metrics
    const CIRCUMFERENCE = 2 * Math.PI * 52; // r=52

    // ── Toggle password visibility ──────────────────────────────────
    toggleBtn.addEventListener("click", () => {
        const isPassword = passwordInput.type === "password";
        passwordInput.type = isPassword ? "text" : "password";
        iconEye.classList.toggle("hidden", !isPassword);
        iconEyeOff.classList.toggle("hidden", isPassword);
    });

    // ── Analyse on Enter key ────────────────────────────────────────
    passwordInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
            e.preventDefault();
            analyseBtn.click();
        }
    });

    // ── Colour helper based on score ────────────────────────────────
    function scoreColor(score) {
        if (score >= 90) return "#00d4aa";
        if (score >= 70) return "#6c63ff";
        if (score >= 50) return "#ffb347";
        if (score >= 30) return "#ff8c42";
        return "#ff4d6a";
    }

    // ── Animate counter ─────────────────────────────────────────────
    function animateCounter(el, target, duration = 800) {
        const start = performance.now();
        const from = 0;
        function step(now) {
            const elapsed = now - start;
            const progress = Math.min(elapsed / duration, 1);
            const ease = 1 - Math.pow(1 - progress, 3); // ease-out cubic
            el.textContent = Math.round(from + (target - from) * ease);
            if (progress < 1) requestAnimationFrame(step);
        }
        requestAnimationFrame(step);
    }

    // ── Show error ──────────────────────────────────────────────────
    function showError(msg) {
        errorToast.textContent = msg;
        errorToast.classList.remove("hidden");
        setTimeout(() => errorToast.classList.add("hidden"), 5000);
    }

    // ── Render results ──────────────────────────────────────────────
    function render(data) {
        // --- Score ring ---
        const color = scoreColor(data.score);
        const offset = CIRCUMFERENCE - (data.score / 100) * CIRCUMFERENCE;
        scoreFill.style.stroke = color;
        scoreFill.style.strokeDashoffset = offset;
        scoreNumber.style.color = color;
        animateCounter(scoreNumber, data.score);
        scoreLabel.textContent = data.label;

        // --- Criteria ---
        criteriaList.innerHTML = "";
        data.criteria.forEach((c) => {
            const li = document.createElement("li");
            const icon = document.createElement("span");
            icon.className = `criteria-icon ${c.met ? "criteria-icon--pass" : "criteria-icon--fail"}`;
            icon.textContent = c.met ? "✓" : "✗";
            const text = document.createElement("span");
            text.textContent = c.label;
            li.appendChild(icon);
            li.appendChild(text);
            criteriaList.appendChild(li);
        });

        // --- Stats ---
        statEntropy.textContent = data.entropy + " bits";
        statCrack.textContent = data.crack_time;

        // --- Breach ---
        breachStatus.textContent = data.breach_status;
        breachCard.classList.remove("safe", "danger");
        if (data.breach_count === 0) {
            breachCard.classList.add("safe");
            breachSub.textContent = "Checked via HaveIBeenPwned (k-anonymity model).";
        } else if (data.breach_count > 0) {
            breachCard.classList.add("danger");
            breachSub.textContent = `This password appeared in ${data.breach_count.toLocaleString()} breach(es). Do NOT use it.`;
        } else {
            breachSub.textContent = "Could not verify breach status.";
        }

        // --- Suggestions ---
        suggestionsList.innerHTML = "";
        data.suggestions.forEach((s) => {
            const li = document.createElement("li");
            li.textContent = s;
            suggestionsList.appendChild(li);
        });

        // Show results with animation
        resultsSection.classList.remove("hidden");
        resultsSection.style.animation = "none";
        // Force reflow
        void resultsSection.offsetHeight;
        resultsSection.style.animation = "fadeSlide 0.45s ease";
    }

    // ── Main analyse handler ────────────────────────────────────────
    analyseBtn.addEventListener("click", async () => {
        const password = passwordInput.value;
        if (!password) {
            showError("Please enter a password to analyse.");
            return;
        }

        // UI loading state
        analyseBtn.disabled = true;
        btnText.textContent = "Analysing…";
        loader.classList.remove("hidden");
        errorToast.classList.add("hidden");
        resultsSection.classList.add("hidden");

        // Reset ring
        scoreFill.style.strokeDashoffset = CIRCUMFERENCE;

        try {
            const res = await fetch("/analyze", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ password }),
            });

            if (!res.ok) {
                const err = await res.json().catch(() => ({}));
                throw new Error(err.error || "Server error. Please try again.");
            }

            const data = await res.json();
            render(data);
        } catch (err) {
            showError(err.message);
        } finally {
            analyseBtn.disabled = false;
            btnText.textContent = "Analyse Password";
            loader.classList.add("hidden");
        }
    });
})();
