"""Rule-based scoring for fictional Wi-Fi configurations (educational use only)."""

SECURITY_MODES = ["Open", "WPA2-Personal", "WPA3-Personal"]
PASSWORD_LEVELS = ["No Password", "Weak", "Medium", "Strong"]

# Rule 1 (most important): the security mode sets the base score.
# Open has no link-layer authentication or encryption, WPA2 is a large step up,
# and WPA3 adds newer protections (SAE handshake, forward secrecy).
BASE_SCORE = {"Open": 10, "WPA2-Personal": 80, "WPA3-Personal": 95}

# Rule 2: a weaker password makes WPA2/WPA3-Personal easier to guess or crack.
# Open networks have no password, so this rule does not apply to them.
PASSWORD_PENALTY = {"No Password": 0, "Weak": 20, "Medium": 10, "Strong": 0}

# Rule 3: WPS adds an extra, historically weak way to join the network.
WPS_PENALTY = 10

# Rule 4: outdated firmware may contain known, unpatched vulnerabilities.
OUTDATED_FIRMWARE_PENALTY = 15

# Rule 5: a guest network keeps visitors' devices away from the main network.
GUEST_NETWORK_BONUS = 5

# Rule 6: no configuration is perfectly secure, so the score is capped below 100.
MAX_SCORE = 95

PREDEFINED_CONFIGS = [
    {"ssid": "Public Cafe Wi-Fi", "mode": "Open", "password": "No Password",
     "wps": "Enabled", "firmware": "Outdated", "guest": "Disabled"},
    {"ssid": "Old Home Router", "mode": "WPA2-Personal", "password": "Weak",
     "wps": "Enabled", "firmware": "Outdated", "guest": "Disabled"},
    {"ssid": "Standard Home Wi-Fi", "mode": "WPA2-Personal", "password": "Strong",
     "wps": "Disabled", "firmware": "Updated", "guest": "Disabled"},
    {"ssid": "Modern Home Wi-Fi", "mode": "WPA3-Personal", "password": "Strong",
     "wps": "Disabled", "firmware": "Updated", "guest": "Enabled"},
    {"ssid": "Office Guest Wi-Fi", "mode": "WPA2-Personal", "password": "Medium",
     "wps": "Disabled", "firmware": "Updated", "guest": "Enabled"},
]


def get_risk_level(score):
    if score < 40:
        return "Critical"
    if score < 60:
        return "High"
    if score < 80:
        return "Medium"
    if score < 90:
        return "Low"
    return "Very Low"


def analyze_config(config):
    """Return score, risk level, issues, recommendations and explanation."""
    mode = config["mode"]
    # An Open network has no password, whatever was selected.
    password = "No Password" if mode == "Open" else config["password"]
    if mode != "Open" and password == "No Password":
        raise ValueError("WPA2/WPA3-Personal configurations require a password.")

    score = BASE_SCORE[mode]
    steps = [f"Base score for {mode}: {BASE_SCORE[mode]}"]
    issues, recommendations = [], []

    if mode == "Open":
        issues.append("Open network: no authentication or encryption on the Wi-Fi link. "
                      "Nearby users can join and observe unencrypted traffic.")
        recommendations.append("Enable WPA2 or preferably WPA3 authentication and encryption.")
    elif mode == "WPA2-Personal":
        issues.append("WPA2-Personal is acceptable but older; its handshake can be captured "
                      "and attacked offline if the password is guessable.")
        recommendations.append("Switch to WPA3-Personal (or WPA2/WPA3 transition mode) "
                               "if all devices support it.")

    penalty = PASSWORD_PENALTY[password]
    if penalty:
        score -= penalty
        steps.append(f"{password} password: -{penalty}")
        issues.append(f"{password} Wi-Fi password: easier to guess or crack.")
        recommendations.append("Use a long, unique Wi-Fi password (e.g. a passphrase "
                               "of 12+ characters not used anywhere else).")

    if config["wps"] == "Enabled":
        score -= WPS_PENALTY
        steps.append(f"WPS enabled: -{WPS_PENALTY}")
        issues.append("WPS is enabled: it provides an extra way to join the network "
                      "that has had known weaknesses (e.g. PIN brute-forcing).")
        recommendations.append("Disable WPS to reduce unnecessary attack exposure.")

    if config["firmware"] == "Outdated":
        score -= OUTDATED_FIRMWARE_PENALTY
        steps.append(f"Outdated firmware: -{OUTDATED_FIRMWARE_PENALTY}")
        issues.append("Router firmware is outdated: known vulnerabilities may be unpatched.")
        recommendations.append("Update the router firmware to receive security fixes.")

    if config["guest"] == "Enabled":
        score += GUEST_NETWORK_BONUS
        steps.append(f"Guest network enabled: +{GUEST_NETWORK_BONUS}")
    else:
        recommendations.append("Consider a separate guest network so visitors' devices "
                               "stay off your main network.")

    clamped = max(0, min(MAX_SCORE, score))
    if clamped != score:
        steps.append(f"Clamped to range 0-{MAX_SCORE}")
    score = clamped
    risk = get_risk_level(score)

    if risk == "Very Low":
        recommendations.append("This configuration follows stronger Wi-Fi security practices. "
                               "Security still depends on correct implementation, keeping "
                               "firmware updated, and protecting the password.")

    explanation = (f"Score {score}/100 ({risk} risk). " + "; ".join(steps) + ". "
                   "The security mode has the largest effect; password strength, WPS, "
                   "firmware and guest network adjust the score.")

    return {"score": score, "risk": risk, "issues": issues,
            "recommendations": recommendations, "explanation": explanation}


def rank_configs(configs):
    """Analyze each config and rank from most to least secure (ties share a rank)."""
    results = [(config, analyze_config(config)) for config in configs]
    results.sort(key=lambda item: item[1]["score"], reverse=True)
    rows = []
    for config, result in results:
        rank = 1 + sum(1 for _, other in results if other["score"] > result["score"])
        rows.append({
            "Rank": rank,
            "Network Name": config["ssid"],
            "Security Mode": config["mode"],
            "Password Strength": "No Password" if config["mode"] == "Open" else config["password"],
            "WPS": config["wps"],
            "Firmware": config["firmware"],
            "Guest Network": config["guest"],
            "Security Score": result["score"],
            "Risk Level": result["risk"],
        })
    return rows
