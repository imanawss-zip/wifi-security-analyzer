import streamlit as st

from analyzer import (BASE_SCORE, GUEST_NETWORK_BONUS, MAX_SCORE, OUTDATED_FIRMWARE_PENALTY,
                      PASSWORD_LEVELS, PASSWORD_PENALTY, PREDEFINED_CONFIGS, SECURITY_MODES,
                      WPS_PENALTY, analyze_config, rank_configs)

st.set_page_config(page_title="Wi-Fi Security Configuration Analyzer", page_icon="📶")

st.title("Wi-Fi Security Configuration Analyzer")
st.caption("Educational Wireless Network Security Assessment Tool — "
           "analyzes fictional configurations only; it does not scan or modify real networks.")

# --- Configuration input ---
st.header("Configuration Input")
preset_names = ["Custom"] + [config["ssid"] for config in PREDEFINED_CONFIGS]
preset_name = st.selectbox("Load a predefined fictional configuration", preset_names)
preset = next((c for c in PREDEFINED_CONFIGS if c["ssid"] == preset_name),
              {"ssid": "My Home Wi-Fi", "mode": "WPA2-Personal", "password": "Medium",
               "wps": "Enabled", "firmware": "Updated", "guest": "Disabled"})

# Widget keys include the preset name so inputs reset when a different preset is chosen.
ssid = st.text_input("Network Name (SSID)", preset["ssid"], key=f"ssid_{preset_name}")
col1, col2 = st.columns(2)
with col1:
    mode = st.selectbox("Security Mode", SECURITY_MODES,
                        SECURITY_MODES.index(preset["mode"]), key=f"mode_{preset_name}")
    if mode == "Open":
        password = "No Password"
        st.selectbox("Password Strength", ["No Password"], disabled=True,
                     key=f"pw_open_{preset_name}", help="Open networks have no password.")
    else:
        secured_levels = PASSWORD_LEVELS[1:]
        default_pw = preset["password"] if preset["password"] in secured_levels else "Medium"
        password = st.selectbox("Password Strength", secured_levels,
                                secured_levels.index(default_pw), key=f"pw_{preset_name}")
    wps = st.radio("WPS", ["Enabled", "Disabled"], ["Enabled", "Disabled"].index(preset["wps"]),
                   horizontal=True, key=f"wps_{preset_name}")
with col2:
    firmware = st.radio("Router Firmware", ["Updated", "Outdated"],
                        ["Updated", "Outdated"].index(preset["firmware"]),
                        horizontal=True, key=f"fw_{preset_name}")
    guest = st.radio("Guest Network", ["Enabled", "Disabled"],
                     ["Enabled", "Disabled"].index(preset["guest"]),
                     horizontal=True, key=f"guest_{preset_name}")

# --- Analysis ---
if st.button("Analyze Security", type="primary"):
    result = analyze_config({"ssid": ssid, "mode": mode, "password": password,
                             "wps": wps, "firmware": firmware, "guest": guest})

    st.header(f"Results for \"{ssid or 'Unnamed network'}\"")
    score_col, risk_col = st.columns(2)
    score_col.metric("Security Score", f"{result['score']} / 100")
    risk_col.metric("Risk Level", result["risk"])
    st.progress(result["score"] / 100)
    st.info(result["explanation"])

    st.subheader("Detected Risks")
    if result["issues"]:
        for issue in result["issues"]:
            st.warning(issue)
    else:
        st.success("No major configuration risks detected by the rules used here.")

    st.subheader("Recommendations")
    for recommendation in result["recommendations"]:
        st.markdown(f"- {recommendation}")

# --- Comparison (uses the same analyze_config scoring via rank_configs) ---
st.header("Configuration Comparison")
st.write("Predefined fictional configurations ranked from **most secure** to **least secure**.")
st.dataframe(rank_configs(PREDEFINED_CONFIGS), hide_index=True)

# --- Principles ---
st.header("Security Principles Used")
st.markdown("""
- **Open Wi-Fi** provides no Wi-Fi link-layer authentication or encryption for users.
- **WPA2** provides substantially better protection than an Open network when configured correctly.
- **WPA3** provides newer security protections (such as the SAE handshake) and should generally be preferred when supported.
- **Strong, unique passwords** improve WPA2/WPA3-Personal security against guessing and offline cracking.
- **WPS** should generally be disabled when it is unnecessary.
- **Router firmware** should be kept updated to receive security fixes.
- A **guest network** helps keep visitors' devices separate from the main network.

*These principles should be checked against authoritative documentation
(e.g. Wi-Fi Alliance, CISA, NIST, router vendor guides) before being presented as verified findings.*
""")

with st.expander("Scoring rules"):
    base = ", ".join(f"{m} {BASE_SCORE[m]}" for m in SECURITY_MODES)
    st.markdown(f"""
| Rule | Effect |
|---|---|
| Base score by mode | {base} |
| Password strength (WPA2/WPA3 only) | Strong −{PASSWORD_PENALTY['Strong']}, Medium −{PASSWORD_PENALTY['Medium']}, Weak −{PASSWORD_PENALTY['Weak']} |
| WPS enabled | −{WPS_PENALTY} |
| Firmware outdated | −{OUTDATED_FIRMWARE_PENALTY} |
| Guest network enabled | +{GUEST_NETWORK_BONUS} |
| Limits | Score kept between 0 and {MAX_SCORE} (no network is perfectly secure) |

Risk levels: 0–39 Critical · 40–59 High · 60–79 Medium · 80–89 Low · 90–100 Very Low
""")
