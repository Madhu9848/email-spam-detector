"""
Email Spam Detection using Regular Expressions and Finite Automata
Streamlit web app

Detection layers
  1. Finite Automaton : spam keywords -> NFA -> DFA (subset construction), one-pass scan
  2. Regular Expressions : URLs, money, obfuscation, shouting, fake senders, etc.
"""

import streamlit as st

from spam_detector import (
    DFA, NFA, REGEX_RULES, SPAM_KEYWORDS, SpamDetector,
)

st.set_page_config(page_title="Email Spam Detector — Regex + FA", page_icon="🛡️", layout="wide")


@st.cache_resource
def get_detector() -> SpamDetector:
    return SpamDetector()


SAMPLES = {
    "Spam — lottery scam": (
        "From: Prize Dept <claim9988776@mail-prize.xyz>\n"
        "Subject: URGENT!! You are a WINNER\n"
        "CONGRATULATIONS!!! You won $5,000,000 in the lottery. CLICK HERE to claim your prize\n"
        "http://claim-now.xyz/win?id=77 . Act now, limited time. 100% free, no obligation."
    ),
    "Spam — phishing": (
        "From: Security <security@paypa1-support.top>\n"
        "Subject: Verify your account\n"
        "Your bank account is locked. Verify your account at http://192.168.4.12/login\n"
        "Enter your password and credit card now. Call +1 800 555 1234. URGENT!!"
    ),
    "Spam — pills": (
        "Subject: cheap meds\n"
        "Buy v1agra and c1alis, fr33 shipping, risk free! Visit http://bit.ly/3xYz now!!"
    ),
    "Normal — meeting": (
        "From: Priya <priya@college.edu>\n"
        "Subject: Project review on Friday\n"
        "Hi team, the project review is on Friday at 3 PM in the lab. "
        "Please bring your updated report. Thanks, Priya"
    ),
    "Normal — invoice": (
        "From: Accounts <accounts@vendor.com>\n"
        "Subject: Invoice for November\n"
        "Please find the invoice for $240.00 attached. Payment is due by 15 December."
    ),
}

detector = get_detector()

# ----------------------------------------------------------------- header
st.title("🛡️ Email Spam Detection")
st.caption("Regular Expressions + Finite Automata (NFA → DFA subset construction)")

with st.sidebar:
    st.header("Settings")
    threshold = st.slider("Spam threshold", 1, 20, 6,
                          help="Email is flagged as SPAM when its score is at or above this value.")
    st.divider()
    st.metric("NFA states", detector.nfa._n)
    st.metric("DFA states", len(detector.dfa.states))
    st.metric("Keywords", len(SPAM_KEYWORDS))
    st.metric("Regex rules", len(REGEX_RULES))

tab_check, tab_trace, tab_diagram, tab_rules, tab_about = st.tabs(
    ["🔍 Check Email", "🧮 DFA Step-by-Step", "🗺️ DFA Diagram", "📋 Rules", "ℹ️ About"]
)

# ------------------------------------------------------------ check email
with tab_check:
    if "email_text" not in st.session_state:
        st.session_state.email_text = SAMPLES["Spam — lottery scam"]

    choice = st.selectbox("Load a sample email", ["(keep current text)"] + list(SAMPLES))
    if choice != "(keep current text)" and st.session_state.get("last_choice") != choice:
        st.session_state.email_text = SAMPLES[choice]
    st.session_state.last_choice = choice

    uploaded = st.file_uploader("Or upload a .txt / .eml file", type=["txt", "eml"])
    if uploaded is not None and st.session_state.get("last_upload") != uploaded.name:
        st.session_state.email_text = uploaded.read().decode("utf-8", errors="ignore")
        st.session_state.last_upload = uploaded.name

    email_text = st.text_area("Email (headers + body)", key="email_text", height=220)

    if st.button("Analyse email", type="primary"):
        if not email_text.strip():
            st.warning("Please enter some email text.")
        else:
            result = detector.analyze(email_text)
            is_spam = result["score"] >= threshold
            col1, col2 = st.columns([1, 2])
            with col1:
                if is_spam:
                    st.error("🚫 SPAM")
                else:
                    st.success("✅ NOT SPAM")
                st.metric("Spam score", result["score"], delta=f"threshold {threshold}", delta_color="off")
                st.progress(min(result["score"] / max(threshold * 2, 1), 1.0))
            with col2:
                if result["reasons"]:
                    st.dataframe(
                        [{"Points": p, "Why it scored": w} for w, p in result["reasons"]],
                        width="stretch", hide_index=True,
                    )
                else:
                    st.info("No spam indicators found.")

# ------------------------------------------------------- DFA step by step
with tab_trace:
    st.subheader("Watch the DFA read text, one character at a time")
    snippet = st.text_input("Text to trace (first 300 characters are used)", "click here to claim your prize")
    if snippet:
        rows = detector.dfa.trace(snippet)
        hits = [r for r in rows if r[3]]
        if hits:
            st.success("Accepting states reached: " + ", ".join(f"'{w}' at position {i}"
                                                                    for i, _, _, ws in hits for w in ws))
        else:
            st.info("DFA never reached an accepting state: no spam keyword found.")
        st.dataframe(
            [{"Pos": i, "Input": repr(c), "State": f"q{s}", "Accepting?": ", ".join(ws) if ws else ""}
             for i, c, s, ws in rows],
            width="stretch", hide_index=True, height=350,
        )

# ------------------------------------------------------------ DFA diagram
with tab_diagram:
    st.subheader("DFA diagram for a single keyword")
    st.caption("Built live with the same NFA → DFA subset construction. Transitions that return to q0 are omitted.")
    kw = st.selectbox("Keyword", sorted(SPAM_KEYWORDS), index=sorted(SPAM_KEYWORDS).index("urgent"))
    mini = DFA(NFA([kw]))
    st.graphviz_chart(mini.to_dot(), width="stretch")
    st.caption(f"{len(mini.states)} DFA states for '{kw}'. Double circle = accepting state.")

# ------------------------------------------------------------------ rules
with tab_rules:
    st.subheader("Keyword list (Finite Automaton layer)")
    st.dataframe([{"Keyword": k, "Weight": w} for k, w in sorted(SPAM_KEYWORDS.items())],
                 width="stretch", hide_index=True)
    st.subheader("Regular expression rules")
    st.dataframe([{"Rule": n, "Weight": w, "Description": d, "Regex": rx.pattern}
                  for n, rx, w, d in REGEX_RULES], width="stretch", hide_index=True)

# ------------------------------------------------------------------ about
with tab_about:
    st.markdown(
        """
### How it works
1. **Finite Automaton layer.** Every spam keyword is added to an **NFA** that accepts `Σ* (k1 | k2 | …)`.
   **Subset construction** turns the NFA into a **DFA**, which scans the email in a single pass, O(n),
   and reports every keyword hit.
2. **Regex layer.** Patterns detect suspicious URLs, IP-address links, shorteners, large money amounts,
   obfuscated words (`fr33`, `v1agra`), `!!!`, ALL-CAPS shouting, fake sender addresses and hidden HTML.
3. **Scoring.** Each hit adds a weighted score. If the total reaches the threshold, the email is flagged as spam.

### Limitations
- Rule-based: new spam wording is missed until rules are added.
- Weights and threshold are hand-tuned, not learned from data.
        """
    )
