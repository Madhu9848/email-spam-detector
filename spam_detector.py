"""
Email Spam Detection using Regular Expressions and Finite Automata
-------------------------------------------------------------------
Two detection layers:

1. Finite Automaton layer
   - Spam keywords are compiled into an NFA that accepts  Sigma* (k1 | k2 | ...)
   - The NFA is converted to a DFA using subset construction
   - The DFA scans the email text in ONE pass, O(n), and reports every keyword hit

2. Regular Expression layer
   - Patterns for suspicious URLs, money amounts, obfuscated words (fr33, v1agra),
     excessive punctuation, ALL-CAPS shouting, phone numbers, fake sender domains

Final score = weighted sum of both layers. score >= THRESHOLD  ->  SPAM

Run:
    python spam_detector.py                # runs demo + self-tests
    python spam_detector.py -f email.txt   # classify an email from a file
    python spam_detector.py -t "text..."   # classify text directly
    python spam_detector.py --dfa          # print DFA transition table
"""

import re
import sys
import argparse
from collections import defaultdict

# --------------------------------------------------------------------------
# 1. FINITE AUTOMATA LAYER
# --------------------------------------------------------------------------

SPAM_KEYWORDS = {
    "free money": 3, "act now": 2, "click here": 2, "winner": 2,
    "congratulations": 1, "lottery": 3, "viagra": 4, "credit card": 1,
    "limited time": 2, "urgent": 2, "100% free": 3, "no obligation": 2,
    "earn money": 2, "make money fast": 3, "claim your prize": 3,
    "unsubscribe": 1, "bank account": 2, "verify your account": 3,
    "password": 1, "cheap meds": 3, "work from home": 2, "risk free": 2,
}


class NFA:
    """NFA for  Sigma* (k1 | k2 | ...)  — substring matching of any keyword."""

    def __init__(self, keywords):
        self.trans = defaultdict(lambda: defaultdict(set))  # state -> char -> {states}
        self.accepting = {}        # state -> list of keywords accepted there
        self.start = 0
        self.alphabet = set()
        self._n = 1
        for kw in keywords:
            kw = kw.lower()
            cur = self.start
            for ch in kw:
                self.alphabet.add(ch)
                nxt = self._new_state()
                self.trans[cur][ch].add(nxt)
                cur = nxt
            self.accepting.setdefault(cur, []).append(kw)
        # Sigma* prefix: start state loops to itself on every symbol
        for ch in self.alphabet:
            self.trans[self.start][ch].add(self.start)

    def _new_state(self):
        s = self._n
        self._n += 1
        return s


class DFA:
    """DFA built from the NFA using subset construction."""

    OTHER = "<other>"   # any char not in the keyword alphabet

    def __init__(self, nfa):
        self.alphabet = sorted(nfa.alphabet) + [self.OTHER]
        start = frozenset([nfa.start])
        self.start = start
        self.trans = {}                 # (state, symbol) -> state
        self.accept_words = {}          # state -> set of keywords
        seen, stack = {start}, [start]
        while stack:
            S = stack.pop()
            words = set()
            for q in S:
                words.update(nfa.accepting.get(q, []))
            if words:
                self.accept_words[S] = words
            for a in self.alphabet:
                T = set()
                for q in S:
                    if a == self.OTHER:
                        T.add(nfa.start)          # only the Sigma* loop survives
                    else:
                        T |= nfa.trans[q].get(a, set())
                T = frozenset(T) if T else frozenset([nfa.start])
                self.trans[(S, a)] = T
                if T not in seen:
                    seen.add(T)
                    stack.append(T)
        self.states = list(seen)
        self._ids = {s: i for i, s in enumerate(self._ordered())}

    def _ordered(self):
        return sorted(self.states, key=lambda s: (len(s), sorted(s)))

    def sid(self, state):
        return self._ids[state]

    def scan(self, text):
        """One pass over text; returns {keyword: count}."""
        hits = defaultdict(int)
        state = self.start
        alpha = set(self.alphabet)
        for ch in text.lower():
            state = self.trans[(state, ch if ch in alpha else self.OTHER)]
            for w in self.accept_words.get(state, ()):
                hits[w] += 1
        return dict(hits)

    def transition_rows(self, limit=60):
        """Rows for display in a UI table (non-trivial transitions only)."""
        rows = []
        for s in self._ordered():
            for a in self.alphabet:
                t = self.trans[(s, a)]
                if t != self.start:
                    rows.append({"From": f"q{self.sid(s)}", "Input": a,
                                 "To": f"q{self.sid(t)}",
                                 "Accepts": ", ".join(sorted(self.accept_words.get(t, [])))})
                    if len(rows) >= limit:
                        return rows
        return rows

    def trace(self, text, limit=300):
        """Step-by-step run: list of (index, char, state_id, matched_keywords)."""
        rows = []
        state = self.start
        alpha = set(self.alphabet)
        for i, ch in enumerate(text.lower()[:limit]):
            state = self.trans[(state, ch if ch in alpha else self.OTHER)]
            rows.append((i, ch, self.sid(state), sorted(self.accept_words.get(state, []))))
        return rows

    def to_dot(self):
        """Graphviz DOT source. Transitions back to the start state are omitted for clarity."""
        edges = defaultdict(list)
        for (s, a), t in self.trans.items():
            if t != self.start:
                edges[(self.sid(s), self.sid(t))].append(a if a != self.OTHER else "other")
        lines = ["digraph DFA {", "rankdir=LR;", 'node [shape=circle, fontsize=11];',
                 'start [shape=point];', f"start -> q{self.sid(self.start)};"]
        for st in self._ordered():
            shape = "doublecircle" if st in self.accept_words else "circle"
            lines.append(f'q{self.sid(st)} [shape={shape}];')
        for (a, b), labels in sorted(edges.items()):
            label = ",".join(sorted(set(labels)))
            lines.append(f'q{a} -> q{b} [label="{label}", fontsize=10];')
        lines.append("}")
        return "\n".join(lines)

    def print_table(self, limit=25):
        print(f"DFA: {len(self.states)} states, alphabet size {len(self.alphabet)}")
        print(f"Start state: q{self.sid(self.start)}")
        acc = sorted(self.sid(s) for s in self.accept_words)
        print("Accepting states:", ", ".join(f"q{i}" for i in acc))
        print("\nSample transitions:")
        shown = 0
        for s in self._ordered():
            for a in self.alphabet:
                t = self.trans[(s, a)]
                if t != self.start:
                    print(f"  d(q{self.sid(s)}, {a!r}) = q{self.sid(t)}")
                    shown += 1
                    if shown >= limit:
                        print("  ...")
                        return


# --------------------------------------------------------------------------
# 2. REGULAR EXPRESSION LAYER
# --------------------------------------------------------------------------

REGEX_RULES = [
    # (name, compiled regex, weight, description)
    ("suspicious_url",
     re.compile(r"https?://[^\s]*\.(?:xyz|top|click|tk|ml|ga|cf|gq|work|loan)\b", re.I),
     3, "URL with a suspicious TLD"),
    ("ip_url",
     re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}"),
     3, "URL using a raw IP address"),
    ("url_shortener",
     re.compile(r"https?://(?:bit\.ly|tinyurl\.com|goo\.gl|t\.co|is\.gd)/\S+", re.I),
     1, "Shortened URL hiding destination"),
    ("money_amount",
     re.compile(r"(?:[$₹€£]\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*\s?(?:USD|INR|dollars|rupees)\b)", re.I),
     1, "Money amount"),
    ("big_money",
     re.compile(r"[$₹€£]\s?\d{1,3}(?:,\d{3}){2,}|\b\d+\s?(?:million|lakh|crore)\b", re.I),
     3, "Very large money amount"),
    ("obfuscated_word",
     re.compile(r"\b(?:fr[3e]{2}|v[i1!]agr[a@]|c[i1]al[i1]s|l[o0]ttery|w[i1]nner|pr[i1]ze)\b|\b[a-z]*[0-9@$][a-z]+[0-9@$][a-z]*\b", re.I),
     2, "Obfuscated spammy word (fr33, v1agra...)"),
    ("exclamation_spam",
     re.compile(r"!{2,}"),
     2, "Multiple exclamation marks"),
    ("all_caps_shout",
     re.compile(r"\b[A-Z]{4,}(?:\s+[A-Z]{4,}){2,}\b"),
     2, "Three or more ALL-CAPS words in a row"),
    ("phone_number",
     re.compile(r"(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s-]?)\d{3}[\s-]?\d{4}\b"),
     1, "Phone number in body"),
    ("fake_sender",
     re.compile(r"^From:.*<[^>]*(?:\d{4,}|noreply|no-reply|support|admin|security)[^>]*@[^>]*\.(?:xyz|top|click|tk|ml|info)>", re.I | re.M),
     3, "Sender address with suspicious pattern/domain"),
    ("urgent_subject",
     re.compile(r"^Subject:.*(?:urgent|act now|winner|final notice|last chance|verify)", re.I | re.M),
     2, "Urgency in subject line"),
    ("html_hidden",
     re.compile(r"<\s*(?:font[^>]*color\s*=\s*['\"]?#?fff|div[^>]*display\s*:\s*none)", re.I),
     2, "Hidden HTML text"),
]


# --------------------------------------------------------------------------
# 3. CLASSIFIER
# --------------------------------------------------------------------------

THRESHOLD = 6


class SpamDetector:
    def __init__(self, threshold=THRESHOLD):
        self.threshold = threshold
        self.nfa = NFA(SPAM_KEYWORDS.keys())
        self.dfa = DFA(self.nfa)

    def analyze(self, email_text):
        score = 0
        reasons = []

        # Layer 1: DFA keyword scan
        for kw, count in self.dfa.scan(email_text).items():
            pts = SPAM_KEYWORDS[kw] * min(count, 2)   # cap repeat hits at 2
            score += pts
            reasons.append((f"keyword '{kw}' x{count}", pts))

        # Layer 2: regex rules
        for name, rx, weight, desc in REGEX_RULES:
            matches = rx.findall(email_text)
            if matches:
                pts = weight * min(len(matches), 2)
                score += pts
                sample = matches[0] if isinstance(matches[0], str) else str(matches[0])
                reasons.append((f"{desc} [{name}] e.g. {sample.strip()[:40]!r}", pts))

        return {
            "score": score,
            "is_spam": score >= self.threshold,
            "label": "SPAM" if score >= self.threshold else "HAM (not spam)",
            "reasons": sorted(reasons, key=lambda r: -r[1]),
        }

    def report(self, email_text):
        r = self.analyze(email_text)
        print(f"Result : {r['label']}   (score {r['score']}, threshold {self.threshold})")
        for why, pts in r["reasons"]:
            print(f"   +{pts}  {why}")
        return r


# --------------------------------------------------------------------------
# 4. DEMO + SELF TESTS
# --------------------------------------------------------------------------

SAMPLES = [
    ("Spam: lottery scam", True, """From: Prize Dept <claim9988776@mail-prize.xyz>
Subject: URGENT!! You are a WINNER
CONGRATULATIONS!!! You won $5,000,000 in the lottery. CLICK HERE to claim your prize
http://claim-now.xyz/win?id=77 . Act now, limited time. 100% free, no obligation."""),

    ("Spam: phishing", True, """From: Security <security@paypa1-support.top>
Subject: Verify your account
Your bank account is locked. Verify your account at http://192.168.4.12/login
Enter your password and credit card now. Call +1 800 555 1234. URGENT!!"""),

    ("Spam: pills", True, """Subject: cheap meds
Buy v1agra and c1alis, fr33 shipping, risk free! Visit http://bit.ly/3xYz now!!"""),

    ("Ham: meeting", False, """From: Priya <priya@college.edu>
Subject: Project review on Friday
Hi team, the project review is on Friday at 3 PM in the lab. Please bring your
updated report. Thanks, Priya"""),

    ("Ham: newsletter", False, """From: GitHub <noreply@github.com>
Subject: Your weekly digest
Here is a summary of activity on your repositories this week. Unsubscribe anytime
from your notification settings."""),

    ("Ham: invoice", False, """From: Accounts <accounts@vendor.com>
Subject: Invoice for November
Please find the invoice for $240.00 attached. Payment is due by 15 December."""),
]


def run_demo():
    det = SpamDetector()
    passed = 0
    for title, expected, mail in SAMPLES:
        print("=" * 64)
        print(title)
        r = det.report(mail)
        ok = r["is_spam"] == expected
        passed += ok
        print("Test   :", "PASS" if ok else "FAIL")
    print("=" * 64)
    print(f"{passed}/{len(SAMPLES)} sample tests passed")
    return passed == len(SAMPLES)


def main():
    ap = argparse.ArgumentParser(description="Spam detection with regex + finite automata")
    ap.add_argument("-f", "--file", help="path to email text file")
    ap.add_argument("-t", "--text", help="email text to classify")
    ap.add_argument("--dfa", action="store_true", help="print DFA info")
    ap.add_argument("--threshold", type=int, default=THRESHOLD)
    args = ap.parse_args()

    det = SpamDetector(args.threshold)

    if args.dfa:
        det.dfa.print_table()
        return
    if args.file:
        with open(args.file, encoding="utf-8", errors="ignore") as f:
            det.report(f.read())
        return
    if args.text:
        det.report(args.text)
        return

    print(f"NFA states: {det.nfa._n} | DFA states: {len(det.dfa.states)}\n")
    sys.exit(0 if run_demo() else 1)


if __name__ == "__main__":
    main()
