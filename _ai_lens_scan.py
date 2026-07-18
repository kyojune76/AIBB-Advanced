"""T1683/T1682 lens: paid+open programs whose policy text mentions AI/chat/LLM features,
cross-checked for a bounty-eligible SOURCE_CODE asset (our whitebox niche)."""
import re
from core import hackerone as h

auth = h._auth()
KEYWORDS = re.compile(r"\b(ai|chatbot|assistant|copilot|llm|gpt|generative|genai|machine learning|ml model)\b", re.I)

candidates = []
n = 0
for p in h.iter_programs(auth=auth):
    a = p.get("attributes", {})
    n += 1
    if not a.get("offers_bounties") or a.get("submission_state") != "open":
        continue
    policy = a.get("policy") or ""
    name = a.get("name") or ""
    if KEYWORDS.search(policy) or KEYWORDS.search(name):
        candidates.append(a.get("handle"))

print(f"[scanned {n} programs] paid+open+AI-keyword-in-policy: {len(candidates)}")
print(candidates)
