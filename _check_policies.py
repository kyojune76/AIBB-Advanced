from core import hackerone as h

auth = h._auth()
targets = {"kiwicom", "automattic", "deriv"}
found = {}

for p in h.iter_programs(auth=auth):
    a = p.get("attributes", {})
    handle = a.get("handle")
    if handle in targets:
        found[handle] = a
        if len(found) == len(targets):
            break

for handle in ["kiwicom", "automattic", "deriv"]:
    a = found.get(handle)
    print(f"\n{'='*20} {handle} {'='*20}")
    if not a:
        print("!!! 못 찾음 !!!")
        continue
    print(f"submission_state: {a.get('submission_state')}  offers_bounties: {a.get('offers_bounties')}")
    print(f"\n--- POLICY ---\n{a.get('policy')}")
