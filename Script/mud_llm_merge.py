#!/usr/bin/env python3

# unisce tanti profili mud (uno per componente, quelli fatti dall'llm) in un unico file
# con la stessa struttura di mud_all_fsm.json cosi si possono confrontare
# uso: python3 mud_llm_merge.py mud/*.json > mud_all_llm.json
# oppure: python3 mud_llm_merge.py mud/e2/*.json mud/o1/*.json mud/a1/*.json > mud_all_llm.json

import json
import sys
from datetime import datetime, timezone


def merge_profiles(files):
    all_acls = []
    all_components = []
    from_policy = []
    to_policy = []

    for path in files:
        try:
            with open(path) as f:
                profile = json.load(f)
        except FileNotFoundError:
            print(f"Error: file '{path}' not found.", file=sys.stderr)
            sys.exit(1)
        except json.JSONDecodeError as e:
            print(f"Error: invalid JSON in '{path}': {e}", file=sys.stderr)
            sys.exit(1)

        # prendo le acl (i nomi delle chiavi a volte cambiano quindi provo piu varianti)
        acls = (profile.get("ietf-access-control-list:access-lists") or
                profile.get("access-lists") or {})
        acl_list = acls.get("acl") or acls.get("access-list") or []

        for acl in acl_list:
            name = acl.get("name", "")
            # Avoid duplicates
            if any(a["name"] == name for a in all_acls):
                print(f"  Warning: duplicate ACL '{name}' in {path}, skipping.",
                      file=sys.stderr)
                continue
            all_acls.append(acl)
            # from- va nella policy in uscita, to- in quella in entrata
            if name.startswith("from-"):
                from_policy.append({"name": name})
            elif name.startswith("to-"):
                to_policy.append({"name": name})

        # prendo anche la lista componenti dall'oran-extension senza doppioni
        oran = profile.get("oran-extension", {})
        for comp_entry in oran.get("components", []):
            comp = comp_entry.get("component")
            iface = comp_entry.get("interface")
            # Avoid duplicates
            if not any(c.get("component") == comp and c.get("interface") == iface
                       for c in all_components):
                all_components.append(comp_entry)
            else:
                print(f"  Warning: duplicate component '{comp}/{iface}' in {path}, skipping.",
                      file=sys.stderr)

        print(f"  Loaded: {path} ({len(acl_list)} ACLs)", file=sys.stderr)

    merged = {
        "ietf-mud:mud": {
            "mud-version": 1,
            "mud-url": "urn:oran:ecosystem:all-components-llm",
            "last-update": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "cache-validity": 1440,
            "is-supported": True,
            "systeminfo": "O-RAN ecosystem MUD profile — LLM direct generation, all components",
            "from-device-policy": {
                "access-lists": {"access-list": from_policy}
            },
            "to-device-policy": {
                "access-lists": {"access-list": to_policy}
            }
        },
        "ietf-access-control-list:access-lists": {
            "acl": all_acls
        },
        "oran-extension": {
            "components": all_components,
            "notes": [
                "Generated directly by LLM from O-RAN specifications.",
                "Each ACL corresponds to one component/interface combination.",
                "ACL names follow the pattern: from-{component}-{interface}."
            ]
        }
    }

    return merged


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 mud_llm_merge.py file1.json [file2.json ...] > output.json",
              file=sys.stderr)
        sys.exit(1)

    files = sys.argv[1:]
    print(f"Merging {len(files)} files...", file=sys.stderr)

    merged = merge_profiles(files)

    total_acls = len(merged["ietf-access-control-list:access-lists"]["acl"])
    total_comps = len(merged["oran-extension"]["components"])
    print(f"Done: {total_acls} ACLs, {total_comps} components.", file=sys.stderr)

    print(json.dumps(merged, indent=2))
