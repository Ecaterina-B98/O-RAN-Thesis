#!/usr/bin/env python3

# unisce il profilo di mudgee (che ha solo le porte) con uno o piu profili fsm/llm
# (che hanno messaggi e stati) e tiene separate le acl per ogni componente
# uso: python3 mud_merge.py mudgee.json mud_all_fsm.json > merged.json
#      python3 mud_merge.py mudgee.json mud_all_llm.json > merged.json
#      python3 mud_merge.py mudgee.json fsm.json llm.json > merged.json

import json
import sys
from datetime import datetime, timezone

# capisce se il profilo e di mudgee o fsm/llm: se c'e oran-extension e fsm
def detect_profile_type(profile):
    acls = (profile.get("ietf-access-control-list:access-lists") or
            profile.get("ietf-access-control-list:acls") or
            profile.get("access-lists") or {})
    acl_list = acls.get("acl") or acls.get("access-list") or []
    for acl in acl_list:
        for ace in acl.get("aces", {}).get("ace", []):
            if ("oran-extension" in ace.get("matches", {}) or
                    "oran-extension" in ace):
                return "fsm"
    return "mudgee"

# prende le porte sctp dal profilo mudgee (una per from e una per to)
def extract_ports(profile):
    ports = {"from_device": None, "to_device": None}
    acls = (profile.get("ietf-access-control-list:access-lists") or
            profile.get("ietf-access-control-list:acls") or
            profile.get("access-lists") or {})
    acl_list = acls.get("acl") or acls.get("access-list") or []
    for acl in acl_list:
        name = acl.get("name", "").lower()
        for ace in acl.get("aces", {}).get("ace", []):
            sctp = ace.get("matches", {}).get("sctp", {})
            dst_port = sctp.get("destination-port", {}).get("port")
            if dst_port:
                if "from" in name:
                    ports["from_device"] = dst_port
                elif "to" in name:
                    ports["to_device"] = dst_port
    return ports


def get_acl_list(profile):
    acls = (profile.get("ietf-access-control-list:access-lists") or
            profile.get("ietf-access-control-list:acls") or
            profile.get("access-lists") or {})
    return acls.get("acl") or acls.get("access-list") or []

# aggiunge la porta sctp a tutte le regole della acl (se la porta c'e)
def inject_ports_into_acl(acl, from_port, to_port):
    name = acl.get("name", "").lower()
    port = from_port if name.startswith("from-") else to_port
    if not port:
        return acl
    new_acl = dict(acl)
    new_aces = []
    for ace in acl.get("aces", {}).get("ace", []):
        new_ace = json.loads(json.dumps(ace))  # copia per non toccare l'originale
        if "sctp" not in new_ace.get("matches", {}):
            new_ace["matches"]["sctp"] = {
                "destination-port": {"operator": "eq", "port": port}
            }
        new_aces.append(new_ace)
    new_acl["aces"] = {"ace": new_aces}
    return new_acl


def merge_profiles(paths):
    mudgee_profile = None
    fsm_profiles = []
# carico i file e li divido tra mudgee e fsm/llm
    for path in paths:
        try:
            with open(path) as f:
                profile = json.load(f)
            ptype = detect_profile_type(profile)
            print(f"  Loaded: {path} → [{ptype}]", file=sys.stderr)
            if ptype == "mudgee":
                mudgee_profile = profile
            else:
                fsm_profiles.append((path, profile))
        except FileNotFoundError:
            print(f"Error: file '{path}' not found.", file=sys.stderr)
            sys.exit(1)
        except json.JSONDecodeError as e:
            print(f"Error: invalid JSON in '{path}': {e}", file=sys.stderr)
            sys.exit(1)

    if not fsm_profiles:
        print("Error: no FSM/LLM profile found.", file=sys.stderr)
        sys.exit(1)

    ports = {"from_device": None, "to_device": None}
    if mudgee_profile:
        ports = extract_ports(mudgee_profile)
        print(f"  Ports: from={ports['from_device']}, to={ports['to_device']}",
              file=sys.stderr)

    # metto insieme le acl, se due hanno lo stesso nome unisco le regole (aggiungo solo i messaggi che non ci sono gia)
    merged_acls = {}  # name -> acl
    all_components = []

    for path, profile in fsm_profiles:
        for acl in get_acl_list(profile):
            name = acl.get("name", "")
            if name not in merged_acls:
                merged_acls[name] = json.loads(json.dumps(acl))
            else:             
                existing_msgs = {
                    msg
                    for ace in merged_acls[name].get("aces", {}).get("ace", [])
                    for msg in (ace.get("matches", {})
                                   .get("oran-extension", {})
                                   .get("authorized-message-types", []))
                }
                for ace in acl.get("aces", {}).get("ace", []):
                    msgs = (ace.get("matches", {})
                               .get("oran-extension", {})
                               .get("authorized-message-types", []))
                    if not any(m in existing_msgs for m in msgs):
                        merged_acls[name]["aces"]["ace"].append(ace)

        # componenti senza doppioni
        oran = profile.get("oran-extension", {})
        for comp_entry in oran.get("components", []):
            comp = comp_entry.get("component")
            iface = comp_entry.get("interface")
            if not any(c.get("component") == comp and c.get("interface") == iface
                       for c in all_components):
                all_components.append(comp_entry)

    # aggiungo le porte a tutte le acl e rifaccio le policy from/to
    final_acls = []
    from_policy = []
    to_policy = []

    for name, acl in merged_acls.items():
        enriched = inject_ports_into_acl(acl, ports["from_device"], ports["to_device"])
        final_acls.append(enriched)
        if name.lower().startswith("from-"):
            from_policy.append({"name": name})
        elif name.lower().startswith("to-"):
            to_policy.append({"name": name})

    source_names = ([f"{mudgee_profile and 'mudgee'}"] +
                    [p for p, _ in fsm_profiles])

    return {
        "ietf-mud:mud": {
            "mud-version": 1,
            "mud-url": "urn:oran:ecosystem:all-components:merged",
            "last-update": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "cache-validity": 1440,
            "is-supported": True,
            "systeminfo": "O-RAN ecosystem MUD profile — merged (MUDgee ports + FSM/LLM messages)",
            "from-device-policy": {
                "access-lists": {"access-list": from_policy}
            },
            "to-device-policy": {
                "access-lists": {"access-list": to_policy}
            }
        },
        "ietf-access-control-list:access-lists": {
            "acl": final_acls
        },
        "oran-extension": {
            "components": all_components,
            "merge-sources": [p for p, _ in fsm_profiles],
            "ports": ports,
            "notes": [
                "Ports injected from MUDgee profile.",
                "Messages and states from FSM/LLM profiles.",
                "Each ACL corresponds to one component/interface combination."
            ]
        }
    }


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python3 mud_merge.py mudgee.json fsm_or_llm.json [more.json ...]",
              file=sys.stderr)
        sys.exit(1)

    result = merge_profiles(sys.argv[1:])

    total_acls = len(result["ietf-access-control-list:access-lists"]["acl"])
    total_comps = len(result["oran-extension"]["components"])
    print(f"  Result: {total_acls} ACLs, {total_comps} components.", file=sys.stderr)

    print(json.dumps(result, indent=2))